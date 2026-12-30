#!/usr/bin/env python3
"""Offline unit & mock E2E tests for gpt_audit.py (stdlib only, zero external API calls)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import gpt_audit as mod


class TestHelpers(unittest.TestCase):
    def test_url_and_tier_normalization(self) -> None:
        self.assertEqual(mod.normalize_responses_url("https://api.example.com"), "https://api.example.com/v1/responses")
        self.assertEqual(mod.normalize_responses_url("https://api.example.com/v1"), "https://api.example.com/v1/responses")
        self.assertEqual(
            mod.normalize_responses_url("https://api.example.com/v1/responses"),
            "https://api.example.com/v1/responses",
        )
        self.assertEqual(mod.normalize_tier_name("fast"), "priority")
        self.assertEqual(mod.normalize_tier_name("ULTRAFAST"), "ultrafast")
        self.assertIsNone(mod.normalize_tier_name(""))

    def test_tokenizer_stats(self) -> None:
        offset, slope = mod.compute_tokenizer_stats({"short": 7, "medium": 85, "long": 241})
        self.assertEqual(offset, 7.0)
        self.assertEqual(slope, 1.0)

    def test_tamper_ciphertext_preserves_prefix_and_length(self) -> None:
        orig = "gAAAAABn" + "A" * 64 + "=="
        mutated = mod.tamper_ciphertext(orig)
        self.assertNotEqual(mutated, orig)
        self.assertEqual(len(mutated), len(orig))
        self.assertTrue(mutated.startswith("gAAAAABn"))

    def test_buffered_stream_matrix(self) -> None:
        # High-chunk wait-then-flush on non-ultrafast tier
        buf, reason = mod.detect_buffered_stream(True, 350, 350, 330, 340.0, 6000.0, 0.95, 1029.4, "priority")
        self.assertTrue(buf)
        self.assertEqual(reason, "non_ultrafast_unphysical_burst_tps")

        # Lower-token wait-then-flush caught by TTFT/span ratio + fast_gap_ratio
        buf, reason = mod.detect_buffered_stream(True, 100, 100, 100, 340.0, 6000.0, 0.90, 294.1, "default")
        self.assertTrue(buf)
        self.assertEqual(reason, "long_wait_burst_flush")

        # Genuine ultrafast (~700 tok/s, 1.7s TTFT) must NOT false-positive
        buf, _ = mod.detect_buffered_stream(True, 250, 250, 250, 360.0, 1700.0, 0.88, 694.4, "ultrafast")
        self.assertFalse(buf)

        # Genuine priority (~100 tok/s) must NOT false-positive
        buf, _ = mod.detect_buffered_stream(True, 200, 200, 180, 2000.0, 1900.0, 0.05, 100.0, "priority")
        self.assertFalse(buf)

        # Classic coarse buffering
        buf, reason = mod.detect_buffered_stream(True, 120, 120, 2, 10.0, 2000.0, 1.0, 12000.0, "default")
        self.assertTrue(buf)
        self.assertEqual(reason, "coarse_or_sub120ms_dump")

    def test_soak_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "soak.jsonl"
            rows = [
                {
                    "probe": 1, "ts_utc": "2026-12-30T12:00:00Z", "ok": True, "status": 200,
                    "stop_reason": "completed", "ttft_ms": 1500, "text_tps": 680.0, "text_out_tokens": 90,
                    "fake_stream_suspected": False, "id_prefix": "resp_", "model": "gpt-6.2-sol",
                    "service_tier": "ultrafast", "encrypted_content_len": 80, "reasoning_tokens": 35,
                    "logic_ok": True, "zero_width": {},
                },
                {
                    "probe": 2, "ts_utc": "2026-12-30T12:30:00Z", "ok": True, "status": 200,
                    "stop_reason": "completed", "ttft_ms": 1600, "text_tps": 700.0, "text_out_tokens": 95,
                    "fake_stream_suspected": False, "id_prefix": "resp_", "model": "gpt-6.2-sol",
                    "service_tier": "ultrafast", "encrypted_content_len": 82, "reasoning_tokens": 40,
                    "logic_ok": True, "zero_width": {},
                },
                {
                    "probe": 3, "ts_utc": "2026-12-30T13:00:00Z", "ok": True, "status": 200,
                    "stop_reason": "completed", "ttft_ms": 1700, "text_tps": 51.5, "text_out_tokens": 90,
                    "fake_stream_suspected": False, "id_prefix": "resp_", "model": "gpt-6.2-sol",
                    "service_tier": "ultrafast", "encrypted_content_len": 78, "reasoning_tokens": 38,
                    "logic_ok": True, "zero_width": {},
                },
                {
                    "probe": 4, "ts_utc": "2026-12-30T13:30:00Z", "ok": True, "status": 200,
                    "stop_reason": "incomplete", "ttft_ms": 1800, "text_tps": 1900.0, "text_out_tokens": 90,
                    "fake_stream_suspected": False, "id_prefix": "resp_", "model": "gpt-6.2-sol",
                    "service_tier": "ultrafast", "encrypted_content_len": 80, "reasoning_tokens": 0,
                    "logic_ok": False, "zero_width": {},
                },
            ]
            log.write_text("\n".join(json.dumps(x) for x in rows) + "\n", encoding="utf-8")
            s = mod.summarize_soak_log(log)
            self.assertEqual(s["steady_text_tps_p50"], 690.0)
            self.assertEqual(s["reasoning_tokens_stats"], {"p50": 36.5, "min": 0, "max": 40, "zero_count": 1})
            self.assertEqual(len(s["tps_drop_anomalies"]), 1)
            self.assertEqual(len(s["tps_spike_anomalies"]), 1)
            self.assertEqual(s["truncated_stop_count"], 1)


class TestMockRelayE2E(unittest.TestCase):
    def test_tamper_429_is_not_treated_as_pass_and_spoofed_ultrafast_warns(self) -> None:
        seen_uas: set[str | None] = set()
        enc_keys: list[str] = []
        orig_cipher = "gAAAAABn" + "X" * 64 + "=="

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_POST(self) -> None:
                seen_uas.add(self.headers.get("User-Agent"))
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                inp = req.get("input")
                if req.get("include") == ["reasoning.encrypted_content"] and str(req.get("prompt_cache_key", "")).startswith("gpt-audit-enc-"):
                    enc_keys.append(req["prompt_cache_key"])
                if isinstance(inp, list):
                    for it in inp:
                        if isinstance(it, dict) and it.get("type") == "reasoning" and it.get("encrypted_content") != orig_cipher:
                            self.send_response(429)
                            self.send_header("Content-Type", "application/json")
                            self.end_headers()
                            self.wfile.write(b'{"error":{"message":"rate limited"}}')
                            return
                if req.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    is_puzzle = isinstance(inp, list) and any("N % 7" in str(x) for x in inp)
                    r_item = {"id": "rs_1", "type": "reasoning", "summary": [], "encrypted_content": orig_cipher}
                    if is_puzzle:
                        out = [r_item, {"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "FINAL=410"}]}]
                        events = [
                            {"type": "response.created", "response": {"id": "resp_1", "model": req["model"], "service_tier": "ultrafast"}},
                            {"type": "response.output_item.done", "item": r_item},
                            {"type": "response.output_text.delta", "delta": "FINAL=410"},
                            {"type": "response.completed", "response": {"id": "resp_1", "model": req["model"], "status": "completed", "service_tier": "ultrafast", "output": out, "usage": {"input_tokens": 30, "output_tokens": 60, "output_tokens_details": {"reasoning_tokens": 40}}}},
                        ]
                        for ev in events:
                            self.wfile.write(("data: " + json.dumps(ev) + "\n\n").encode())
                    else:
                        self.wfile.write(("data: " + json.dumps({"type": "response.created", "response": {"id": "resp_2", "model": req["model"], "service_tier": "ultrafast"}}) + "\n\n").encode())
                        for i in range(12):
                            self.wfile.write(("data: " + json.dumps({"type": "response.output_text.delta", "delta": f"bullet {i} "}) + "\n\n").encode())
                            self.wfile.flush()
                            time.sleep(0.06)
                        self.wfile.write(("data: " + json.dumps({"type": "response.completed", "response": {"id": "resp_2", "model": req["model"], "status": "completed", "service_tier": "ultrafast", "output": [], "usage": {"input_tokens": 30, "output_tokens": 90, "output_tokens_details": {"reasoning_tokens": 0}}}}) + "\n\n").encode())
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"id": "resp_1", "model": req["model"], "status": "completed", "service_tier": "ultrafast", "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "410"}]}], "usage": {"input_tokens": 10, "output_tokens": 5}}).encode())

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                rep = Path(td) / "report.json"
                args = mod.build_parser().parse_args([
                    "--base-url", f"http://127.0.0.1:{srv.server_address[1]}/v1",
                    "--model", "gpt-6.2-sol",
                    "--expect-tier", "ultrafast",
                    "--haystack-blocks", "0",
                    "--cache-wait", "0",
                    "--concurrency", "1",
                    "--user-agent", "TestUA/1.0",
                    "--no-color",
                    "--out", str(rep),
                ])
                rc = mod.run_quick(args, args.base_url, "sk-mock")
                self.assertEqual(rc, 1)
                data = json.loads(rep.read_text(encoding="utf-8"))
                self.assertEqual(seen_uas, {"TestUA/1.0"})
                self.assertEqual(len(enc_keys), 3)
                self.assertEqual(len(set(enc_keys)), 1)
                self.assertEqual(data["checks"]["2_encrypted_content"]["verdict"], "FAIL")
                self.assertFalse(data["checks"]["2_encrypted_content"]["tamper_rejected_400"])
                self.assertEqual(data["checks"]["7_stream_and_tier"]["verdict"], "WARN")
                self.assertTrue(data["checks"]["7_stream_and_tier"]["ultrafast_speed_below_floor"])
                self.assertNotIn("sk-mock", rep.read_text(encoding="utf-8"))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
