#!/usr/bin/env python3
"""
gpt-relay-audit: Zero-dependency OpenAI Responses API (/v1/responses) relay self-check tool.

Detects the most common gateway-induced GPT degradation & billing issues:
  1. Native /v1/responses fidelity (ID prefix, instructions anchor, keyword filtering, zero-width chars)
  2. Stateless reasoning encrypted_content roundtrip & tamper rejection (400 vs silent 200)
  3. Hidden system prompt injection & 3-tier token slope check
  4. Prompt Cache 2-turn hit rate (GPT-6.2+ input[role=developer] + prompt_cache_key)
  5. Function call 2-turn roundtrip
  6. Long-context head/mid/tail needle recall (anti-truncation)
  7. SSE streaming integrity, service_tier verification, fake-stream/buffering check & clean TPS
  8. Short concurrency burst
  + Optional periodic soak mode (--mode soak) for 24h peak-hour stability & tier drift monitoring.

Security:
  - Reads API key strictly from environment variable OPENAI_API_KEY (fallback: API_KEY).
  - Never accepts API key on CLI args; never writes API key or Authorization header to output/logs.

Requires: Python 3.9+ (standard library only).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import datetime as dt
import json
import math
import os
import random
import secrets
import signal
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
DEFAULT_USER_AGENT = "OpenAI/Python 2.0.0"

ZERO_WIDTH_CHARS = {
    "\u034f": "U+034F(CGJ)",
    "\u200b": "U+200B(ZWSP)",
    "\u200c": "U+200C(ZWNJ)",
    "\u200d": "U+200D(ZWJ)",
    "\ufeff": "U+FEFF(BOM)",
}

PUZZLE_PROMPT = (
    "Solve this carefully: Find the smallest positive integer N such that "
    "N % 7 == 4, N % 9 == 5, and N % 11 == 3. Verify all three remainders, "
    "then end with FINAL=<N>."
)
PUZZLE_ANSWER = "410"

# 10 Greek words repeated 6x (medium) and 18x (long); native GPT tokenizer delta (long - medium) == 156 tokens.
TOK_PROBES = [
    ("short", "alpha"),
    ("medium", "alpha beta gamma delta epsilon zeta eta theta iota kappa " * 6),
    ("long", "alpha beta gamma delta epsilon zeta eta theta iota kappa " * 18),
]
EXPECTED_GPT_DELTA_ML = 156.0


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def scan_zero_width(text: str) -> dict[str, int]:
    hits: dict[str, int] = {}
    for ch, label in ZERO_WIDTH_CHARS.items():
        cnt = text.count(ch)
        if cnt > 0:
            hits[label] = cnt
    return hits


def id_prefix(resp_id: str) -> str:
    if not resp_id:
        return "empty"
    for prefix in ("resp_", "chatcmpl-", "msg_"):
        if resp_id.startswith(prefix):
            return prefix
    return resp_id[:12]


def normalize_tier_name(tier: str | None) -> str | None:
    if not tier:
        return None
    t = tier.strip().lower()
    if t == "fast":
        return "priority"
    return t


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return s[int(k)]
    return s[f] * (c - k) + s[c] * (k - f)


def normalize_responses_url(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/responses"):
        return base
    if base.endswith("/v1"):
        return base + "/responses"
    return base + "/v1/responses"


def classify_error(status: int, headers: dict[str, str], body_text: str) -> str:
    body_upper = body_text.strip().upper()
    if status == 400 and "ENCRYPTED" in body_upper:
        return "invalid_encrypted_content_400"
    if status == 400 and "CONTENT_POLICY" in body_upper:
        return "content_policy_400"
    if status == 400 and "QUOTA" in body_upper:
        return "quota_400"
    if status == 429:
        return "rate_limit_429"
    if "SERVER_IS_OVERLOADED" in body_upper:
        return "server_is_overloaded"
    if 500 <= status <= 599:
        return f"http_{status}"
    if 400 <= status <= 499:
        return f"http_{status}"
    return "network_error"


def base_headers(api_key: str, stream: bool = False, user_agent: str = DEFAULT_USER_AGENT) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "User-Agent": user_agent,
    }
    if stream:
        headers["Accept"] = "text/event-stream"
    return headers


def detect_buffered_stream(
    ok: bool,
    output_tokens: int,
    text_out_tokens: int,
    text_chunks: int,
    text_span_ms: float,
    ttft_ms: float | None,
    fast_gap_ratio: float,
    text_tps: float | None,
    service_tier: str | None,
) -> tuple[bool, str | None]:
    """Detect both coarse buffering and high-chunk wait-then-flush proxy buffering without false-positiving true ultrafast."""
    if not ok:
        return False, None
    if output_tokens >= 60 and (text_chunks <= 3 or text_span_ms < 120.0):
        return True, "coarse_or_sub120ms_dump"
    if text_out_tokens >= 80 and text_chunks >= 10:
        tier = normalize_tier_name(service_tier)
        ttft = float(ttft_ms or 0.0)
        if tier == "ultrafast":
            if text_tps is not None and text_tps > 1200.0:
                return True, "ultrafast_unphysical_burst_tps"
            if ttft > 4000.0 and text_span_ms > 0.0 and ttft > text_span_ms * 10.0 and fast_gap_ratio >= 0.85:
                return True, "ultrafast_long_wait_burst_flush"
        else:
            if text_tps is not None and text_tps > 350.0:
                return True, "non_ultrafast_unphysical_burst_tps"
            if text_span_ms > 0.0 and text_span_ms < 500.0 and ttft > text_span_ms * 8.0 and fast_gap_ratio >= 0.80:
                return True, "long_wait_burst_flush"
    return False, None


def post_responses_json(
    base_url: str,
    api_key: str,
    payload: dict[str, Any],
    timeout: int = 120,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    url = normalize_responses_url(base_url)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=base_headers(api_key, stream=False, user_agent=user_agent),
        method="POST",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            return {
                "ok": parsed is not None,
                "status": resp.status,
                "error_type": None if parsed is not None else "invalid_json",
                "elapsed_ms": elapsed_ms,
                "headers": resp_headers,
                "body": parsed,
                "raw": raw[:1000],
            }
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", errors="replace") if e.fp else ""
        finally:
            e.close()
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return {
            "ok": False,
            "status": e.code,
            "error_type": classify_error(e.code, resp_headers, raw),
            "elapsed_ms": elapsed_ms,
            "headers": resp_headers,
            "body": None,
            "raw": raw[:800],
        }
    except Exception as e:
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        return {
            "ok": False,
            "status": 0,
            "error_type": "network_error",
            "elapsed_ms": elapsed_ms,
            "headers": {},
            "body": None,
            "raw": str(e)[:400],
        }


def sse_responses(
    base_url: str,
    api_key: str,
    payload: dict[str, Any],
    timeout: int = 180,
    user_agent: str = DEFAULT_USER_AGENT,
) -> dict[str, Any]:
    url = normalize_responses_url(base_url)
    body = dict(payload)
    body["stream"] = True
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=base_headers(api_key, stream=True, user_agent=user_agent),
        method="POST",
    )

    t0 = time.monotonic()
    ttft_ms: float | None = None
    first_text_ts: float | None = None
    last_text_ts: float | None = None
    text_ts: list[float] = []
    text_chunks = 0
    resp_id, model, status_str, service_tier = "", "", "", ""
    saw_completed = False
    usage: dict[str, Any] = {}
    text_parts: list[str] = []
    reason_parts: list[str] = []
    done_items: list[dict[str, Any]] = []
    completed_output: list[dict[str, Any]] = []
    stream_error: str | None = None

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    continue
                try:
                    ev = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                et = ev.get("type", "")
                now = time.monotonic()
                if et == "response.created":
                    r = ev.get("response") or {}
                    resp_id = r.get("id", "") or resp_id
                    model = r.get("model", "") or model
                    service_tier = r.get("service_tier", "") or service_tier
                elif et in ("response.output_text.delta", "response.text.delta"):
                    delta = ev.get("delta", "")
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = round((now - t0) * 1000, 1)
                        if first_text_ts is None:
                            first_text_ts = now
                        last_text_ts = now
                        text_ts.append(now)
                        text_chunks += 1
                        text_parts.append(delta)
                elif et in ("response.reasoning_summary_text.delta", "response.reasoning.delta"):
                    delta = ev.get("delta", "")
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = round((now - t0) * 1000, 1)
                        reason_parts.append(delta)
                elif et == "response.output_item.done":
                    item = ev.get("item")
                    if isinstance(item, dict):
                        done_items.append(item)
                elif et == "response.completed":
                    saw_completed = True
                    r = ev.get("response") or {}
                    resp_id = r.get("id", "") or resp_id
                    model = r.get("model", "") or model
                    status_str = r.get("status", "completed")
                    service_tier = r.get("service_tier", "") or service_tier
                    usage = r.get("usage") or usage
                    if isinstance(r.get("output"), list):
                        completed_output = r["output"]
                elif et in ("response.failed", "error"):
                    err_obj = ev.get("error") or (ev.get("response") or {}).get("error") or ev
                    stream_error = json.dumps(err_obj, ensure_ascii=False)[:400]

            total_ms = round((time.monotonic() - t0) * 1000, 1)
            gen_ms = round(max(total_ms - (ttft_ms or 0.0), 0.0), 1) if ttft_ms is not None else None
            text_span_ms = (
                round((last_text_ts - first_text_ts) * 1000, 1)
                if (first_text_ts is not None and last_text_ts is not None)
                else 0.0
            )
            gaps_ms = [(text_ts[i] - text_ts[i - 1]) * 1000.0 for i in range(1, len(text_ts))]
            fast_gap_ratio = round(sum(1 for g in gaps_ms if g < 2.0) / len(gaps_ms), 3) if gaps_ms else 0.0
            p50_gap_ms = round(percentile(gaps_ms, 50), 2) if gaps_ms else None
            out_tok = int(usage.get("output_tokens") or 0)
            reason_tok = int(((usage.get("output_tokens_details") or {}).get("reasoning_tokens")) or 0)
            text_out_tok = max(out_tok - reason_tok, 0)
            gen_sec = max((gen_ms or total_ms) / 1000.0, 0.001)
            tps = round(out_tok / gen_sec, 1) if out_tok > 0 else None
            text_tps = (
                round(text_out_tok / (text_span_ms / 1000.0), 1)
                if (text_out_tok > 0 and text_span_ms >= 50.0)
                else tps
            )

            full_text = "".join(text_parts)
            if not full_text and completed_output:
                full_text, _, _ = extract_responses_parts({"output": completed_output})
            full_reason = "".join(reason_parts)

            ok = (resp.status == 200) and saw_completed and (stream_error is None)
            err_type = None
            if stream_error:
                err_type = "server_is_overloaded" if "server_is_overloaded" in stream_error.lower() else "in_stream_error"
            elif not saw_completed:
                err_type = "truncated_stream"

            return {
                "ok": ok,
                "status": resp.status,
                "error_type": err_type,
                "stream_error": stream_error,
                "total_ms": total_ms,
                "ttft_ms": ttft_ms,
                "gen_ms": gen_ms,
                "text_chunks": text_chunks,
                "text_span_ms": text_span_ms,
                "fast_gap_ratio": fast_gap_ratio,
                "p50_gap_ms": p50_gap_ms,
                "text_out_tokens": text_out_tok,
                "tps": tps,
                "text_tps": text_tps,
                "id": resp_id,
                "id_prefix": id_prefix(resp_id),
                "model": model,
                "service_tier": service_tier or None,
                "stop_reason": status_str,
                "saw_terminal": saw_completed,
                "usage": usage,
                "reasoning_tokens": reason_tok,
                "text": full_text,
                "zero_width": scan_zero_width(full_text + full_reason),
                "done_items": done_items,
                "completed_output": completed_output,
                "headers_sample": {
                    k: v
                    for k, v in resp_headers.items()
                    if any(p in k for p in ("request-id", "openai", "x-codex", "cf-ray", "server"))
                },
            }
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8", errors="replace") if e.fp else ""
        finally:
            e.close()
        rh = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return {
            "ok": False,
            "status": e.code,
            "error_type": classify_error(e.code, rh, raw),
            "total_ms": round((time.monotonic() - t0) * 1000, 1),
            "ttft_ms": ttft_ms,
            "gen_ms": None,
            "tps": None,
            "raw": raw[:800],
        }
    except Exception as e:
        return {
            "ok": False,
            "status": 0,
            "error_type": "network_error",
            "total_ms": round((time.monotonic() - t0) * 1000, 1),
            "ttft_ms": ttft_ms,
            "gen_ms": None,
            "tps": None,
            "raw": str(e)[:400],
        }


def extract_responses_parts(body: dict[str, Any] | None) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    if not body or not isinstance(body.get("output"), list):
        return "", [], []
    texts, reasonings, calls = [], [], []
    for item in body["output"]:
        if not isinstance(item, dict):
            continue
        itype = item.get("type")
        if itype == "message":
            for blk in item.get("content") or []:
                if isinstance(blk, dict) and blk.get("type") in ("output_text", "text"):
                    texts.append(blk.get("text", ""))
        elif itype == "reasoning":
            reasonings.append(item)
        elif itype == "function_call":
            calls.append(item)
    if not texts and isinstance(body.get("output_text"), str):
        texts.append(body["output_text"])
    return "".join(texts), reasonings, calls


def add_usage(totals: dict[str, int], usage: dict[str, Any] | None) -> None:
    if not isinstance(usage, dict):
        return
    totals["input_tokens"] += max(0, int(usage.get("input_tokens") or 0))
    totals["output_tokens"] += max(0, int(usage.get("output_tokens") or 0))
    totals["cached_tokens"] += max(0, int(((usage.get("input_tokens_details") or {}).get("cached_tokens")) or 0))
    totals["reasoning_tokens"] += max(0, int(((usage.get("output_tokens_details") or {}).get("reasoning_tokens")) or 0))


def build_long_developer_prompt(target_words: int = 1400) -> str:
    run_tag = secrets.token_hex(6)
    sections = [f"[AuditRun {run_tag}] Prompt cache baseline technical specification."]
    for i in range(1, 36):
        sections.append(
            f"[Section {i:02d}] Distributed API gateway reliability rule {i}: "
            f"Preserve byte-identical developer prefix across turns, avoid reordering JSON tool keys "
            f"or escaping angle brackets on proxy forwarding, retain stateless reasoning items "
            f"including encrypted_content when store is false, and avoid buffering SSE streams."
        )
    text = "\n".join(sections)
    while len(text.split()) < target_words:
        text += "\n" + sections[len(text) % len(sections)]
    return text


def build_haystack(blocks_per_half: int) -> tuple[str, str, str, str]:
    n_head = f"H-{secrets.token_hex(3).upper()}"
    n_mid = f"M-{secrets.token_hex(3).upper()}"
    n_tail = f"T-{secrets.token_hex(3).upper()}"
    filler = (
        "Log line: service=api-gateway region=us-east-1 status=200 latency_ms=42 "
        "route=/v1/responses protocol=native keepalive=true buffer=off.\n"
    )
    half_block = filler * blocks_per_half
    haystack = (
        f"KEY_HEAD={n_head}\n"
        + half_block
        + f"KEY_MID={n_mid}\n"
        + half_block
        + f"KEY_TAIL={n_tail}\n"
        + "Extract KEY_HEAD, KEY_MID, and KEY_TAIL from the log above. "
        + 'Reply ONLY with compact JSON: {"head":"...","mid":"...","tail":"..."}'
    )
    return haystack, n_head, n_mid, n_tail


def tamper_ciphertext(cipher: str) -> str:
    """Mutate the middle of an encrypted_content string while preserving prefix & length."""
    if len(cipher) < 24:
        return "gAAAAAB_TAMPERED_" + secrets.token_hex(24)
    chars = list(cipher)
    mid = len(chars) // 2
    for offset in range(-6, 6):
        idx = mid + offset
        if 8 <= idx < len(chars) - 4:
            ch = chars[idx]
            chars[idx] = "B" if ch != "B" else "C"
    return "".join(chars)


def compute_tokenizer_stats(tok_counts: dict[str, int | None]) -> tuple[float | None, float | None]:
    if not all(isinstance(tok_counts.get(k), int) for k in ("short", "medium", "long")):
        return None, None
    m_in = tok_counts["medium"]
    l_in = tok_counts["long"]
    assert isinstance(m_in, int) and isinstance(l_in, int)
    delta_ml = l_in - m_in
    unit_body = delta_ml / 2.0
    hidden_offset = round(m_in - unit_body, 1)
    slope = round(delta_ml / EXPECTED_GPT_DELTA_ML, 3)
    return hidden_offset, slope


def status_badge(status: str, use_color: bool) -> str:
    if not use_color:
        return f"[{status}]"
    colors = {
        "PASS": "\033[32m",
        "WARN": "\033[33m",
        "FAIL": "\033[31m",
        "SKIP": "\033[90m",
    }
    reset = "\033[0m"
    return f"{colors.get(status, '')}[{status}]{reset}"


def maybe_add_tier(payload: dict[str, Any], service_tier: str | None) -> dict[str, Any]:
    if service_tier:
        payload["service_tier"] = service_tier
    return payload


def run_quick(args: argparse.Namespace, base_url: str, api_key: str) -> int:
    use_color = (not args.no_color) and sys.stdout.isatty()
    ua = args.user_agent
    req_tier = normalize_tier_name(args.service_tier)
    expect_tier = normalize_tier_name(args.expect_tier) or req_tier
    totals = {"input_tokens": 0, "output_tokens": 0, "cached_tokens": 0, "reasoning_tokens": 0}
    results: dict[str, Any] = {}
    verdicts: dict[str, str] = {}

    print(f"=== gpt-relay-audit v{VERSION} (quick) ===")
    print(f"time_utc    : {iso_now()}")
    print(f"endpoint    : {normalize_responses_url(base_url)}")
    print(f"model       : {args.model}")
    if req_tier:
        print(f"req_tier    : {req_tier}")
    if expect_tier:
        print(f"expect_tier : {expect_tier}")
    print("-" * 72, flush=True)

    # 1. Native /v1/responses & Instructions Fidelity
    nonce = f"ANCHOR-{secrets.token_hex(4).upper()}"
    sys_prompt = f"You are a strict verification assistant. Anchor token: {nonce}. Echo the anchor and shell command requested."
    user_msg = 'Reply ONLY with compact JSON: {"anchor":"<anchor from instructions>","cmd":"git status --short && python3 --version","ok":true}'
    r1 = post_responses_json(
        base_url,
        api_key,
        maybe_add_tier(
            {
                "model": args.model,
                "store": False,
                "instructions": sys_prompt,
                "input": user_msg,
                "reasoning": {"effort": "low"},
                "max_output_tokens": 256,
            },
            req_tier,
        ),
        user_agent=ua,
    )
    t1_txt, _, _ = extract_responses_parts(r1.get("body"))
    add_usage(totals, (r1.get("body") or {}).get("usage"))
    body1 = r1.get("body") or {}
    id_pref = id_prefix(body1.get("id", ""))
    model_ret = body1.get("model", "")
    nonce_ok = nonce in t1_txt
    kw_ok = ("git status" in t1_txt) and ("python3" in t1_txt)
    zw1 = scan_zero_width(t1_txt)
    if (not r1["ok"]) or (not nonce_ok) or bool(zw1):
        v1 = "FAIL"
    elif id_pref != "resp_" or not kw_ok:
        v1 = "WARN"
    else:
        v1 = "PASS"
    verdicts["1_native_responses"] = v1
    results["1_native_responses"] = {
        "verdict": v1,
        "status": r1["status"],
        "elapsed_ms": r1["elapsed_ms"],
        "id_prefix": id_pref,
        "model_returned": model_ret,
        "service_tier": body1.get("service_tier"),
        "instructions_anchor_preserved": nonce_ok,
        "keywords_preserved": kw_ok,
        "zero_width": zw1,
        "raw_error": None if r1["ok"] else r1.get("raw"),
    }
    print(
        f"{status_badge(v1, use_color)} [1/8] native_responses: "
        f"http={r1['status']} id={id_pref} model={model_ret} "
        f"anchor={nonce_ok} kw={kw_ok} zw={len(zw1)} ({r1['elapsed_ms']}ms)",
        flush=True,
    )

    # 2. Stateless encrypted_content Roundtrip & Tamper Rejection
    enc_cache_key = f"gpt-audit-enc-{secrets.token_hex(6)}"
    t2_payload = maybe_add_tier(
        {
            "model": args.model,
            "store": False,
            "prompt_cache_key": enc_cache_key,
            "include": ["reasoning.encrypted_content"],
            "reasoning": {"effort": args.effort},
            "input": [{"role": "user", "content": PUZZLE_PROMPT}],
            "max_output_tokens": 1536,
        },
        req_tier,
    )
    rt1 = sse_responses(base_url, api_key, t2_payload, user_agent=ua)
    add_usage(totals, rt1.get("usage"))

    done_reasonings = [it for it in (rt1.get("done_items") or []) if it.get("type") == "reasoning"]
    comp_reasonings = [it for it in (rt1.get("completed_output") or []) if it.get("type") == "reasoning"]
    sse_done_enc = next((it.get("encrypted_content") for it in done_reasonings if it.get("encrypted_content")), None)
    comp_enc = next((it.get("encrypted_content") for it in comp_reasonings if it.get("encrypted_content")), None)
    replay_output = rt1.get("completed_output") or rt1.get("done_items") or []
    enc_val = sse_done_enc or comp_enc
    ans_ok = PUZZLE_ANSWER in (rt1.get("text") or "")

    valid_rt_status = 0
    valid_rt_ok = False
    valid_rt_err: str | None = None
    tamper_status = 0
    tamper_rejected = False
    tamper_err: str | None = None
    tamper_err_type: str | None = None

    if rt1["ok"] and enc_val and replay_output:
        valid_input: list[Any] = [{"role": "user", "content": PUZZLE_PROMPT}]
        valid_input.extend(copy.deepcopy(replay_output))
        valid_input.append({"role": "user", "content": "Reply ONLY with the FINAL integer from your previous turn."})

        rv = post_responses_json(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "prompt_cache_key": enc_cache_key,
                    "include": ["reasoning.encrypted_content"],
                    "reasoning": {"effort": "low"},
                    "input": valid_input,
                    "max_output_tokens": 128,
                },
                req_tier,
            ),
            user_agent=ua,
        )
        add_usage(totals, (rv.get("body") or {}).get("usage"))
        valid_rt_status = rv["status"]
        valid_rt_ok = rv["ok"]
        if not rv["ok"]:
            valid_rt_err = (rv.get("raw") or "")[:300]

        tampered_input = copy.deepcopy(valid_input)
        for item in tampered_input:
            if isinstance(item, dict) and item.get("type") == "reasoning" and item.get("encrypted_content"):
                item["encrypted_content"] = tamper_ciphertext(item["encrypted_content"])

        rtamp = post_responses_json(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "prompt_cache_key": enc_cache_key,
                    "include": ["reasoning.encrypted_content"],
                    "reasoning": {"effort": "low"},
                    "input": tampered_input,
                    "max_output_tokens": 128,
                },
                req_tier,
            ),
            user_agent=ua,
        )
        if rtamp["ok"]:
            add_usage(totals, (rtamp.get("body") or {}).get("usage"))
        tamper_status = rtamp["status"]
        tamper_err_type = rtamp.get("error_type")
        # Strictly accept HTTP 400/422 validation rejection; exclude rate-limit/auth/policy/quota errors.
        tamper_rejected = (
            (not rtamp["ok"])
            and (rtamp["status"] in (400, 422))
            and (tamper_err_type not in ("content_policy_400", "quota_400"))
        )
        tamper_err = (rtamp.get("raw") or "")[:300] if not rtamp["ok"] else None

    if (not rt1["ok"]) or (not enc_val) or (not valid_rt_ok) or (not tamper_rejected):
        v2 = "FAIL"
    elif (not sse_done_enc) or (not ans_ok) or (rt1.get("reasoning_tokens", 0) == 0 and args.effort in ("medium", "high", "xhigh")):
        v2 = "WARN"
    else:
        v2 = "PASS"

    verdicts["2_encrypted_content"] = v2
    results["2_encrypted_content"] = {
        "verdict": v2,
        "turn1_ok": rt1["ok"],
        "turn1_status": rt1["status"],
        "reasoning_tokens": rt1.get("reasoning_tokens", 0),
        "puzzle_answer_ok": ans_ok,
        "sse_item_done_encrypted_len": len(sse_done_enc) if sse_done_enc else 0,
        "completed_encrypted_len": len(comp_enc) if comp_enc else 0,
        "valid_roundtrip_status": valid_rt_status,
        "valid_roundtrip_ok": valid_rt_ok,
        "valid_roundtrip_error": valid_rt_err,
        "tamper_probe_status": tamper_status,
        "tamper_error_type": tamper_err_type,
        "tamper_rejected_400": tamper_rejected,
        "tamper_error_sample": tamper_err,
    }
    if tamper_rejected:
        tamper_note = f"tamper_http={tamper_status}(rejected)"
    elif tamper_status == 200:
        tamper_note = "tamper_http=200(SILENT_PASS!)"
    else:
        tamper_note = f"tamper_http={tamper_status}(UNEXPECTED_{tamper_err_type or 'ERROR'})"
    print(
        f"{status_badge(v2, use_color)} [2/8] encrypted_content: "
        f"sse_done_len={len(sse_done_enc) if sse_done_enc else 0} "
        f"valid_rt={valid_rt_status} {tamper_note} "
        f"rtok={rt1.get('reasoning_tokens', 0)} ans_ok={ans_ok}",
        flush=True,
    )
    if tamper_err and tamper_rejected:
        clean_err = tamper_err.replace("\n", " ")[:180]
        print(f"       tamper 400 detail: {clean_err}", flush=True)

    # 3. Hidden Prompt Injection & 3-Tier Token Slope
    tok_counts: dict[str, int | None] = {}
    for label, txt in TOK_PROBES:
        rp = post_responses_json(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "input": txt,
                    "reasoning": {"effort": "low"},
                    "max_output_tokens": 32,
                },
                req_tier,
            ),
            user_agent=ua,
        )
        u = (rp.get("body") or {}).get("usage") or {}
        add_usage(totals, u)
        tok_counts[label] = u.get("input_tokens") if rp["ok"] else None
    hidden_off, slope = compute_tokenizer_stats(tok_counts)
    if hidden_off is None or slope is None:
        v3 = "FAIL"
        inj_class = "probe_failed"
    elif hidden_off > 500:
        v3 = "FAIL"
        inj_class = "heavy_prompt_injection"
    elif hidden_off > 40 or not (0.85 <= slope <= 1.15):
        v3 = "WARN"
        inj_class = "moderate_wrapper_or_tool_overhead" if hidden_off > 40 else "abnormal_token_slope"
    else:
        v3 = "PASS"
        inj_class = "clean_zero_injection"
    verdicts["3_prompt_injection"] = v3
    results["3_prompt_injection"] = {
        "verdict": v3,
        "vector": tok_counts,
        "estimated_hidden_offset_tokens": hidden_off,
        "slope_vs_156": slope,
        "classification": inj_class,
    }
    print(
        f"{status_badge(v3, use_color)} [3/8] prompt_injection: "
        f"vec={tok_counts.get('short')}/{tok_counts.get('medium')}/{tok_counts.get('long')} "
        f"offset~={hidden_off} slope={slope} ({inj_class})",
        flush=True,
    )

    # 4. Prompt Cache 2-Turn Hit Rate (GPT-6.2+ developer role + prompt_cache_key)
    long_dev = build_long_developer_prompt()
    cache_key = f"gpt-audit-{secrets.token_hex(6)}"
    rc1 = post_responses_json(
        base_url,
        api_key,
        maybe_add_tier(
            {
                "model": args.model,
                "store": False,
                "prompt_cache_key": cache_key,
                "reasoning": {"effort": "low"},
                "max_output_tokens": 64,
                "input": [
                    {"role": "developer", "content": long_dev},
                    {"role": "user", "content": "Reply OK only."},
                ],
            },
            req_tier,
        ),
        user_agent=ua,
    )
    u1 = (rc1.get("body") or {}).get("usage") or {}
    c1_txt, _, _ = extract_responses_parts(rc1.get("body"))
    add_usage(totals, u1)
    if rc1["ok"] and args.cache_wait > 0:
        time.sleep(args.cache_wait)
    rc2 = post_responses_json(
        base_url,
        api_key,
        maybe_add_tier(
            {
                "model": args.model,
                "store": False,
                "prompt_cache_key": cache_key,
                "reasoning": {"effort": "low"},
                "max_output_tokens": 64,
                "input": [
                    {"role": "developer", "content": long_dev},
                    {"role": "user", "content": "Reply OK only."},
                    {"role": "assistant", "content": c1_txt or "OK"},
                    {"role": "user", "content": "Reply OK-2 only."},
                ],
            },
            req_tier,
        ),
        user_agent=ua,
    )
    u2 = (rc2.get("body") or {}).get("usage") or {}
    add_usage(totals, u2)
    in1 = int(u1.get("input_tokens") or 0)
    cr2 = int(((u2.get("input_tokens_details") or {}).get("cached_tokens")) or 0)
    hit_ratio = round(cr2 / in1, 3) if in1 > 0 else 0.0
    if (not rc1["ok"]) or (not rc2["ok"]) or cr2 == 0:
        v4 = "FAIL"
    elif hit_ratio < 0.70:
        v4 = "WARN"
    else:
        v4 = "PASS"
    verdicts["4_prompt_cache"] = v4
    results["4_prompt_cache"] = {
        "verdict": v4,
        "turn1_ok": rc1["ok"],
        "turn2_ok": rc2["ok"],
        "turn1_input_tokens": in1,
        "turn2_cached_tokens": cr2,
        "hit_ratio": hit_ratio,
        "wait_sec": args.cache_wait,
    }
    print(
        f"{status_badge(v4, use_color)} [4/8] prompt_cache: "
        f"t1_in={in1} t2_cached={cr2} ratio={hit_ratio * 100:.1f}% (wait={args.cache_wait}s)",
        flush=True,
    )

    # 5. Function Call 2-Turn Roundtrip
    metric_val = str(random.randint(1111, 9999))
    tool_cache_key = f"gpt-audit-tool-{secrets.token_hex(6)}"
    tools_def = [
        {
            "type": "function",
            "name": "get_service_metric",
            "description": "Read a numeric telemetry metric for a service.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string"},
                    "metric": {"type": "string"},
                },
                "required": ["service", "metric"],
            },
        }
    ]
    prompt_t1 = (
        "Call get_service_metric once with service='api-gateway' and metric='p99_latency_ms'. "
        "Do not guess. After receiving the tool output, reply with the exact raw integer value only (no commas, no extra tool calls)."
    )
    rtool1 = post_responses_json(
        base_url,
        api_key,
        maybe_add_tier(
            {
                "model": args.model,
                "store": False,
                "prompt_cache_key": tool_cache_key,
                "include": ["reasoning.encrypted_content"],
                "reasoning": {"effort": "low"},
                "input": prompt_t1,
                "tools": tools_def,
                "max_output_tokens": 512,
            },
            req_tier,
        ),
        user_agent=ua,
    )
    _, t1_reasonings, fcalls = extract_responses_parts(rtool1.get("body"))
    add_usage(totals, (rtool1.get("body") or {}).get("usage"))
    call_valid = bool(fcalls and fcalls[0].get("name") == "get_service_metric")
    t2_ok, t2_used = False, False
    t2_txt = ""
    t2_extra_calls = 0
    t2_err: str | None = None
    if rtool1["ok"] and call_valid:
        fc = fcalls[0]
        call_id = fc.get("call_id") or fc.get("id") or ""
        t2_input: list[Any] = [{"role": "user", "content": prompt_t1}]
        t2_input.extend(t1_reasonings)
        t2_input.append(fc)
        t2_input.append(
            {
                "type": "function_call_output",
                "call_id": call_id,
                "output": json.dumps({"service": "api-gateway", "p99_latency_ms": metric_val}),
            }
        )
        rtool2 = post_responses_json(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "prompt_cache_key": tool_cache_key,
                    "reasoning": {"effort": "low"},
                    "input": t2_input,
                    "tools": tools_def,
                    "max_output_tokens": 256,
                },
                req_tier,
            ),
            user_agent=ua,
        )
        add_usage(totals, (rtool2.get("body") or {}).get("usage"))
        t2_txt, _, t2_fcalls = extract_responses_parts(rtool2.get("body"))
        t2_ok = rtool2["ok"]
        t2_extra_calls = len(t2_fcalls)
        t2_used = metric_val in t2_txt.replace(",", "")
        if not rtool2["ok"]:
            t2_err = (rtool2.get("raw") or "")[:300]
    v5 = "PASS" if (rtool1["ok"] and call_valid and t2_ok and t2_used) else "FAIL"
    verdicts["5_tool_roundtrip"] = v5
    results["5_tool_roundtrip"] = {
        "verdict": v5,
        "turn1_ok": rtool1["ok"],
        "call_valid": call_valid,
        "turn2_ok": t2_ok,
        "tool_result_used": t2_used,
        "expected_value": metric_val,
        "turn2_text_sample": t2_txt[:200],
        "turn2_extra_tool_calls": t2_extra_calls,
        "turn2_error": t2_err,
    }
    t2_detail = f" extra_calls={t2_extra_calls}" if t2_extra_calls else ""
    print(
        f"{status_badge(v5, use_color)} [5/8] tool_roundtrip: "
        f"t1_ok={rtool1['ok']} call_valid={call_valid} t2_ok={t2_ok} result_used={t2_used}{t2_detail}",
        flush=True,
    )
    if not t2_used and t2_ok:
        print(f"       turn2 sample (expected {metric_val}): {t2_txt.replace(chr(10), ' ')[:160]}", flush=True)

    # 6. Long-Context Head/Mid/Tail Needle Recall
    if args.haystack_blocks <= 0:
        v6 = "SKIP"
        verdicts["6_context_recall"] = v6
        results["6_context_recall"] = {"verdict": "SKIP"}
        print(f"{status_badge(v6, use_color)} [6/8] context_recall: skipped (--haystack-blocks 0)", flush=True)
    else:
        haystack, nh, nm, nt = build_haystack(args.haystack_blocks)
        rtr = post_responses_json(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "reasoning": {"effort": "low"},
                    "input": haystack,
                    "max_output_tokens": 256,
                },
                req_tier,
            ),
            user_agent=ua,
        )
        tr_txt, _, _ = extract_responses_parts(rtr.get("body"))
        u_tr = (rtr.get("body") or {}).get("usage") or {}
        add_usage(totals, u_tr)
        h_ok, m_ok, t_ok = (nh in tr_txt), (nm in tr_txt), (nt in tr_txt)
        v6 = "PASS" if (rtr["ok"] and h_ok and m_ok and t_ok) else "FAIL"
        verdicts["6_context_recall"] = v6
        results["6_context_recall"] = {
            "verdict": v6,
            "ok": rtr["ok"],
            "input_tokens": u_tr.get("input_tokens"),
            "head": h_ok,
            "mid": m_ok,
            "tail": t_ok,
        }
        print(
            f"{status_badge(v6, use_color)} [6/8] context_recall: "
            f"in_tok={u_tr.get('input_tokens')} head={h_ok} mid={m_ok} tail={t_ok}",
            flush=True,
        )

    # 7. SSE Stream, service_tier, Fake-Stream/Buffering & Clean Text TPS
    rsse = sse_responses(
        base_url,
        api_key,
        maybe_add_tier(
            {
                "model": args.model,
                "store": False,
                "reasoning": {"effort": "low"},
                "input": (
                    "Write 12 concise technical bullet points (one sentence each) explaining "
                    "HTTP/2 flow control, TCP keepalive, and SSE framing for LLM API gateways."
                ),
                "max_output_tokens": 600,
            },
            req_tier,
        ),
        user_agent=ua,
    )
    add_usage(totals, rsse.get("usage"))
    got_tier = normalize_tier_name(rsse.get("service_tier"))
    tier_match = True if not expect_tier else (got_tier == expect_tier)
    out_tok = int((rsse.get("usage") or {}).get("output_tokens") or 0)
    text_out_tok = int(rsse.get("text_out_tokens") or max(out_tok - int(rsse.get("reasoning_tokens") or 0), 0))
    chunks = int(rsse.get("text_chunks") or 0)
    span_ms = float(rsse.get("text_span_ms") or 0.0)
    fast_gap_ratio = float(rsse.get("fast_gap_ratio") or 0.0)
    fake_stream, fake_reason = detect_buffered_stream(
        ok=bool(rsse["ok"]),
        output_tokens=out_tok,
        text_out_tokens=text_out_tok,
        text_chunks=chunks,
        text_span_ms=span_ms,
        ttft_ms=rsse.get("ttft_ms"),
        fast_gap_ratio=fast_gap_ratio,
        text_tps=rsse.get("text_tps"),
        service_tier=rsse.get("service_tier"),
    )
    ultrafast_slow = bool(
        rsse["ok"]
        and (not fake_stream)
        and (got_tier == "ultrafast" or expect_tier == "ultrafast")
        and text_out_tok >= 80
        and isinstance(rsse.get("text_tps"), (int, float))
        and float(rsse["text_tps"]) < 180.0
    )
    if (not rsse["ok"]) or (not tier_match):
        v7 = "FAIL"
    elif fake_stream or ultrafast_slow or bool(rsse.get("zero_width")):
        v7 = "WARN"
    else:
        v7 = "PASS"
    verdicts["7_stream_and_tier"] = v7
    results["7_stream_and_tier"] = {
        "verdict": v7,
        "ok": rsse["ok"],
        "status": rsse["status"],
        "service_tier": rsse.get("service_tier"),
        "expect_tier": expect_tier,
        "tier_match": tier_match,
        "ttft_ms": rsse.get("ttft_ms"),
        "gen_ms": rsse.get("gen_ms"),
        "tps": rsse.get("tps"),
        "text_tps": rsse.get("text_tps"),
        "output_tokens": out_tok,
        "text_out_tokens": text_out_tok,
        "reasoning_tokens": rsse.get("reasoning_tokens", 0),
        "text_chunks": chunks,
        "text_span_ms": span_ms,
        "fast_gap_ratio": fast_gap_ratio,
        "fake_stream_suspected": fake_stream,
        "fake_stream_reason": fake_reason,
        "ultrafast_speed_below_floor": ultrafast_slow,
        "saw_terminal": rsse.get("saw_terminal"),
        "zero_width": rsse.get("zero_width") or {},
        "raw_error": rsse.get("raw") or rsse.get("stream_error"),
    }
    extra_flag = ""
    if fake_stream and fake_reason:
        extra_flag += f"({fake_reason}, fast_gap={fast_gap_ratio*100:.0f}%)"
    if ultrafast_slow:
        extra_flag += " [ultrafast<180tok/s!]"
    print(
        f"{status_badge(v7, use_color)} [7/8] stream_and_tier: "
        f"tier={rsse.get('service_tier')} ttft={rsse.get('ttft_ms')}ms "
        f"text_tps={rsse.get('text_tps')} chunks={chunks} span={span_ms}ms "
        f"fake_stream={fake_stream}{extra_flag}",
        flush=True,
    )

    # 8. Short Concurrency Burst
    def _burst(idx: int) -> dict[str, Any]:
        return sse_responses(
            base_url,
            api_key,
            maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "reasoning": {"effort": "low"},
                    "input": f"Burst probe #{idx}: return {idx}*19 as compact JSON {{\"val\":<n>}}.",
                    "max_output_tokens": 128,
                },
                req_tier,
            ),
            user_agent=ua,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        bres = [f.result() for f in [ex.submit(_burst, i + 1) for i in range(args.concurrency)]]
    for r in bres:
        add_usage(totals, r.get("usage"))
    succ = sum(1 for r in bres if r["ok"])
    tiers_seen = sorted({str(r.get("service_tier") or "unknown") for r in bres if r["ok"]})
    tier_drift = bool(expect_tier and any(normalize_tier_name(t) != expect_tier for t in tiers_seen))
    if succ == args.concurrency and not tier_drift:
        v8 = "PASS"
    elif succ == 0:
        v8 = "FAIL"
    else:
        v8 = "WARN"
    verdicts["8_concurrency_burst"] = v8
    results["8_concurrency_burst"] = {
        "verdict": v8,
        "concurrency": args.concurrency,
        "succeeded": succ,
        "ttft_ms_list": [r.get("ttft_ms") for r in bres if r.get("ttft_ms") is not None],
        "service_tiers": tiers_seen,
        "errors": [r.get("error_type") for r in bres if not r["ok"]],
    }
    print(
        f"{status_badge(v8, use_color)} [8/8] concurrency_burst: "
        f"{succ}/{args.concurrency} ok ttft_ms={results['8_concurrency_burst']['ttft_ms_list']} tiers={tiers_seen}",
        flush=True,
    )

    # Summary
    pass_cnt = sum(1 for v in verdicts.values() if v == "PASS")
    warn_cnt = sum(1 for v in verdicts.values() if v == "WARN")
    fail_cnt = sum(1 for v in verdicts.values() if v == "FAIL")
    skip_cnt = sum(1 for v in verdicts.values() if v == "SKIP")
    print("-" * 72)
    print(
        f"SUMMARY: PASS={pass_cnt} WARN={warn_cnt} FAIL={fail_cnt} SKIP={skip_cnt} | "
        f"tokens(in={totals['input_tokens']} cached={totals['cached_tokens']} "
        f"out={totals['output_tokens']} reasoning={totals['reasoning_tokens']})"
    )

    report = {
        "tool": f"gpt-relay-audit/{VERSION}",
        "mode": "quick",
        "ts_utc": iso_now(),
        "endpoint": normalize_responses_url(base_url),
        "model": args.model,
        "req_tier": req_tier,
        "expect_tier": expect_tier,
        "summary": {"pass": pass_cnt, "warn": warn_cnt, "fail": fail_cnt, "skip": skip_cnt},
        "totals": totals,
        "checks": results,
    }
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Report saved to: {out_path}")

    return 0 if fail_cnt == 0 else 1


def summarize_soak_log(soak_log: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    with soak_log.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))

    total = len(rows)
    ok_rows = [r for r in rows if r.get("ok")]
    peak_rows = [r for r in rows if 12 <= int(r["ts_utc"][11:13]) < 16]  # UTC 12-16 == CST 20-24
    peak_ok = [r for r in peak_rows if r.get("ok")]

    ttfts = [float(r["ttft_ms"]) for r in ok_rows if isinstance(r.get("ttft_ms"), (int, float))]

    def _row_text_tps(r: dict[str, Any]) -> float | None:
        v = r.get("text_tps")
        if isinstance(v, (int, float)):
            return float(v)
        v2 = r.get("tps")
        return float(v2) if isinstance(v2, (int, float)) else None

    steady_tps_vals = [
        t for r in ok_rows
        if (not r.get("fake_stream_suspected")) and ((t := _row_text_tps(r)) is not None)
    ]
    all_tps_vals = [t for r in ok_rows if (t := _row_text_tps(r)) is not None]
    med_tps = statistics.median(steady_tps_vals) if steady_tps_vals else (statistics.median(all_tps_vals) if all_tps_vals else None)

    reason_vals = [int(r.get("reasoning_tokens") or 0) for r in ok_rows]
    zero_reason_cnt = sum(1 for x in reason_vals if x == 0)

    id_prefixes: dict[str, int] = {}
    models_seen: dict[str, int] = {}
    tiers_seen: dict[str, int] = {}
    errors: dict[str, int] = {}
    enc_present = 0
    logic_ok = 0
    buffered_cnt = 0
    truncated_cnt = 0
    zw_cnt = 0
    tps_drops: list[dict[str, Any]] = []
    tps_spikes: list[dict[str, Any]] = []

    for r in rows:
        if r.get("ok"):
            p = r.get("id_prefix") or "empty"
            id_prefixes[p] = id_prefixes.get(p, 0) + 1
            m = r.get("model") or "empty"
            models_seen[m] = models_seen.get(m, 0) + 1
            t = r.get("service_tier") or "none"
            tiers_seen[t] = tiers_seen.get(t, 0) + 1
            if (r.get("encrypted_content_len") or 0) > 0:
                enc_present += 1
            if r.get("logic_ok"):
                logic_ok += 1
            if r.get("fake_stream_suspected"):
                buffered_cnt += 1
            if r.get("stop_reason") == "incomplete":
                truncated_cnt += 1
            if r.get("zero_width"):
                zw_cnt += 1

            rtps = _row_text_tps(r)
            tout = int(r.get("text_out_tokens") or 0)
            if (not r.get("fake_stream_suspected")) and rtps is not None:
                is_uf = normalize_tier_name(r.get("service_tier")) == "ultrafast"
                if (is_uf and rtps < 150.0) or (med_tps and tout >= 15 and rtps < med_tps * 0.45):
                    tps_drops.append({
                        "probe": r.get("probe"),
                        "ts_utc": r.get("ts_utc"),
                        "tier": r.get("service_tier"),
                        "text_tps": rtps,
                        "median_text_tps": round(med_tps, 1) if med_tps else None,
                    })
                elif med_tps and tout >= 25 and rtps > med_tps * 2.2:
                    tps_spikes.append({
                        "probe": r.get("probe"),
                        "ts_utc": r.get("ts_utc"),
                        "tier": r.get("service_tier"),
                        "text_tps": rtps,
                        "median_text_tps": round(med_tps, 1),
                    })
        else:
            et = r.get("error_type") or f"http_{r.get('status', 0)}"
            errors[et] = errors.get(et, 0) + 1

    return {
        "soak_log": str(soak_log),
        "total_probes": total,
        "succeeded": len(ok_rows),
        "success_rate_pct": round(len(ok_rows) / total * 100, 2) if total else 0.0,
        "peak_utc_12_16_total": len(peak_rows),
        "peak_utc_12_16_success_rate_pct": round(len(peak_ok) / len(peak_rows) * 100, 2) if peak_rows else None,
        "ttft_ms_p50": round(percentile(ttfts, 50), 1) if ttfts else None,
        "ttft_ms_p95": round(percentile(ttfts, 95), 1) if ttfts else None,
        "ttft_ms_max": round(max(ttfts), 1) if ttfts else None,
        "steady_text_tps_p10": round(percentile(steady_tps_vals, 10), 1) if steady_tps_vals else None,
        "steady_text_tps_p50": round(percentile(steady_tps_vals, 50), 1) if steady_tps_vals else None,
        "steady_text_tps_p90": round(percentile(steady_tps_vals, 90), 1) if steady_tps_vals else None,
        "reasoning_tokens_stats": {
            "p50": round(percentile([float(x) for x in reason_vals], 50), 1) if reason_vals else None,
            "min": min(reason_vals) if reason_vals else None,
            "max": max(reason_vals) if reason_vals else None,
            "zero_count": zero_reason_cnt,
        },
        "id_prefixes": id_prefixes,
        "models_seen": models_seen,
        "service_tiers_seen": tiers_seen,
        "encrypted_content_present": f"{enc_present}/{len(ok_rows)}",
        "logic_pass": f"{logic_ok}/{len(ok_rows)}",
        "truncated_stop_count": truncated_cnt,
        "buffered_stream_count": buffered_cnt,
        "tps_drop_anomalies": tps_drops,
        "tps_spike_anomalies": tps_spikes,
        "zero_width_hits": zw_cnt,
        "error_breakdown": errors,
    }


def run_soak(args: argparse.Namespace, base_url: str, api_key: str) -> int:
    ua = args.user_agent
    req_tier = normalize_tier_name(args.service_tier)
    soak_log = Path(args.soak_log)
    soak_log.parent.mkdir(parents=True, exist_ok=True)
    if soak_log.exists() and soak_log.stat().st_size > 0:
        print(f"WARNING: appending to existing log: {soak_log}", flush=True)

    stop_requested = False

    def _handle_stop(signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True
        print(f"\n[{iso_now()}] Received signal {signum}; printing summary and exiting...", flush=True)

    prev_term = signal.signal(signal.SIGTERM, _handle_stop)
    prev_int = signal.signal(signal.SIGINT, _handle_stop)

    start_ts = time.monotonic()
    probe_idx = 0
    print(
        f"=== gpt-relay-audit v{VERSION} (soak) ===\n"
        f"endpoint={normalize_responses_url(base_url)} model={args.model} "
        f"interval={args.interval}s duration={args.duration}s max_out={args.soak_max_tokens} log={soak_log}",
        flush=True,
    )

    try:
        while not stop_requested:
            probe_idx += 1
            a, b, c = random.randint(13, 89), random.randint(17, 97), random.randint(5, 49)
            expected = a * b + c
            nonce = secrets.token_hex(3).upper()
            payload = maybe_add_tier(
                {
                    "model": args.model,
                    "store": False,
                    "include": ["reasoning.encrypted_content"],
                    "reasoning": {"effort": args.effort},
                    "instructions": f"Verification probe {nonce}. Show brief work accurately.",
                    "input": (
                        f"Verify ({a} * {b} + {c}) in 5 concise bullet points (including partial products, sum, "
                        f"and remainder modulo 97), then end with a single line of compact JSON: "
                        f'{{"nonce":"{nonce}","answer":<integer>}}'
                    ),
                    "max_output_tokens": args.soak_max_tokens,
                },
                req_tier,
            )
            res = sse_responses(base_url, api_key, payload, user_agent=ua)
            done_enc = next(
                (it.get("encrypted_content") for it in (res.get("done_items") or []) if it.get("type") == "reasoning" and it.get("encrypted_content")),
                None,
            )
            comp_enc = next(
                (it.get("encrypted_content") for it in (res.get("completed_output") or []) if it.get("type") == "reasoning" and it.get("encrypted_content")),
                None,
            )
            enc = done_enc or comp_enc
            txt = res.get("text") or ""
            logic_ok = (str(expected) in txt) and (nonce in txt)
            out_tok = int((res.get("usage") or {}).get("output_tokens") or 0)
            text_out_tok = int(res.get("text_out_tokens") or max(out_tok - int(res.get("reasoning_tokens") or 0), 0))
            chunks = int(res.get("text_chunks") or 0)
            span_ms = float(res.get("text_span_ms") or 0.0)
            fast_gap_ratio = float(res.get("fast_gap_ratio") or 0.0)
            fake_stream, fake_reason = detect_buffered_stream(
                ok=bool(res["ok"]),
                output_tokens=out_tok,
                text_out_tokens=text_out_tok,
                text_chunks=chunks,
                text_span_ms=span_ms,
                ttft_ms=res.get("ttft_ms"),
                fast_gap_ratio=fast_gap_ratio,
                text_tps=res.get("text_tps"),
                service_tier=res.get("service_tier"),
            )

            record = {
                "probe": probe_idx,
                "ts_utc": iso_now(),
                "ok": res["ok"],
                "status": res["status"],
                "stop_reason": res.get("stop_reason"),
                "error_type": res.get("error_type"),
                "ttft_ms": res.get("ttft_ms"),
                "gen_ms": res.get("gen_ms"),
                "total_ms": res.get("total_ms"),
                "tps": res.get("tps"),
                "text_tps": res.get("text_tps"),
                "text_out_tokens": text_out_tok,
                "text_chunks": chunks,
                "text_span_ms": span_ms,
                "fast_gap_ratio": fast_gap_ratio,
                "fake_stream_suspected": fake_stream,
                "fake_stream_reason": fake_reason,
                "id_prefix": res.get("id_prefix"),
                "model": res.get("model"),
                "service_tier": res.get("service_tier"),
                "encrypted_content_len": len(enc) if enc else 0,
                "reasoning_tokens": res.get("reasoning_tokens", 0),
                "logic_ok": logic_ok,
                "zero_width": res.get("zero_width") or {},
                "usage": res.get("usage") or {},
                "raw_error": None if res["ok"] else ((res.get("raw") or res.get("stream_error") or "")[:300] or None),
            }
            with soak_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()

            print(
                f"[{record['ts_utc']}] #{probe_idx} ok={record['ok']} http={record['status']} "
                f"tier={record['service_tier']} ttft={record['ttft_ms']}ms text_tps={record['text_tps']} "
                f"enc={record['encrypted_content_len']}B rtok={record['reasoning_tokens']} "
                f"logic={logic_ok} buf={fake_stream} err={record['error_type']}",
                flush=True,
            )

            if stop_requested:
                break
            if args.max_probes and probe_idx >= args.max_probes:
                break
            if (time.monotonic() - start_ts) + args.interval > args.duration:
                break
            sleep_end = time.monotonic() + args.interval
            while not stop_requested and time.monotonic() < sleep_end:
                time.sleep(min(sleep_end - time.monotonic(), 1.0))
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        if soak_log.exists() and soak_log.stat().st_size > 0:
            summary = summarize_soak_log(soak_log)
            print("\n=== Soak Summary ===", flush=True)
            print(json.dumps(summary, indent=2, ensure_ascii=False), flush=True)
            if args.out:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Audit OpenAI /v1/responses relays for gateway & protocol-layer degradation (ciphertext loss, prompt injection, cache breaks, tier/stream buffering).",
    )
    p.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL") or os.environ.get("API_BASE_URL", ""), help="Relay base URL (or set OPENAI_BASE_URL).")
    p.add_argument("--model", default="gpt-6.2-sol", help="Target GPT model ID (default: gpt-6.2-sol).")
    p.add_argument("--mode", choices=["quick", "soak"], default="quick", help="quick = 8 checks (~1 min); soak = periodic stability monitor.")
    p.add_argument("--service-tier", default="", help="Optional service_tier to pass in requests (e.g. default, priority, fast, ultrafast).")
    p.add_argument("--expect-tier", default="", help="Optional expected returned service_tier to assert (fast normalizes to priority).")
    p.add_argument("--effort", choices=["low", "medium", "high", "xhigh"], default="medium", help="Reasoning effort for check [2/8] and soak (default: medium).")
    p.add_argument("--cache-wait", type=float, default=5.0, help="Seconds between cache turn 1 and turn 2 (default: 5.0).")
    p.add_argument("--haystack-blocks", type=int, default=140, help="Log lines per half for ~10k needle recall (0 to skip; default: 140).")
    p.add_argument("--concurrency", type=int, default=3, help="Parallel SSE requests in check [8/8] (default: 3).")
    p.add_argument("--out", default="", help="Optional path to save full JSON report.")
    p.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help=f"Custom HTTP User-Agent header (default: {DEFAULT_USER_AGENT}).")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors for clean copy-paste.")

    # Soak options
    p.add_argument("--interval", type=float, default=1800.0, help="Seconds between soak probes (default: 1800 = 30 min).")
    p.add_argument("--duration", type=float, default=86400.0, help="Total soak duration in seconds (default: 86400 = 24h).")
    p.add_argument("--max-probes", type=int, default=0, help="Optional cap on number of soak probes.")
    p.add_argument("--soak-max-tokens", type=int, default=1536, help="max_output_tokens for soak probes (default: 1536).")
    p.add_argument("--soak-log", default="soak.jsonl", help="JSONL log path for soak mode (default: soak.jsonl).")
    p.add_argument("--summarize-only", action="store_true", help="Summarize an existing --soak-log without sending requests.")
    return p


def main() -> int:
    args = build_parser().parse_args()
    if args.summarize_only:
        log_path = Path(args.soak_log)
        if not log_path.exists():
            print(f"ERROR: soak log not found: {log_path}", file=sys.stderr)
            return 2
        print(json.dumps(summarize_soak_log(log_path), indent=2, ensure_ascii=False))
        return 0

    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("API_KEY", "")
    if not args.base_url or not api_key:
        print("ERROR: set OPENAI_BASE_URL (or --base-url) and OPENAI_API_KEY env var.", file=sys.stderr)
        return 2

    if args.mode == "quick":
        return run_quick(args, args.base_url, api_key)
    return run_soak(args, args.base_url, api_key)


if __name__ == "__main__":
    sys.exit(main())
