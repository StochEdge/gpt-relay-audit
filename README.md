# gpt-relay-audit

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies: none](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

原理解析与自测指南：https://docs.stochedge.com/audits/gpt-pseudo-degradation

零第三方依赖的单文件 Python 3 自检脚本，**重点排查 OpenAI `/v1/responses` 中转站网关与协议层导致的确定性“伪降智”**（协议退化、静默丢推理密文、隐形提示词注入、缓存失效、档位虚标与代理缓冲），同时排查 Token 虚报等计费异常。

> **定位与边界**：本工具主攻**网关与协议层可复现的确定性问题**，不以检测底层号池/官方服务端的概率性软降级（如服务端暗降路由、行为指纹评测）为主要目标；如需观测晚高峰掉速、切号或降档波动，可配合内置的 `--mode soak` 跨时段抽检。

- **纯本地运行**：API Key 仅从环境变量 `OPENAI_API_KEY` 读取，不接受命令行明文传参，不写入任何日志或报告，也不上传外部服务器。
- **零依赖、可审计**：仅使用 Python 3.9+ 标准库，直接打开 [`gpt_audit.py`](gpt_audit.py) 即可审阅全部发包逻辑。

---

## 重点排查的 4 类网关 / 协议层“伪降智”

1. **协议层退化**：客户端仍在调老接口 `/v1/chat/completions`，或网关在转发 `/v1/responses` 时丢字段，导致无状态多轮下缺少 `encrypted_content` 与 `prompt_cache_key`。
2. **静默丢失推理密文（`encrypted_content`）**：在 `store: false` 下，网关出站 SSE `response.output_item.done` 漏吐密文、入站反序列化丢弃密文，或转发重试时将密文静默剥离（全过程返回 `HTTP 200`，零报错但多轮推理失忆）。
3. **提示词与前缀层破坏**：未传顶层 `instructions` 时被网关注入 4,000–5,000+ token 默认模板；或反序列化重排 `tools` 键、转义 `<`/`>` 破坏字节级前缀一致，按 OpenAI 官方文档会同时导致缓存失效和后续推理项被丢弃。
4. **档位虚标与代理整包缓冲**：宣称 `fast`（返回 `priority`）或 `ultrafast` 实测返回 `default` 或低速伪装，以及中间代理整包缓冲导致长等待后集中倾泻的假流式。

---

## 快速开始

```bash
export OPENAI_BASE_URL="https://your-relay.example.com/v1"
export OPENAI_API_KEY="sk-..."

# 1. 单次全套 8 项检测（约 1 分钟）
python3 gpt_audit.py --model gpt-6.2-sol

# 2. 校验加速档位（fast 自动对齐为响应字段 priority）
python3 gpt_audit.py --model gpt-6.2-sol --expect-tier priority
python3 gpt_audit.py --model gpt-6.2-sol --expect-tier ultrafast

# 3. 保存完整 JSON 报告，或关闭终端配色方便粘贴
python3 gpt_audit.py --model gpt-6.2-sol --no-color --out report.json

# 4. 24 小时低频抽检（每 30 分钟 1 次，覆盖晚高峰）
python3 gpt_audit.py --mode soak --model gpt-6.2-sol --interval 1800 --duration 86400 --soak-log soak.jsonl

# 随时汇总当前抽检日志
python3 gpt_audit.py --summarize-only --soak-log soak.jsonl
```

---

## 8 项检测说明

| 编号 | 检测项 | 测什么 | 如何判读 |
| --- | --- | --- | --- |
| `1/8` | `native_responses` | `/v1/responses` 原生接口、`resp_` ID、`instructions` 随机锚点、关键词保真与零宽字符 | `FAIL` 表示指令被吞或夹带零宽字符；非 `resp_` 前缀提示可能经过协议转译 |
| `2/8` | `encrypted_content` | **推理密文双向回传 + 篡改验真**：在同一 `prompt_cache_key` 粘性会话及 `store: false` 下，检查 SSE `response.output_item.done` 是否吐出 `encrypted_content`；第 2 轮原样回传（应 `200`）；再篡改密文发一次（真透传必拒 `400/422`） | 篡改密文仍返 `200` 说明网关入站静默丢弃了推理密文；仅在 `response.completed` 出现而 `output_item.done` 缺失为流式丢失 bug（`WARN`） |
| `3/8` | `prompt_injection` | 不传 `instructions` 连发短 / 中 / 长三档文本，算基础偏移量与 Token 斜率（基准增量 `156`） | `offset <= 40` 为裸透传；`~300` 通常为默认托管工具声明（如 `web_search`）；`> 500`（常见 `4,000–5,000+`）说明网关强注了默认提示词模板 |
| `4/8` | `prompt_cache` | 按 GPT-6.2+ 规范将长前缀放进 `input[role=developer]` + 固定 `prompt_cache_key`，间隔 5 秒连发两轮测 `cached_tokens` 命中率 | `>= 70%` 为 `PASS`；`0%` 说明缓存未命中或每轮换号无粘性 |
| `5/8` | `tool_roundtrip` | Function Call 2 轮往返（`function_call` → `function_call_output`） | 验证工具参数与返回值完整无损 |
| `6/8` | `context_recall` | 默认 ~10K token 日志首 / 中 / 尾三处随机口令捞针（`--haystack-blocks` 可调，`0` 可跳过） | 检查是否悄悄截断中间上下文 |
| `7/8` | `stream_and_tier` | 低思考档（`effort: low`）测真实 SSE chunk 间隔分布、纯正文 `text_tps`、`service_tier`、缓冲假流式与 `ultrafast` 速度下限 | 除粗块倾泻（`chunks <= 3` 或 `span < 120ms`）外，还按档位物理上限与 TTFT/跨度比识别“长等待后集中倾泻小块”的代理缓冲；`ultrafast` 真流式但 `text_tps < 180` 会标 `WARN` |
| `8/8` | `concurrency_burst` | 3 路并发流式短压测（`--concurrency` 可调） | 观察并发成功率、TTFT 波动与并发下是否掉档 |

---

## 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--base-url` | `OPENAI_BASE_URL` | 中转站接口根地址（自动补全 `/v1/responses`） |
| `--model` | `gpt-6.2-sol` | 目标 GPT 模型 ID |
| `--mode` | `quick` | `quick`（8 项全检）或 `soak`（定时抽检） |
| `--service-tier` | 空 | 可选，在请求体里显式传入 `service_tier` |
| `--expect-tier` | 空 | 可选，断言返回的 `service_tier`（`fast` 自动对齐 `priority`） |
| `--effort` | `medium` | `[2/8]` 与 `soak` 的 `reasoning.effort` 档位 |
| `--cache-wait` | `5.0` | `[4/8]` 两轮缓存间隔秒数 |
| `--haystack-blocks` | `140` | `[6/8]` 长文半块行数（默认 ~10K tok，`0` 表示跳过） |
| `--concurrency` | `3` | `[8/8]` 并发路数 |
| `--user-agent` | `OpenAI/Python 2.0.0` | 自定义请求 `User-Agent` |
| `--out` | 空 | 保存完整 JSON 报告路径 |
| `--no-color` | `false` | 关闭 ANSI 配色，方便直接复制粘贴 |
| `--interval` / `--duration` / `--max-probes` | `1800` / `86400` / `0` | `soak` 模式间隔秒数、总时长与最大探针数 |
| `--soak-max-tokens` | `1536` | `soak` 模式 `max_output_tokens` |
| `--summarize-only` | `false` | 仅汇总已有 `--soak-log` 不发请求 |

---

## 注意事项（避免误判）

1. **不要把 `reasoning_tokens` 偏低当成降智**：服务端将高配模型暗降到轻量模型时，小模型往往反而会消耗更多思考 Token 却依然答偏；`reasoning_tokens` 仅用于确认 `effort` 参数未被静默剥掉。
2. **关于 `service_tier` 档位**：
   - `ultrafast` 仅支持特定型号（如 `gpt-6.2-sol`、`gpt-6.2-astra`、`gpt-6-astra`、`gpt-6.1-sol`），`gpt-6.3-astra` 与 `gpt-6.1-terra` 官方不支持 `ultrafast`；脚本会对 `ultrafast` 做最低纯正文速度下限校验（`< 180 tok/s` 标 `WARN`，防只改 JSON 字符串不提速）；
   - `fast` 档在响应中统一返回 `service_tier: "priority"`，实际增速受实时负载波动，单次绝对 TPS 无法证伪，建议与 `default` 同刻 A/B 对照；突发升速期偶发回落 `default` 属官方行为，建议用 `--mode soak` 跨时段观察。
3. **关于 `User-Agent`**：脚本默认使用常规 SDK `User-Agent`（`OpenAI/Python 2.0.0`），如需自定义可传 `--user-agent`。
4. **单次全绿 ≠ 24 小时稳定**：单次 `quick` 只说明当下链路正常；排查晚高峰掉速、切号、缓冲或降档，请用 `--mode soak` 跨时段抽检，并结合后台账单明细核对扣费。

## 本地单元测试（零 API 消耗）

```bash
python3 -m unittest discover -s tests -v
```

---

## 实测输出示例

以 `gpt-6.2-sol`（`default` 档，2026-12-30 实测于 [StochEdge](https://www.stochedge.com)）为例：

```bash
export OPENAI_BASE_URL="https://api.stochedge.com/v1"
export OPENAI_API_KEY="sk-..."
python3 gpt_audit.py --model gpt-6.2-sol --no-color
```

```text
=== gpt-relay-audit v1.0.0 (quick) ===
time_utc    : 2026-12-30T09:36:24Z
endpoint    : https://api.stochedge.com/v1/responses
model       : gpt-6.2-sol
------------------------------------------------------------------------
[PASS] [1/8] native_responses: http=200 id=resp_ model=gpt-6.2-sol anchor=True kw=True zw=0 (3444.9ms)
[PASS] [2/8] encrypted_content: sse_done_len=3192 valid_rt=200 tamper_http=400(rejected) rtok=75 ans_ok=True
       tamper 400 detail: {"error":{"code":"invalid_request","message":"请求参数有误或超出模型限制 (Invalid request)","param":"input","type":"invalid_request_error"}}
[PASS] [3/8] prompt_injection: vec=7/85/241 offset~=7.0 slope=1.0 (clean_zero_injection)
[PASS] [4/8] prompt_cache: t1_in=1958 t2_cached=1955 ratio=99.8% (wait=5.0s)
[PASS] [5/8] tool_roundtrip: t1_ok=True call_valid=True t2_ok=True result_used=True
[PASS] [6/8] context_recall: in_tok=10430 head=True mid=True tail=True
[PASS] [7/8] stream_and_tier: tier=default ttft=1836.3ms text_tps=51.7 chunks=261 span=5128.3ms fake_stream=False
[PASS] [8/8] concurrency_burst: 3/3 ok ttft_ms=[2485.7, 3748.8, 3817.9] tiers=['default']
------------------------------------------------------------------------
SUMMARY: PASS=8 WARN=0 FAIL=0 SKIP=0 | tokens(in=15567 cached=1955 out=764 reasoning=75)
```

## License

[MIT](LICENSE)
