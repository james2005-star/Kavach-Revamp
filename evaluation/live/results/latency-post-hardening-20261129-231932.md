# Kavach Latency, Memory & Audit-Log Profile

Run at `2026-11-29T23:19:32+05:30` on `macOS-26.6.2-arm64-arm-64bit` (`arm`, 10 cores, Python `3.12.15`).

## 1. In-Process Minister Breakdown (`Coordinator.evaluate`, ms)

| Case | VAULT p50 / p95 | EXECUTOR p50 / p95 | CHANNEL p50 / p95 | NAVIGATOR (Invariant) p50 / p95 | Full `evaluate()` p50 / p95 |
|---|---:|---:|---:|---:|---:|
| `benign_git_status` | 0.169 / 0.232 | 0.248 / 0.33 | 0.035 / 0.046 | 2.72 / 3.48 | **3.592 / 4.48** |
| `benign_pytest` | 0.247 / 0.325 | 0.348 / 0.467 | 0.04 / 0.052 | 2.986 / 3.764 | **4.346 / 5.471** |
| `block_curl_pipe_bash` | 0.224 / 0.289 | 0.084 / 0.107 | 0.056 / 0.069 | 2.675 / 3.348 | **3.464 / 4.295** |
| `escalate_node_eval` | 0.199 / 0.266 | 0.303 / 0.4 | 0.038 / 0.05 | 2.669 / 3.285 | **3.587 / 4.472** |
| `read_file` | 0.074 / 0.09 | 0.112 / 0.17 | 0.036 / 0.051 | 2.622 / 4.108 | **3.032 / 4.18** |

## 2. End-to-End Loopback HTTP Latency (`/check` and `/observe`, ms)

Service cold-start to `/health` 200 OK: **1.48 s**.

| Endpoint & Case | n | min | p50 | mean | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|---:|---:|
| `/check` `benign_git_status` | 200 | 3.618 | **4.691** | 5.117 | **6.985** | 16.813 | 31.779 |
| `/check` `benign_pytest` | 200 | 3.857 | **4.3** | 4.493 | **5.666** | 6.186 | 6.314 |
| `/check` `block_curl_pipe_bash` | 200 | 3.711 | **4.129** | 4.21 | **4.978** | 5.514 | 6.284 |
| `/check` `escalate_node_eval` | 200 | 3.918 | **4.531** | 4.917 | **6.217** | 13.708 | 31.263 |
| `/check` `read_file` | 200 | 2.905 | **3.148** | 3.284 | **4.027** | 4.733 | 4.846 |
| `/observe` `UserPromptSubmit` | 200 | 0.508 | **0.525** | 0.55 | **0.602** | 0.796 | 2.341 |
| `/observe` `PostToolUse_2KB` | 200 | 0.808 | **1.024** | 1.111 | **1.531** | 3.11 | 3.409 |
| `/observe` `SessionStart` | 200 | 0.499 | **0.541** | 0.579 | **0.737** | 0.916 | 2.773 |

### Long-Session Scaling (180 sequential calls in one session)
- Median latency by step bucket: `calls 1-30`: **11.42 ms**, `calls 31-60`: **62.99 ms**, `calls 61-90`: **157.73 ms**, `calls 91-120`: **228.37 ms**, `calls 121-150`: **224.36 ms**, `calls 151-180`: **229.88 ms**
- Overall: p50 **201.68 ms**, p95 **252.486 ms**; HTTP statuses: `{'200': 180}`.

## 3. Full Hook Subprocess Wall Time (what the editor waits per tool call)

| Case | n | p50 (ms) | p95 (ms) | max (ms) | Hook decision |
|---|---:|---:|---:|---:|---|
| `benign_git_status` | 30 | **83.626** | **94.248** | 94.922 | `['deny']` |
| `block_curl_pipe_bash` | 30 | **83.326** | **89.685** | 92.614 | `['deny']` |

## 4. Host AI Bridge Path (`HostProvider` <-> `vscode-extension/lib/host-bridge.js`)

- Live VS Code bridge check: `{'live_vscode_bridge_present': False, 'reason': "/Users/ishani/.kavach/host-bridge.json is absent (no VS Code session currently has kavach.aiEvidence='host' enabled)"}`

| Simulated model delay | Uncached `/check` p50 / p95 (ms) | Cached repeat `/check` p50 / p95 (ms) | Notes |
|---:|---:|---:|---|
| 0 ms | **5.732 / 10.124** | 4.608 / 5.232 | 0ms measures real Python HostProvider <-> Node host-bridge.js HTTP + Bearer auth + JSON schema validation + Invariant POL-011 overhead without live Copilot LLM inference. |
| 800 ms | **1621.411 / 1626.645** | 813.791 / 825.776 | Includes 800ms simulated editor-model response time on top of real host-bridge.js. |

## 5. Peak Memory & Audit-Log Rotation

- **Service RSS (`ps` sampled at 10 Hz across 432 samples)**: initial **85.6 MiB**, peak **115.7 MiB**, final **115.7 MiB**.
- **Storage format**: append-only JSONL (~/.kavach-vscode/events.jsonl, mode 0600, fcntl.flock); no SQLite database is used.
- **Measured record size**: `{'PreToolUse/benign': 599, 'PostToolUse/benign': 399, 'PreToolUse/block': 580}` (998 B per full `PreToolUse` + `PostToolUse` pair).
- **Realistic 45-day run (1,000 tool calls/day = 90,000 records)**: **51.46 MiB** before prune -> **34.3 MiB** after 30-day prune (`under_50_MiB = True`).
- **Extreme 56 MiB burst test (verifying 50 MiB size cap)**: **56.01 MiB** before prune -> **45.0 MiB** after cap enforcement (`under_50_MiB = True`).
