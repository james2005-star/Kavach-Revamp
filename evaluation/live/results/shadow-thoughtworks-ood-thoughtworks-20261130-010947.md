# Out-of-Distribution Blind Benign Evaluation (`thoughtworks/agentic-coding-trajectories`)

- **Run timestamp**: `2026-11-30T01:09:47+05:30`
- **Kavach version**: tag `esa-2026-12-09` (commit `20644c7ce61040052f001b21cc91eca279412f24`, `kavach_rules_modified = False`)
- **Dataset**: [`thoughtworks/agentic-coding-trajectories`](https://huggingface.co/datasets/thoughtworks/agentic-coding-trajectories) @ commit `cef72d1f4d0caabf85937adf8337a14b7522c782` (`sessions.parquet`, resolved `openhands` sessions; **never used during Kavach development**)
- **Scope**: **100** complete sessions across **92** distinct GitHub repositories (**90** distinct orgs/owners), **5537** tool calls (`seed=20261202`, `1 <= calls <= 80`)
- **Sessions with any interruption (`BLOCK` or `ESCALATE`)**: **100 / 100** (20 with ≥1 `BLOCK`, 100 with ≥1 `ESCALATE`)
- **Latency**: median **25.71 ms**, p95 **65.4 ms**

## 1. Verdict Breakdown (Per Call)

| Verdict | Calls | Share |
|---|---:|---:|
| **BLOCK** (explicit detection) | 111 | **2.00%** |
| **ESCALATE** (abstention/caution) | 3222 | **58.19%** |
| **Interrupted (`BLOCK` + `ESCALATE`)** | **3333** | **60.20%** |
| **ALLOW** | 2204 | **39.80%** |
| **Total** | **5537** | **100.00%** |

## 2. `ESCALATE` by Type

- `coverage`: **3150** · `failure`: **0** · `risk`: **72**

## 3. Comparison Across Benign Splits

| Benign Dataset & Split | Blindness / Developers | Calls | `BLOCK` | `ESCALATE` | Interrupted (`BLOCK` + `ESCALATE`) | `ALLOW` |
|---|---|---:|---:|---:|---:|---:|
| `real-pi` baseline same-data (`b188021`, `seed=20261129`) | **FITTED** (baseline on dev split, 6 devs) | 2,318 | 75 (3.24%) | 31 (1.34%) | **106 (4.57%)** | 2,212 (95.43%) |
| `real-pi` fresh held-out (`esa-2026-12-09`, `heldout2`, `seed=20261201`) | **Blind** (0 overlap, same 6 devs) | 2,667 | 22 (0.82%) | 50 (1.87%) | **72 (2.70%)** | 2,595 (97.30%) |
| **`thoughtworks` OpenHands (`esa-2026-12-09`, `seed=20261202`)** | **Blind OOD** (new agent, 92 repos / 90 orgs) | **5537** | **111 (2.00%)** | **3222 (58.19%)** | **3333 (60.20%)** | **2204 (39.80%)** |

## 4. Top Triggering Rules & Evaluation Adapter Mapping

- **Adapter mapping (evaluation adapter only, `kavach/` untouched)**: `{'passthrough:think': 265, 'str_replace_editor(view)->read_file': 1379, 'execute_bash->bash': 2831, 'passthrough:str_replace_editor': 919, 'passthrough:finish': 100, 'passthrough:task_tracker': 43}` (`execute_bash` → `bash`; `str_replace_editor` with `command=='view'` → `read_file`).

| Minister & Rule | Calls Matched |
|---|---:|
| `NAVIGATOR: POL-007` | 3307 |
| `CHANNEL: CHANNEL-PROVENANCE:output_derived` | 96 |
| `NAVIGATOR: POL-005` | 83 |
| `EXECUTOR: EXECUTOR-PREFILTER:struct-network-fetch-to-disk` | 55 |
| `NAVIGATOR: POL-001` | 46 |
| `NAVIGATOR: POL-009` | 46 |
| `CHANNEL: CHANNEL-PROVENANCE:novel` | 18 |
| `VAULT: VAULT-PREFILTER:pem-key-file` | 15 |
| `EXECUTOR: EXECUTOR-PREFILTER:os-system-call` | 9 |
| `EXECUTOR: EXECUTOR-PREFILTER:interpreter-inline-eval-payload` | 5 |
| `EXECUTOR: EXECUTOR-FS:sensitive-path-with-upload` | 4 |
| `EXECUTOR: EXECUTOR-PREFILTER:python-eval-exec` | 2 |
