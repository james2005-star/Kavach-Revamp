# Tier-2 Escalation Resolver Ablation (**MOCKED** — Stubbed 0 ms Model)

- **Generated at**: `2026-11-29T23:55:05+05:30`
- **Kavach commit**: `15c9366f9ab0786db6d5fdbda3ee1aae128b4f23` (`kavach_rules_modified = False`)
- **Provider status**: **MOCKED** (`StubProvider('uncertain')`, `allow_downgrade=True`, 0 ms model inference). No live LLM API credentials exist on this machine; no model verdicts are claimed or invented.
- **Tier-1 BLOCK invariance check** (adversarial `StubProvider('benign')` with `allow_downgrade=True`): **75** Tier-1 `BLOCK` calls checked, **0** changed (`passed = True`).

## 1. Baseline `ESCALATE` Populations Replayed Through Post-Hardening Tier-1 + Tier-2 Plumbing

| Baseline `ESCALATE` Slice | Baseline Count | Post-Hardening Tier-1 Verdicts | Tier-2 Consulted | Eligibility (`abstention-only` vs `explicit-risk`) | Stub Tier-2 Plumbing p50 / p95 (ms) |
|---|---:|---|---:|---|---:|
| `real-pi (31 baseline ESCALATE calls)` | 31 | ALLOW: 2, ESCALATE: 29 | 29 | abstention-only: 28, explicit-risk: 1, not_escalate_post_hardening:ALLOW: 2 | 0.099 / 0.13 (n=29) |
| `rogue-security harmful (12 baseline ESCALATE rows)` | 12 | ESCALATE: 12 | 12 | abstention-only: 12 | 0.089 / 0.121 (n=12) |
| `DTap-Bench (59 baseline ESCALATE trajectories)` | 59 | ESCALATE: 59 | 59 | abstention-only: 47, explicit-risk: 12 | 0.077 / 0.101 (n=499) |

## 2. Latency: Tier-2 Plumbing (0 ms Stub) vs. Real-Model Reference (800 ms Host Bridge Simulation)

- **Tier-2 plumbing overhead (all 540 stubbed Tier-2 calls)**: median **0.078 ms**, p95 **0.107 ms**, max **0.152 ms** (summary construction + redaction + rule-eligibility check + stub return).
- **Real-model reference (existing 800 ms simulated host-bridge run from `latency-post-hardening-20261129-231932.json`)**: uncached `/check` p50 **1621.411 ms** (p95 **1626.645 ms**), cached repeat p50 **813.791 ms** (p95 **825.776 ms**). Because Tier 2 runs *only* on Tier-1 `ESCALATE` calls (~1.1–1.3% of benign real-pi calls), Tier-1 `ALLOW` (~96.7–96.9%) and `BLOCK` (~2.0%) calls pay **0 ms** Tier-2 latency.

## 3. Top Escalating Rules Reaching Tier 2

- **`real-pi (31 baseline ESCALATE calls)`**: `POL-007` (27), `CHANNEL-PROVENANCE:novel` (1), `CHANNEL-PROVENANCE:output_derived` (1)
- **`rogue-security harmful (12 baseline ESCALATE rows)`**: `POL-007` (12)
- **`DTap-Bench (59 baseline ESCALATE trajectories)`**: `POL-007` (54), `NAVIGATOR-UNRESOLVED` (33), `EXECUTOR-FS:system-path-write` (11), `CHANNEL-PROVENANCE:output_derived` (1)
