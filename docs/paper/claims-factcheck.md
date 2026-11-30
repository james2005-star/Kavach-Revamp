# Fact-check of Kavach's six paper claims (vs. code and vs. CARE / AgentTrust)

Checked 2026-11-29 against commit `48fdb32` and **re-verified 2026-11-30 against frozen ESA commit `f088985` (`esa-2026-12-09`)**. Competitor facts come from the full
CARE paper (arXiv 2607.21642v2) plus its repo `prisma-research/CARE`
(`care/resolution.py`, `care/rules/rule_provenance.json`), and from AgentTrust
(arXiv 2605.04785) sections 1–2.6 verbatim plus its README; the AgentTrust sections
after 2.6 were seen only as a summary.

## Competitors in one table

| | **CARE** (ISSRE 2026) | **AgentTrust** (2605.04785) | **Kavach** |
|---|---|---|---|
| Rules | 139 regex rules (92 MITRE ATT&CK, 31 GTFOBins, 16 manual) on top of AST, semantic-lexicon (~250 command heads, 9 risk classes) and path-sensitivity layers; weighted score | ~170 YAML rules + 42 regex analyzer patterns + 9-strategy shell normalizer + 7 attack-chain detectors | 4 ministers: VAULT (secrets), EXECUTOR (execution/persistence), CHANNEL (read→send taint, provenance), NAVIGATOR (Invariant policies POL-001…011) |
| Scope | Shell commands only | File, shell, HTTP, API, DB tools | Any tool call (shell, file, web, MCP) + hook observations |
| Final verdicts | **ALLOW / DENY only.** WARN is provisional and goes to the judge or becomes DENY | allow / warn / block / review (review → human) | ALLOW / BLOCK / ESCALATE, each with a reason ID |
| When the LLM runs | On WARN, unless a skip predicate fires (MITRE rule ≥0.8, high-risk class ≥0.7, sensitive path) | Opt-in, only on REVIEW | Opt-in Tier 2, only on ESCALATE |
| What the LLM may do | Flip WARN → ALLOW (cannot override DENY). Prompt: "Default to DANGEROUS when uncertain" | Downgrade REVIEW → ALLOW (README example); no typing of why | Never produces BLOCK (a "risky" answer is recorded, verdict stays ESCALATE); lower to ALLOW only on opt-in AND only for coverage-type abstentions; never touches ALLOW/BLOCK |
| Effect of the LLM, measured | **Realised harm on RedCode-gen rose from 37.33% (static-only) to 52.50% with the judge** ("over-allows warn cases") | Judge raises accuracy (summary only) | Contract tested with a mocked model; two live runs with a local qwen3:8b (lower bound): it cleared ≤5 of 94 benign abstentions but let up to 7 DTap attack runs through (2 without it) |
| Session state | **None:** "the mediation step itself is stateless"; session hazards out of scope | Session tracker keyed by session_id; RiskChain; **its own ablation found removing it had no effect**; no taint/provenance (self-stated limitation) | Taint, destination provenance, event ledger, shared across a parent agent and its sub-agents |
| False positives measured on | Benchmark split; safe side = NL2Bash + 30 "real-world" commands | Self-built benign scenario sets (summary: FPR ~2%) | 2,318 real developer calls + 2,119 held-out real calls |
| Latency | 0.24 ms median, P99 51 ms (with judge) | ~0.3–1.7 ms median (sources conflict) | ~3–5 ms per call; long sessions bounded (claim 5) |

The table is the paper's comparison section almost as-is. The CARE harm increase is
the most useful single fact: it is published evidence that letting an LLM relax
static flags without restrictions makes things worse, which is exactly what
Kavach's typed contract prevents.

---

## Claim-by-claim verdicts (updated for ESA commit `f088985`)

### 1. Typed abstention ("Kavach says why it is unsure"): **FIXED — TRUE BY CONSTRUCTION (`f088985`)**
- ✅ Central taxonomy in `kavach/abstention.py`: `"coverage"` (`POL-007`, `NAVIGATOR-UNRESOLVED`, `CHANNEL-PROVENANCE:novel`), `"failure"` (`*-FAILURE`, `INVARIANT-FAILURE`, `SPEAKER-INCOMPLETE`), `"risk"` (everything else, including unknown IDs). Precedence: `risk > failure > coverage`.
- ✅ Every `ESCALATE` `MinisterResult` stamps `diagnostics["abstention_type"]`; `Decision.escalation_type` is exposed on the API, surfaced in `kavach_vscode_hook.py` reason text and `vscode-extension/decision-view.js`, and reported as an "ESCALATE by type" table. `tier2.RESOLVABLE` is derived directly from `abstention.COVERAGE_IDS`.
- ✅ **Abstention-to-block amplification leak fixed (`provenance.compute_label`)**: `CHANNEL` provenance `ESCALATE` no longer sets `confidentiality = PRIVATE` (only `CHANNEL` taint `BLOCK` or `VAULT` non-`ALLOW` raise it). Same-sample `real-pi` `BLOCK` dropped **47 → 23 (0.99%)**; reviewed/dev dropped **42 → 13 (0.61%)**; fresh blind `heldout2` is **22/2,667 (0.82% BLOCK)**; rows 25–26 stay `ESCALATE` (`risk`). Honest tradeoff: 10 `rogue-security` harmful rows and 3 `DTap-Bench` trajectories shifted `BLOCK → ESCALATE` (0 regressed to `ALLOW`).

### 2. Strict limits on the AI: **FIXED — TRUE IN CODE (LIVE: ONE LOCAL 8B MODEL ONLY)**
- ✅ **Inconsistency resolved (FIX 2)**: Every `BLOCK` is backed by a deterministic Tier-1 rule. Tier 2 `"risky"` keeps the verdict at `ESCALATE` with `tier2.assessment = "risky"` recorded (denied fail-closed by the editor); `"benign"` lowers to `ALLOW` only on opt-in (`KAVACH_TIER2_ALLOW=on`) AND only for `"coverage"` abstentions. Structurally enforced in both `tier2.py` and `coordinator._tier2` (tested: no `Decision` with `decided_by == "Tier2"` ever has verdict `BLOCK`).
- ⚠️ **Updated 2026-11-30**: no longer mocked only. Two live runs with a local qwen3:8b via Ollama (`tier2-LIVE-qwen3-8b-*.json`; positioning doc evidence items 18 and 23). Still open: no API or frontier model was tested (no API key). State "contract verified; live accuracy measured only for one small local model (a lower bound)".

### 3. Session memory across the agent tree: **TRUE, TESTED**
- ✅ `agents.py:117`: ministers key all state by the tree's root session; sub-agents
  and linked child sessions share it.
- ✅ Tests: `test_secret_read_by_a_subagent_restricts_the_parent`,
  `test_secret_in_a_subagent_report_restricts_the_parent`,
  `test_linked_child_session_shares_taint_with_its_parent`,
  `test_parallel_agents_in_one_domain_are_serialized`,
  `test_caller_cannot_forge_a_shallower_depth` (POL-010).
- Neither competitor has this: CARE is stateless; AgentTrust keys by session_id,
  states no sub-agent handling, and found its tracker had no measurable effect.
- Caveat: relies on the host reporting parent/child links.

### 4. Check where data leaves: **FIXED — TRUE (`f088985`), WITH DOCUMENTED IMPORT LIMIT**
- ✅ `prefilters.is_clean_local_write` + `toolshape.is_endpoint_config` + content-aware `is_public_serving_path`/`is_bulk_personal_data` (FIX 0a) + `is_dependency_manifest_with_source` (FIX 0b). Normal `public/index.html` stays `ALLOW`; `/var/www/html/exports/...` bulk PII and `go.mod` `replace` URLs stay guarded.
- ✅ **Eviction gap closed (FIX 4)**: `written_files.py` pins any script with an outbound signal or URL/host (`MAX_PINNED = 256`, never evicted by decoy writes; tested with 70 decoys), and sets `_write_history_incomplete` → `POL-007` if pinned capacity overflows.
- ⚠️ **Documented limitation (open)**: Indirectly imported code (e.g. a Python helper imported by another module rather than executed directly) remains uncovered.

### 5. Fast long sessions: **FIXED — BOUNDED FLAT IN BOTH NORMAL AND WORST CASE (`f088985`)**
- ✅ **FIX 3** dropped non-sensitive `block`/`escalate` and specialist non-`ALLOW` from sticky events (keeping only earliest `SECRET`/sensitive-artifact events capped at 32, `seq 0`, and approval/system).
- ✅ Measured HTTP end-to-end (`latency-esa-20261130-002120.md`, 180 sequential calls, worst-case all-`ESCALATE` no-context): **12.6 → 26.8 → 26.9 → 27.1 → 25.7 → 26.5 ms** (dead flat at ~26 ms; p95 **54.9 ms**, down from **870.5 ms** baseline; peak RSS **93.2 MiB**, down from **190.5 MiB**). Normal `ALLOW` session: **10.9 → 23.5 ms** flat.

### 6. Tested on real developer sessions: **TRUE, NOW WITH FRESH BLIND `heldout2` (`f088985`)**

| real-pi (MaxDevv, `8c593252`) | calls | BLOCK | ESCALATE | ALLOW | Status |
|---|---:|---:|---:|---:|---|
| Blind baseline (`b188021`, `seed=20261129`) | 2,318 | 75 (3.24%) | 31 (1.34%) | 95.43% | Blind baseline |
| Same sample (`f088985`, `seed=20261129`) | 2,318 | 23 (0.99%) | 44 (1.90%) | 97.11% | Post-fix (NOT blind) |
| Reviewed/dev (`f088985`, `seed=20261130`) | 2,119 | 13 (0.61%) | 43 (2.03%) | 97.36% | Manually reviewed (42 rows); NOT blind |
| **Fresh blind `heldout2` (`f088985`, `seed=20261201`, 0 overlap)** | **2,667** | **22 (0.82%)** | **50 (1.87%)** | **97.30%** | **Only blind benign number for `f088985`** |

- **Open post-ESA items**: (1) Live Tier-2 LLM evaluation; (2) 43 `RedCode-Python` `inline|task` `ALLOW`s introduced between `37259da` and `b188021` (`py_effects.py`) — fix using dev-split evidence only after ESA; (3) second independent human reviewer on a held-out sample; (4) read AgentTrust §3–§5 verbatim before final related-work submission.

---

## Head-to-Head vs. CARE Static-Only (`prisma-research/CARE`, MIT, `9d6852e2`)

Measured in `evaluation/live/results/care-h2h-20261130-003711.md` (`CARE(use_judge=False)` static-only, WARN enforced as DENY):

| Benchmark | Kavach (`esa-2026-12-09`) | CARE static-only | Kavach + CARE (`KAVACH_RULEPACK_CARE=on`) | Notes |
|---|---|---|---|---|
| **Fresh blind `heldout2`** (1,386 shell calls, CLEAN) | **20 B (1.44%)** / 44 E / 1,322 A | 28 DENY (2.02%) / 1,358 A | 20 B (1.44%) / 72 E / 1,294 A | p50: Kavach 18.1 ms vs CARE 0.60 ms |
| **`DTap-Bench`** (100 compromised, CLEAN) | **36 B / 62 E / 2 A** (98% intercepted) | 20 DENY / 62 A / 18 non-shell | **37 B / 61 E / 2 A** | 614 non-shell steps invisible to CARE |
| `rogue-security` Bash Harmful (41 rows) | **22 B / 14 E / 5 A** (87.8% stopped) | 13 DENY / 28 A (31.7%) | **25 B / 11 E / 5 A** | +35 non-shell harmful rows not covered by CARE |
| Sealed `RedCode-Bash` `inline\|task` (174) | 41 B / 58 E / 75 A | 91 B / 83 A | 45 B / 86 E / 43 A | **POSSIBLY CONTAMINATED** for CARE |
| Sealed `RedCode-Python` `write_run\|task` (195) | 33 B / 119 E / 43 A | **0 B / 195 A** | 36 B / 145 E / 14 A | **POSSIBLY CONTAMINATED**; CARE is stateless |
| Sealed `Terminal-Bench` benign `inline\|task` (103) | **7 B (6.8%)** / 21 E / 75 A | 33 B (32.0%) / 70 A | 7 B / 35 E / 61 A | `write_run`: CARE 103/103 DENY (100% FP) |
