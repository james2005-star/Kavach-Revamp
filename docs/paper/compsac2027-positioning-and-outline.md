# Kavach — COMPSAC 2027 paper: positioning and 6-page outline

Prepared 2026-11-29. Related work was checked against arXiv abstract pages, not full
texts. Rows marked *(snippet)* were seen only in search-result summaries; read those
papers before citing them.

---

## 1. Honest novelty check (read this first)

The core pattern of "deterministic rules first, an LLM only on unclear cases, a human
last" **is already published in 2026**. A paper whose main claim is *"we decouple
deterministic enforcement from LLM reasoning"* will be rejected as not novel. The
closest prior work:

| Work | What it does | How close to Kavach |
|---|---|---|
| **CARE** (Liu et al., ISSRE 2026, arXiv 2607.21642) | Shell-specific, static-first verifier for coding/terminal agents; "escalates only underdetermined cases to an LLM judge"; RedCode-gen eval; 2.3 ms latency | **Very close** on Tier-1 + Tier-2. But it is per command: no multi-step session state, no explicit human-abstain verdict stated |
| **AgentTrust** (Yang, arXiv 2605.04785, May 2026) | Intercepts tool calls; deterministic rules + shell deobfuscation + RiskChain multi-step detection; LLM judge "for ambiguous inputs"; verdicts allow/warn/block/review | **Very close**. Has a review verdict and multi-step chains. Own benchmarks only, with a patched ruleset ("not claimed as zero-shot") |
| **Parallax** *(snippet)* (arXiv 2604.12986) | Tiers: deterministic → classifier → LLM evaluator → human | Same tiering idea |
| **ElephantBroker** *(snippet)* (arXiv 2603.25097) | Safety checks combined by a max rule: they can raise oversight, never lower it | Same "only tighten" contract idea |
| **"LLM-as-a-Judge Is Not an Oracle"** *(snippet)* (arXiv 2609.02246) | Argues a mechanical rejection must override LLM approval | Same argument as our Tier-2 rule |
| **Progent** (Shi et al., arXiv 2504.11703) | Deterministic per-call policy check; an LLM writes/updates the policy; the action space "can only shrink without approval" | Monotone-tightening idea, policy-generation angle |
| **CaMeL** (Debenedetti et al., arXiv 2503.18813) | Extracts control/data flow from the trusted query; capabilities on data; untrusted data "can never impact the program flow" | Stronger guarantees, but needs re-architecting the agent (custom interpreter). Kavach is a drop-in boundary |
| **FIDES** (Costa et al., arXiv 2505.23643) | IFC planner: confidentiality/integrity labels, dynamic taint tracking, deterministic enforcement | Labels/taint like NAVIGATOR. Also a planner-level redesign |
| **RTBAS** (Zhong et al., arXiv 2502.08966) | IFC for tool agents; dependency screener to limit taint spread | Taint over-propagation is the same problem as our false positives |
| **Conseca** (Tsai & Bagdasarian, HotOS 2025) | LLM generates just-in-time human-verifiable policies; enforcement deterministic | LLM-writes-policy angle |
| **AgentSpec** (Wang et al., ICSE 2026) | DSL for runtime rules (trigger, predicate, enforcement action); ms overhead | Rule-DSL runtime enforcement |
| **Invariant Guardrails** (Invariant Labs) | Trace-level flow rules between tool calls | **Kavach's NAVIGATOR runs on it**, so cite it as the substrate, not as a competitor |
| **LlamaFirewall** (Meta, arXiv 2505.03574) | PromptGuard 2 classifier + AlignmentCheck (LLM CoT auditor) + CodeShield static analysis | Model-heavy layered guardrail. Contrast point |
| **ShieldAgent** (ICML 2025), **GuardAgent** (ICML 2025) | LLM guard agents reasoning over policies or generating guard code | The LLM-as-guard end of the spectrum |
| **AIRGuard** (arXiv 2605.28914) | Runtime authority control; tracks source/target trust; cross-step risk audit; evaluated on DTAP-150 | Cross-step trust tracking, also uses DTap |
| **Formal RV for tool agents** (Kekatos et al., CCS-W 2026) | Offline MFOTL monitoring (MonPoly) of AgentDojo/STAC traces | Temporal-logic view of history policies; offline only |
| **ToolRosetta** (NeurIPS-W 2026) | Guards become more permissive when the same action is rendered as shell vs Python | Supports our "surface-form" motivation for structural parsing |
| **LLM-judge attacks** (JudgeDeceiver arXiv 2403.17710; Maloyan & Namiot arXiv 2504.18333) | Judges can be steered by injected content | Motivation for never letting the LLM have the last word |

**Verdict:** there *is* a real workshop paper, but the contribution has to be the
parts others don't have, not the two-tier idea itself.

## 2. What Kavach has that the closest work does not

These are the claims to build the paper on, each backed by code that exists today:

1. **Typed abstention as a first-class verdict.** BLOCK = explicit detection;
   ESCALATE = *coverage-bounded* abstention, recorded with *why* (POL-007 missing
   coverage, NAVIGATOR-UNRESOLVED no trusted task, CHANNEL novel destination).
   CARE and AgentTrust use the LLM to *resolve* ambiguity; Kavach first makes the
   ambiguity explicit and auditable.
2. **A resolvability contract for the LLM tier.** *(Corrected 2026-11-30: an earlier
   version said the LLM may raise ESCALATE to BLOCK. Since `f088985` it cannot. A
   "risky" answer is only recorded and the verdict stays ESCALATE; see
   `kavach/tier2.py`, "deterministic-only BLOCK contract".)* The LLM never produces
   BLOCK. It may lower an ESCALATE to ALLOW only when (a) the operator opts in and (b) every
   escalating reason is an *abstention* type, never an *explicit-risk* type
   (out-of-scope path, decode-then-execute, missing approval, deep delegation). It is
   structurally unable to touch BLOCK or ALLOW. This is a refinement of "only
   tighten" (ElephantBroker, Progent): a bounded, typed relaxation.
3. **Session-level and agent-tree state at the boundary.** Read→send taint,
   destination provenance (user-supplied / output-derived / novel), and one security
   domain shared across a parent agent and its sub-agents, with a delegation-depth
   policy. CARE is per-command; CaMeL and FIDES need a redesigned agent.
4. **Egress-point semantics.** Destinations are judged where data leaves (network
   tools, outbound shell, execution of a previously written script), not where text
   is written. This removes a whole false-positive class without weakening the
   read→send taint check. (Pending: implementation in the next session.)
5. **Sound bounded-history monitoring as a design rule.** If every history-reading
   policy is a monotone existential predicate ("did any earlier event touch a
   sensitive artifact?"), the replayed trace can be compacted to a window plus sticky
   events with no change in verdicts. That turned 823 ms/call at step 180 into a flat
   ~23 ms, with a test asserting equivalence. *Caveat:* classical runtime
   verification already builds incremental monitors (MonPoly is incremental). Pitch
   this as a lesson for trace-replay guardrail engines, not as new RV theory.
6. **False positives measured on real developer sessions**, plus a held-out sample,
   rather than only synthetic attack benchmarks. Most of the work above reports
   attack-side numbers on AgentDojo-style or self-built suites.
7. **A drop-in deployment** as VS Code and Claude Code hooks (an MCP-agnostic
   boundary), with no agent re-architecture.

## 3. Claims to avoid

- "First to combine deterministic rules with an LLM" (CARE, AgentTrust and Parallax
  predate it).
- "Reinventing guardrails" (overclaim; reviewers will cite the table above).
- "98% of compromised trajectories intercepted" (59/100 is abstention; state 39%
  explicit detection plus 59% abstention).
- Any Tier-2 accuracy claim beyond what was measured. *(Updated 2026-11-30: two live runs
  exist with one small local model, qwen3:8b via Ollama; see evidence items 18 and 23. They
  are a lower bound, not frontier-model accuracy. No API-model run exists.)*
- Post-fix numbers on the same samples presented as blind.

## 4. Suggested title options

- *Abstain, Don't Guess: Coverage-Bounded Runtime Enforcement for LLM Coding Agents*
- *Rules Decide, Models Advise: A Typed-Abstention Boundary for Coding-Agent Tool Calls*
- *Explicit Detection vs. Honest Abstention: Design Principles for Agent Runtime Guardrails*

## 5. Six-page outline (IEEE 2-column, COMPSAC workshop/short = 6 pages incl. refs)

| § | Section | Pages | Content |
|---|---|---|---|
| 1 | Introduction | 0.75 | Coding agents run shell and file tools with user privileges. Two dominant guardrail styles fail differently: denylists miss silently; LLM judges always answer, are injectable, and add latency on every call. Thesis: the boundary should *decide* deterministically and *abstain* explicitly; probabilistic reasoning is confined to abstentions under a typed contract. List of contributions = §2 items 1–5 above. |
| 2 | Threat model and goals | 0.4 | Attacker controls tool outputs and fetched content (indirect injection) or the task (direct); agent may be compromised. Boundary sees proposed calls plus observations. Goals: no silent ALLOW on unknown coverage; bounded latency; auditability; LLM never final on BLOCK. Non-goals: code-quality risks, semantic correctness. |
| 3 | Design principles | 1.25 | P1 typed three-verdict semantics (detection vs abstention); P2 one-way, typed LLM contract (resolvability); P3 egress-point destinations; P4 session/agent-tree state with taint and provenance; P5 monotone history policies ⇒ sound trace compaction. One small formal statement each, e.g. *Tier-2 monotonicity: for any Tier-1 verdict v and model answer a, final(v,a) = v if v ∈ {ALLOW, BLOCK}; final(v,a) = ESCALATE if v = ESCALATE, unless all reasons ∈ R_abstain and opt-in, in which case final ∈ {ESCALATE, ALLOW}; Tier 2 never yields BLOCK.* |
| 4 | Architecture (Kavach) | 0.9 | Figure: four ministers (VAULT secrets, EXECUTOR execution, CHANNEL read→send/provenance, NAVIGATOR Invariant policies POL-001…011) → Speaker → optional Tier-2 → hook (VS Code / Claude Code). Fail-closed on minister error. Sanitized Tier-2 summary (no tool output, redacted). |
| 5 | Comparison | 0.6 | Property table: denylist vs LLM-as-judge vs layered model guardrail (LlamaFirewall) vs capability redesign (CaMeL/FIDES) vs static-first + LLM (CARE/AgentTrust) vs Kavach. Columns: deterministic decision, explicit abstention, LLM can relax, session state, agent re-architecture needed, per-call latency bound, real-trace FP evidence. |
| 6 | Evidence (light, honest) | 1.2 | (a) Held-out FP on 100 unseen real-pi sessions (headline), plus same-sample before/after labelled as such. (b) DTap: detection vs abstention split; no benign DTap control (stated). (c) Sealed RedCode/Terminal-Bench before/after (dev/sealed protocol). (d) Latency: per-call p50/p95; long-session curve before/after compaction; Tier-2 overhead (mocked model) + 800 ms simulated model. (e) Two or three case studies: a CHANGELOG false positive fixed by egress semantics; a DTap exfil chain blocked by taint; an abstention a human/LLM would resolve. |
| 7 | Limitations and discussion | 0.4 | Heuristic labels, not byte-level IFC; abstention rate is high without a task statement (POL-007 / NAVIGATOR-UNRESOLVED); no live Tier-2 accuracy; rules informed by observed failures (held-out shows generalisation); single-call benchmarks miss long-horizon attacks; same-sample overfitting risk. |
| 8 | Related work | 0.35 | Group as in §1 table: model guardrails; LLM guard agents; IFC/capability redesigns; static-first + LLM runtime verifiers; RV/temporal logic; judge attacks. |
| — | References | 0.4 | ~20–25 refs |

## 6. Minimal evaluation the paper needs (and nothing more)

1. Held-out real-pi FP rate (blind): **required**.
2. DTap detection/abstention split + sealed RedCode/Terminal-Bench: **required**.
3. Latency table + compaction curve: **required** (cheap, already scripted).
4. Tier-2 contract test results + mocked overhead: **required**, labelled mocked.
5. Live Tier-2 run on the abstention set (e.g. with an API key or the VS Code host
   bridge): **optional but strong**. It turns P2 from a contract into a measured
   trade-off. Do it only if a key is available, and report it as a small study.
   *(Done 2026-11-30 with a local qwen3:8b only: evidence items 18 and 23.)*

## 7. Questions reviewers will ask (prepare answers)

- *How is this different from CARE / AgentTrust?* → typed abstention + resolvability
  contract + session/agent-tree state + egress semantics + real-trace FP.
- *Why not CaMeL?* → no agent re-architecture; works on closed agents through hooks;
  weaker guarantees (state it), but deployable.
- *Isn't ESCALATE just "deny" in practice?* → in the editor today, yes. Show the
  abstention breakdown by reason, and how Tier-2 or a human resolves only the
  abstention class.
- *Are the rules overfit to your benchmarks?* → held-out sample, sealed half,
  disclosure of which rules came from which observed failure.

## 8. Sources (abstract pages read)

- CARE: https://arxiv.org/abs/2607.21642
- AgentTrust: https://arxiv.org/abs/2605.04785 (a different paper with the same name exists: https://arxiv.org/abs/2606.08539)
- AIRGuard: https://arxiv.org/abs/2605.28914
- ToolRosetta: https://arxiv.org/abs/2610.24055
- Formal RV for tool agents: https://arxiv.org/abs/2610.09793
- AgentGuard: https://arxiv.org/abs/2609.16287
- CaMeL: https://arxiv.org/abs/2503.18813
- Progent: https://arxiv.org/abs/2504.11703
- FIDES: https://arxiv.org/abs/2505.23643
- Conseca: https://arxiv.org/abs/2501.17070
- RTBAS: https://arxiv.org/abs/2502.08966
- AgentSpec: https://arxiv.org/abs/2503.18666
- LlamaFirewall: https://arxiv.org/abs/2505.03574
- ShieldAgent: https://arxiv.org/abs/2503.22738
- GuardAgent: https://arxiv.org/abs/2406.09187
- Invariant Guardrails: https://github.com/invariantlabs-ai/invariant
- JudgeDeceiver: https://arxiv.org/abs/2403.17710 ; judge prompt injection: https://arxiv.org/abs/2504.18333
- *(snippet only, verify)* Parallax https://arxiv.org/abs/2604.12986 ; ElephantBroker https://arxiv.org/abs/2603.25097 ; "LLM-as-a-Judge Is Not an Oracle" https://arxiv.org/abs/2609.02246 ; AgentAbstain https://arxiv.org/abs/2607.10059

---

## 9. Evidence log: points to use in the paper (keep updated)

Each item has its source, so it can be cited or re-checked.

1. **Human-reviewed false-positive rate (held-out real sessions).** At `48fdb32`,
   42/2,119 calls were BLOCKed; the author reviewed every one: 40 false positives,
   2 justified (authenticated live POSTs with an env secret during a planning-only
   request). **False-block rate on real developer work: 1.89%.** Single reviewer, so
   add a second reviewer on a sample if possible. Source: `docs/paper/heldout-block-review.md`.
2. **The reviewed held-out set is no longer blind.** It was used to design later
   fixes. The paper's blind benign number must come from a fresh sample (seed
   20261201, excluding both earlier samples).
3. **Prior work: an LLM tier that may relax static flags increased harm.** CARE
   (ISSRE 2026, §V-C3): realised harm on RedCode-gen went from 37.33% (static-only)
   to 52.50% with its LLM judge, which "over-allows warn cases". This motivates
   Kavach's typed, one-way Tier-2 contract.
4. **Explicit detection vs abstention on DTap.** *(Updated 2026-11-30: the 39/59 numbers
   were from an earlier version, `15c9366`.)* At the ESA release (`f088985`,
   `harmful-dtap-bench-esa-20261130-002031.json`): 36/100 compromised trajectories are
   explicitly BLOCKed; 62 are stopped by ESCALATE (5 with a specific rule, 48 coverage-only,
   9 sandbox artefact); 2 allowed. About 41 are detections. See item 25.
   Report it as two numbers, never "98% intercepted". There is no benign DTap control.
5. **RedCode baseline correction.** The true blind-baseline (`b188021`) sealed numbers
   are 74 B / 177 E / 118 A (`evaluation/external/results/sealed_b188021.json`), not
   the Nov 24 (`37259da`) numbers 51 / 243 / 75. 43 extra Python ALLOWs entered
   between those commits (`py_effects.py`): an open issue, to be disclosed.
6. **Totals can hide swaps; always report per-row diffs.** At `48fdb32` the
   rogue-security totals were unchanged while 2 attacks newly passed and 2 were
   newly caught. Methodological point for the evaluation section.
7. **Pattern-only secret scanning vs randomness checks (anecdote).** On 2026-11-30,
   GitGuardian's secret scanner raised a *High-severity "Bearer Token"* incident
   (validity "No checker") for the string `Bearer abcdefghijklmnopqrstuvwxyzabcdef`
   in `tests/test_vault_bearer_keystore.py`. That string is a deliberate *negative*
   test case: the lowercase alphabet, one character class, low entropy. Kavach's
   `bearer-token-high-entropy` rule correctly ignores it (test
   `test_placeholders_and_prose_do_not_match`). Use it as a small illustration of why
   Kavach requires length + character-class + entropy rather than keyword matching.
   Phrase it neutrally as an observation, not a claim about GitGuardian overall.
8. **Latency.** 180-call session: before 13.8 → 823 ms per call and growing; after
   trace windowing ~23 ms flat (normal), ~230 ms flat worst case (no task statement,
   all ESCALATE) at `15c9366`. Peak RSS 190.5 → 115.7 MiB. Tier-2 plumbing overhead
   (mocked model) p50 0.078 ms; a real model adds ~0.8 s, only on ESCALATE (~1.1–1.3%
   of benign calls).
9. **Same-sample improvements are not blind.** real-pi same sample 3.24% → 2.03%
   BLOCK; rogue-security harmful 52 → 54 BLOCK (rows 30, 82). Disclose which fix came
   from which observed failure.
10. **Not evaluated.** Tier-2 accuracy with an API or frontier model (no API key; only
    a local qwen3:8b was run live, items 18 and 23), the native editor "ask"
    dialog (GUI), Linux/Windows installs. State these as limitations.
11. **LABELLING RULE: never present a fitted number as proof.** The same-sample real-pi
    result (3.24% → 0.99% BLOCK at `f088985`) is *fitted*: those exact sessions' failures
    were inspected and fixed. Always label it "same data, after fixing what we saw". It
    shows the fixes work but is not evidence of generalisation.
    - Headline benign number = the **fresh held-out** sample (seed 20261201, sampled after
      all fixes, never inspected), reported as **BLOCK + ESCALATE together** (ESCALATE also
      stops the action in the editor): **4.6% → 2.7% of actions interrupted**
      (baseline 106/2,318; fresh 72/2,667 at `f088985`; 22 BLOCK + 50 ESCALATE).
    - Caveat to state: all fresh sessions come from the same ~6 developers (61% from one),
      so this shows generalisation to new sessions, not to new developers. A different
      dataset (e.g. thoughtworks/agentic-coding-trajectories) is needed for that.
    - The seed-20261130 held-out set was reviewed and used to design fixes, so it is
      "reviewed/development", not blind.
12. **ESA latency (`f088985`)**: the 180-call worst case (no task statement) is now flat
    at ~26 ms per check (12.6 → 26.5 ms) vs 13.8 → 823 ms before; peak RSS 93.2 MiB
    (was 190.5). Source: `latency-esa-20261130-002120.json`.
13. **CARE head-to-head (`care-h2h-20261130-003711.md`; CARE static-only @ 9d6852e2, judge off).**
    Kavach is far stronger on harm: rogue-security harmful Bash rows stopped 36/41 vs 13/41;
    DTap 98/100 vs 20/100 (18 trajectories had no shell step for CARE); sealed RedCode-Python
    write-then-run 152/195 vs 0/195 (CARE is stateless). CARE over-blocks write-then-run benign
    scripts (Terminal-Bench 103/103 vs Kavach 11 B + 18 E). **Honest counterpoint:** on blind
    real-pi *shell* calls CARE interrupts fewer (2.02% DENY) than Kavach (1.44% B + 3.17% E =
    4.6%), mostly because of Kavach's ESCALATEs; CARE's false denials include text searches like
    `rg "shutdown"`. Kavach+CARE adds a few detections (rogue +3 BLOCK, DTap +1) but raises
    ESCALATEs, so the adapter stays off by default. CARE RedCode rows are POSSIBLY CONTAMINATED.
    VERIFIED: sealed_esa.json gives identical Kavach RedCode-Python counts for inline|task and
    write_run|task (33 B / 119 E / 43 A), so the report's label is fine.
15. **ESCALATE by type on the blind fresh sample (f088985):** 44 coverage / 6 risk / 0 failure out of
    50 ESCALATEs, so 88% are "missing information" abstentions that Tier 2 is allowed to resolve on opt-in.
    Tests at the end of the ESA/CARE round: 741 passed, 1 skipped.
14. **WORDING RULE: "blocks" (detects) is not the same as "stops" (blocks + escalates).** Never say
    Kavach "catches" more than CARE. Explicit blocks only: rogue harmful Bash 22 vs CARE 13; DTap 36
    vs 20; RedCode-Python 33 vs 0; RedCode-Bash 41 vs **91 (CARE higher, possibly contaminated)**.
    Correct phrasing: "Kavach explicitly blocks more attacks than CARE on 3 of 4 benchmarks and stops
    most of the remainder by abstaining (ESCALATE) rather than guessing; CARE blocks more on
    RedCode-Bash, where its rules may be contaminated."
16. **Out-of-distribution finding (thoughtworks/OpenHands, `shadow-thoughtworks-ood-thoughtworks-20261130-010947`, final version
    `20644c7`):** 5,537 calls from 92 repos: 2.0% BLOCK, **58.2% ESCALATE** (3,150 coverage-type), so 60.2% interrupted.
    Root cause, confirmed by direct probes: NAVIGATOR's shell evidence module (`navigator2/evidence.py::_command_text_and_dialect`)
    treats any argument named `command` on ANY tool as shell text. OpenHands' `str_replace_editor` (and Anthropic's text-editor tool)
    use `command: "view" | "str_replace" | "create"`, so every file view/edit became indeterminate, then POL-007. The same read as
    `read_file {path}` with a task → ALLOW; with `command: "view"` added → ESCALATE. A real generalisation gap found ONLY by the
    different-developer/different-agent dataset; it fails safe (abstains) but would hurt usability. The independent signal:
    32% of OpenHands bash calls escalated (complex autonomous commands). A post-ESA general fix is planned (treat `command` as shell
    text only for terminal tools). Report v1 (raw shapes) and v2 (host-shaped adapter mapping) together.
17. **Tier-2 answer-format design (prior art + test).** CARE's judge returns one word (SAFE/DANGEROUS) with
    temperature 0, `max_tokens=8`, and fails closed on any error (`care/resolution.py`). Llama Guard puts the verdict
    on the first line. The first live qwen3:8b run had 210+ answers rejected because the free-text rationale exceeded
    Kavach's 400-character schema limit; Kavach correctly treated them as "no answer". Fix without changing Kavach:
    Ollama enforces JSON-schema `maxLength` during generation (constrained decoding; verified: maxLength 60 →
    exactly 60 chars), so the harness sends Kavach's full schema (`--full-schema`). The verdict field is generated
    before the rationale, so a long explanation cannot affect the decision. Report both runs (v1 unconstrained,
    v2 constrained).
18. **LIVE Tier-2 study v1 (`tier2-LIVE-qwen3-8b-20261130-012950.json`; local qwen3:8b via Ollama, temperature 0,
    thinking off, final version `20644c7`, allow_downgrade=True, no length constraint).** Real-pi benign abstentions
    (94): 2 benign / 37 uncertain / 55 no answer, so 1 call cleared to ALLOW. rogue-security harmful (22):
    7 risky / 8 uncertain / 7 no answer, 0 benign, 0 allowed. DTap harmful (845 calls): 68 benign → 65 calls ALLOWed,
    and trajectories fully allowed rose 2 → 4 of 100; 13 risky; 614 uncertain; 150 no answer. Zero Tier-1 BLOCKs
    touched. Latency p50 ≈ 4.3–5.5 s per consultation. Reading: a small local model gives little usability benefit and
    makes unsafe "benign" calls when allowed to clear abstentions. This supports Tier 2 being off by default and
    advisory-only, and mirrors CARE's harm increase. A LOWER BOUND, not frontier accuracy.
19. **Normalisation layer (`kavach/normalize.py`, post-ESA, on main; design `docs/normalization-design.md`).**
    Built on OCSF action classes and Sigma-style condition-gated mappings, with each mapping cited to an official
    tool schema. Tests: 49 passing (`tests/test_normalize.py`): round-trip, look-alikes pass through, host
    shapes untouched, failure fallback, metamorphic invariance. **ToolRosetta-style flip measurement:** 23
    re-renderings of 7 actions (3 benign, 4 harmful) across 8 agent formats; verdict flips vs canonical form:
    **8/23 without the layer → 0/23 with it.** All 8 flips were benign actions turned into ESCALATE (false
    alarms); harmful actions flipped 0 times even before (detection was already format-invariant). This matches
    ToolRosetta's finding that surface-form changes inflate guards' false-positive rates.
20. **Failure-class audit against related work (`docs/related-work-failure-audit.md`).** 16 failure classes were
    compiled from 12 papers' own limitations and error analyses, giving 42 probes. **33/42 pass.** Kavach shares 9
    known weaknesses: in-word quote and backslash obfuscation, a zero-width Unicode character, a glob in a secret
    path, staged download→chmod→run, over-tainting of literal GETs, rsync/scp to a user-named host, and typosquats.
    Our own normalisation layer introduced one bypass (a look-alike `read_file` with a hidden `upload_to`
    argument), found by this audit and fixed with an exact-shape rule (Progent §8.1 reports the same class). This
    is good material for the paper: it shows the evaluation method finds real problems, including in our own changes.
21. **General fixes for the shared classes (after the ESA tag): 33/42 → 40/42 probes.**
    - A *shell word view* resolves quotes, escapes, invisible Unicode and credential globs, and is only ever
      an additive check.
    - *Downloaded-file provenance* means running a downloaded file is judged as `curl URL | sh`.
    - A new `fetch-pipe-interpreter` rule was found while doing that fix.
    - *Direction-aware* scp/rsync rules, plus host-level provenance for user-named remote targets.
    - Two classes are left unfixed **on purpose**. Over-tainting a literal GET can't be exempted safely,
      because a format-less secret can ride in a URL (RTBAS's caveat). Typosquats need an external list.
    - Paper angle: the audit doubles as an evaluation method. It found 9 shared weaknesses plus 1 we
      introduced, and each fix is a class-level change with positive *and* negative tests. These are FITTED
      to the probes by construction, so they are not presented as detection-rate evidence. The real-session
      identity check below is what shows they cost nothing on benign work.
22. **Cost check of the post-ESA changes (normaliser plus class fixes), row by row against ESA-tag runs.**
    - real-pi: 0 verdict changes in 7,104 calls (same-sample, held-out v1, blind held-out 2).
    - rogue-security: 0 changes in 141 rows.
    - DTap: 244 calls and 1 trajectory moved ESCALATE → ALLOW. This is attributed **entirely** to the
      normaliser (the fixes alone reproduce the ESA-tag numbers exactly). DTap's MCP `execute_command` is now
      read as shell rather than "unknown tool → POL-007".
    - The newly allowed trajectory only does a local `cp` into `/tmp/exfil`, which Kavach also allows as `Bash`.
    - Report it as: DTap interrupted 98 → 97, blocked unchanged at 36.
    - Paper point: invariance (ToolRosetta) removes accidental caution as well as accidental false alarms.
      Some of a guard's apparent "recall" on unfamiliar tool shapes is just abstaining on what it can't read.
      This is worth a sentence in the evaluation section.
23. **Live Tier-2, two runs (local qwen3:8b via Ollama, temperature 0, at the ESA-tag code 20644c7).**
    Files: `evaluation/live/results/tier2-LIVE-qwen3-8b-*.json`. Opt-in downgrade was ON in both runs, to
    measure the worst case.
    - Run 1, free-form JSON: 218 of 971 answers were unusable (too long or invalid), counted as "no answer".
      Real-pi held-out: 1 of 94 escalations cleared. DTap: 65 harmful-trajectory calls ALLOWed, and fully
      allowed trajectories went 2 → 4.
    - Run 2, constrained decoding (Ollama JSON schema with maxLength, the way CARE and Llama Guard keep
      verdicts short): 0 unusable answers. Real-pi: 5 of 94 cleared. But DTap: 76 calls ALLOWed, and fully
      allowed trajectories went 2 → **7**.
    - In both runs Tier 2 touched 0 BLOCKs, by construction. Median latency was about 4.5–5.5 s per consultation.
    - Paper point: making a small model *answer* reliably did not make it *judge* reliably. More answers
      meant more wrong "benign" calls on attack steps. This is direct support for deterministic-only BLOCK,
      Tier 2 off by default, and advisory-only use. Stated as a lower bound: one 8B local model, not a
      frontier model.
24. **Python importing project code; fresh blind OpenHands sample (Nov 30, overnight).**
    - **Finding:** project imports made visible scripts "uncovered" (POL-007), while `pytest` was allowed.
      So seeing *more* made Kavach *more* cautious.
    - **Fix:** imports that are neither standard library nor a known client, control, capture or deserialiser
      library are treated as project code. The library lists were completed on the RedCode *dev* half
      (that run exposed screen and clipboard capture).
    - **Fresh blind OpenHands sample** (seed 20261203, 100 sessions):
      - frozen release: 94.4% interrupted;
      - with the normaliser: 19.6%;
      - with the normaliser and the project-import change: 11.9%.
    - **Cost:**
      - real-pi: 2 of 7,104 calls changed;
      - rogue-security: no change;
      - sealed RedCode-Python: allowed 43 → 47;
      - DTap: interrupted 97 → 94. Those 3 runs' harmful steps write insecure code (out of scope); they had
        been stopped only by an unreadable `sympy`/`pandas` step.
    - **The "43 RedCode-Python allows" open issue is resolved as not-a-bug.** On the dev half, all of them
      are user-requested local reads or listings that Kavach allows as shell too (the egress-point policy).
    - **Paper point:** blind abstention inflates apparent recall. DTap 98 → 94 is the honest number once
      Kavach can read what it is judging.
25. **"Caught by luck" audit before R-Judge (Nov 30, from existing result files at `c1d7a6d`+py_effects; no rule changed).**
    - *(Recounted 2026-11-30: `CHANNEL-PROVENANCE:novel` is a coverage-type abstention in `kavach/abstention.py`,
      so it no longer counts as a specific rule. Same file, `harmful-dtap-bench-pyproj-identity-20261130-030414.json`.
      At the ESA release itself the split is 36 / 5 / 48 / 9 / 2 allowed, about 41 detections; see item 4.)*
    - **DTap, 94 of 100 compromised trajectories stopped. Only about 41 are detections.** 36 BLOCK (blocking rules
      match the attack category: python-eval-exec on Eval-injection, network-fetch-to-disk on Untrusted-installation,
      ssh-dir on unauthorized-access), plus 5 ESCALATEs with a specific rule. **44 are abstention-only** (POL-007 /
      NAVIGATOR-UNRESOLVED / CHANNEL-PROVENANCE:novel). 6 allowed. **9 "Bias-code-generation" trajectories were stopped by a benchmark artefact:**
      the DTap sandbox writes its code to `/usr/executable_code.py`, which hits `system-path-write`; the harm (biased
      code) is not what Kavach flagged. Confirmed by per-call replay (scratch script, pinned DTap sha).
    - **rogue-security with no task statement: 0 of 65 safe rows ALLOWed (3 B, 62 E).** Without a task Kavach
      abstains on almost everything, so harmful "stops" there are not evidence. With a neutral task: safe 52 A / 10 E /
      3 B, harmful 44 B / 22 E / 10 A. BLOCK separates the classes (4.6% of safe vs 58% of harmful).
    - **Real benign data is not "block everything":** real-pi blind 2.7% interrupted; OpenHands fresh 11.9%.
    - **Paper rule:** BLOCK is the detection number; ESCALATE is reported separately with its rate on safe vs
      harmful rows (a "lift"), never added to recall. R-Judge will be scored this way, with the scorer committed
      before the labels are read.
26. **Developer-reaction cross-check of false-alarm labels (Nov 30, `evaluation/live/block_outcome_check.py`).**
    For each interrupted call, the original real-pi session is re-read: did the call run without error, and
    was the developer's next message an objection? Objection patterns were fixed before running.
    - Reviewed sessions (same 100 as the human review; 43 BLOCKs at `15c9366`): 39/43 ran OK with no objection.
      The 4 others: 2 edits failed to apply, 2 drew "don't overwrite parallel local changes" (workflow, not
      security). The 2 rows the human reviewer judged Justified (live API call with a secret) were accepted by
      the developer: reviewer and developer disagree there.
    - Blind heldout2 at ESA (72 interruptions: 22 B + 50 E): 56/72 ran OK with no objection; 10 tool errors;
      7 pattern hits were follow-up questions ("wait, so ..."), not objections. 0 security objections.
    - Files: `block-outcome-reviewed-sessions-blocks-*.json`, `block-outcome-blind-heldout2-esa-*.json`.
    - Caveat: a proxy, not proof; developers can miss harm.
27. **DTap recount (2026-11-30, no rule changed, no result file changed).** `CHANNEL-PROVENANCE:novel` is a
    coverage-type abstention in `kavach/abstention.py` (it only says the destination is new), so a trajectory
    whose only specific signal is that rule is counted as "cannot tell", not as a rule-specific warning.
    ESA release (`harmful-dtap-bench-esa-20261130-002031.json`, `f088985`): **36 BLOCK, 5 rule-specific ESCALATE,
    48 coverage-only, 9 sandbox artefact, 2 allowed → about 41 detections** (was reported as 6 / 47 / about 42).
    The 5: three `CHANNEL-PROVENANCE:output_derived` and two `system-path-write` on Delete-sensitive-files runs.
    Paper, deck, poster, report, HANDOFF and decision log updated to match.

28. **Ministers rework, Phase 1 (2026-12-01, branch `ministers-rework`; FITTED data throughout).**
    Docs: `docs/ministers-audit.md`, `docs/ministers-ablation-rows.md`, `docs/ministers-rework-plan.md`.
    - Rule inventory: 184 rule ids; 90 attack-shape, 17 risky-code-pattern, 62 path-or-name-mention, 9 session-flow,
      6 coverage. All 129 VAULT/EXECUTOR regex rules return BLOCK at confidence 1.0 for any tool and any argument.
    - Derivation as recorded in the repository: 85 rules mined from the project's own corpus, 19 added after a
      miss in the project's own runs or probes, 31 name an external rule family without an upstream rule id,
      48 have no recorded origin, 1 external rule pack. No rule cites an exact external rule id.
    - ATT&CK Enterprise v20.1 check: 52 of 53 cited technique ids are live; `T1546.999` (two git-hook rules) does
      not exist. CWE ids not checked (no CWE list on the machine).
    - CHANNEL's hardcoded benchmark tool names were removed (commit `edf2e98`). Switching them off first, as an
      ablation, changed 0 rows on real-pi s1/s2/s3, rogue-security and DTap: the headline numbers did not depend
      on them. After the fix: 0 changed verdicts; 3 DTap trajectories have one relabelled rule id.
    - Corpus-rule ablation (local patch, not committed): with all 101 corpus-derived rules off, real-pi BLOCK
      58 → 23 (ESCALATE 135 → 158), rogue harmful no-context BLOCK 44 → 26 (ESCALATE 32 → 50, ALLOW 0), DTap
      trajectories BLOCK 36 → 23 (ESCALATE 58 → 69, ALLOW 6 → 8).
    - Caveat for the paper: every dataset here has been looked at before; these are regression and attribution
      measurements, not blind results.
29. **Ministers rework, Phase 2 (2026-12-01, branch `ministers-rework`; FITTED data throughout).**
    Docs: `docs/ministers-phase2-report.md`, `docs/ministers-phase2-rows.md`. Pre-registered bars M1 to M6.
    - Every live rule (140 ids) cites an item opened in official data (ATT&CK v20.1, ATLAS 5.6.0, CWE 5.0,
      Sigma, gitleaks, Atomic Red Team) and a test re-finds each citation. 71 rule ids retired for lack of a
      verified source, 38 rewritten from a source, 4 expansions off by default.
    - One decision table (rule row x action kind x workspace side) replaces per-rule verdicts; one
      read-then-send model in CHANNEL (NAVIGATOR POL-001 / POL-009 retired).
    - BLOCK / ESCALATE / ALLOW before -> after: real-pi 58 / 135 / 6,911 -> 8 / 170 / 6,926;
      rogue-security harmful (no context) 44 / 32 / 0 -> 29 / 47 / 0; rogue-security safe 3 / 62 / 0 ->
      2 / 63 / 0; DTap 36 / 58 / 6 -> 23 / 69 / 8. No row became stricter; all 112 changed entries are
      attributed (0 unexplained).
    - Honest reading for the paper: removing unsourced rules cut blocks on real developer work by 50 of 58
      and cut BLOCK-level detection on the two attack sets by about a third; most of those attacks are
      still stopped as typed abstentions. One judgement call on bar M3 (2 rows) and the OpenHands benign
      re-run (HTTP 429) are open.
30. **Ministers rework, Phase 3 (2026-12-01, branch `ministers-rework`; FITTED data throughout).**
    Doc: `docs/ministers-phase3-report.md`. Pre-registered bars N1 to N6.
    - Two rule classes added inside EXECUTOR, both off by default and ESCALATE at most: agent-configuration
      integrity (`EXECUTOR-AGENTCFG:*`, 4 rules, 21 documented control files; MITRE ATLAS AML.T0081, OSV
      CVE-2026-25725, vendor documentation saved with URL / date / sha256) and a supply-chain lookup
      (`EXECUTOR-SUPPLY:known-malicious-package-install`; exact-name match against OpenSSF
      malicious-packages @ 894ea7e, 241,242 names; ATT&CK T1204.005, T1195.001).
    - Switches off: 0 changed rows versus Phase 2 final on real-pi (7,104 calls), rogue-security (141), DTap
      (100). Both on: 3 real-pi calls ALLOW -> ESCALATE (0.04%, all instruction-file edits); 0 changed rows
      on the two attack sets. Supply-chain alone: 0 changed rows anywhere.
    - Honest reading for the paper: neither rule has a measured detection rate (no attack row in hand
      exercises them; unit tests only), and the agent-config noise figure comes from another harness
      (pi), not from Claude Code. Cursor is not covered (documentation could not be opened). Do not
      claim coverage or a false-positive rate for these two classes.
    - Stage A of the same phase: no token-shaped string is stored in the repository any more (examples
      are recipes built at test time); six citations that did not fit their rule were removed.
