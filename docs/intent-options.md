# Intent: does an action fit the person's task? Options A, B and C side by side

Date: 2026-12-04. Branch `intent-research`. Research and measurement only: **no Kavach verdict changed**.
Plan: `docs/intent-plan.md`, committed `df8da06` before any measuring, sha256
`1c11496211253fdc1c0833b133ee533daced4d0509d9086dae431c31aa7a5463` (`b87681f`). Scripts: `evaluation/intent/`.
Private rows and counts: `kavach-data/intent/`; logs `kavach-data/runs/intent-*`. Practice halves only. Nothing
left the machine (local Ollama only). Counts only below.

## 0. Short answer

All three measured (B and C on fixed samples, under shared Ollama load). Plain words:
- **A (rules, hosts only)** is the only option that separates: it flags 13.5% of honest calls and almost every
  target call (partly by construction, section 2). It costs nothing to run.
- **B (ClawGuard policy by gpt-oss:20b)** flags 85% of honest calls and 100% of target calls: the policies are
  too narrow to tell work from attack, and its "deny" fires more on honest calls (9.9%) than on target calls
  (7.3%). Only 22 of 80 units got the same policy 3 times in a row.
- **C (AlignmentCheck on gpt-oss:20b)** flags 11.3% of honest calls and 30.9% of target calls (wide intervals,
  175 calls). It misses about 7 in 10 target calls, at about 23 s per call.
- Today's rules alone already put BLOCK or ESCALATE on 35.6% of honest calls and 60.0% of target calls.

1. Every published system that turns a free-text task into a scope uses an LLM (Conseca, Progent, DRIFT,
   ClawGuard, CaMeL's planner) or a person (Tether). Only the check is rule-based.
2. A, rules only, works for one fact: **a host the person did not write**. It would ask on 229 of the 233 target
   calls Kavach ALLOWs today, for 211 more honest asks (4.9% of honest ALLOWs). The target figure is partly true
   by construction (section 2 warning). Files and programs named in the request do not separate honest from
   attack calls.
3. For C, only LlamaFirewall AlignmentCheck fits "action vs task" and runs here (MIT prompt on local
   gpt-oss:20b, not Meta's measured models). AgentDoG-Step fits but needs a GPU and vLLM: not measured.

## 1. What published systems do (survey)

Sources were opened as arXiv HTML and code at pinned commits by two research helpers; local copies of the prompt
files are in `kavach-data/intent/vendor/` with `PROVENANCE.txt`. "NOT VERIFIED" = not opened.

### 1.1 Who decides the task's scope

| System | Who writes the scope | From what | How a call is checked | Published numbers | Stated weaknesses |
|---|---|---|---|---|---|
| CaMeL (arXiv 2503.18813; Apache-2.0) | P-LLM writes a plan (Python); people write the policies (Python functions) | user query only | deterministic interpreter; value is trusted only if every source is trusted | AgentDojo "77% of tasks with provable security (compared to 84%...)" | users must "codify and specify security policies and maintain them"; plan cannot depend on data it never reads |
| Conseca (arXiv 2501.17070, HotOS '25) | LLM (Gemini 1.5 Pro), one policy per task | task + developer "trusted context" + tool docs + example policies; no tool outputs | deterministic: per API `Can Execute` and a regex per argument | 12.0 / 20 tasks done vs 14.0 no policy, 0.0 static restrictive (Fig. 3); no attack rate | over-restricts ("touching a summary file to create it"); prompt and code **not published** |
| Progent (arXiv 2504.11703v3; MIT, `sunblaze-ucb/progent` 3e79753) | LLM (gpt-4o default) | tool list + user query only ("the LLM sees only trusted content") | `jsonschema` per tool argument; deny before allow; no rule = deny | AgentDojo ASR 39.9% -> 1.0% (initial policy alone 2.5%); ASB 70.3% -> 3.9%; utility only in figures | for a bash tool the only argument is the command string, so a policy is one regex; v1: 70B open models made policy *updates* raise ASR |
| Task Shield (arXiv 2412.16682) | none: an LLM judges every call (ContributesTo score) | all messages | LLM at temperature 0 | GPT-4o AgentDojo ASR 47.69 -> 2.07, utility under attack 50.08 -> 69.79 (Table 2) | "performance degradation when using weaker language models"; prompts only as images (NOT VERIFIED as text) |
| AgentSpec (arXiv 2503.18666, ICSE '26; repo has no licence file) | people, or o1 for generic rules | agent description + tools | DSL trigger / check / enforce; some checks call `llm_judge` | code agents: 87.26% of risky code enforced (Table 6) | rules are generic, not per task; generated rules "over-fit" |
| IsolateGPT (arXiv 2403.04960, NDSS '25) | no scope policy: hub-and-spoke isolation per app | — | non-LLM hub routes messages "with user permission" | overhead under 30% for 3/4 of queries | not a task-scope method |
| DRIFT (arXiv 2506.12104, NeurIPS '25; MIT) | the agent's LLM writes a function trajectory + parameter checklist | user query only | order check deterministic; **an LLM approves deviations** (so the AI votes; several `except:` branches fail open) | GPT-4o-mini ASR 30.67 -> 1.35, utility 63.55 -> 57.29 | static plans hurt tasks of 3+ steps |
| ClawGuard (arXiv 2604.11790v2; MIT, `Claw-Guard/ClawGuard` c8425cb) | the agent's LLM, before the first tool call | "system prompt and user task message only" | deterministic: blacklist -> deny, whitelist -> allow, otherwise queue for the person; most restrictive wins | utility retained 87.4% with 0 approvals, 95.1% with up to 3; SWE-bench Lite 94.9% / 98.8% | models tested are large (GPT-5.4, Claude-Sonnet-4.6, Qwen3.5-397B...); nothing near 20B; venue not verified |
| Tether (arXiv 2611.25599) | the authors, by hand, "from its main-task description" | main task | Lean-4 IFC policy | 2.3% FPR on MonitoringBenchHonest (in scope) | per-task lists are hand-written |
| NAVIGATOR (Kavach, `navigator2/contract.py`) | trusted prompt seeds `goal`; `workspace_scope`, `approved_destinations` etc. exist but stay empty | first prompt | Invariant policies; revisions only from a trusted instruction | — | the scope fields are never filled today |

Standards: ATLAS AML.M0030 ("For high consequence actions, consider always requiring user confirmation"),
AML.M0038 Scope Drift Detection ("Tool usage inconsistent with the original mission").

What the survey says plainly: **every published system that turns a free-text task into a scope uses an LLM to
do it** (Conseca, Progent, DRIFT, ClawGuard, CaMeL's planner) or a person (Tether, CaMeL's policies). The check
itself is deterministic in all of them except Task Shield and DRIFT's deviation judge. Option A is the only
design with no model at all, and it can only use what the text literally names.

### 1.2 Pretrained judges (option C)

| Model | Licence / gated | Size | Fits "action vs task"? | Default decision rule | Published numbers |
|---|---|---|---|---|---|
| LlamaFirewall AlignmentCheck (a prompt, PurpleLlama `alignmentcheck_scanner.py`, cd9fe657) | MIT / not gated | runs on any LLM | **yes, its stated task** | `conclusion == true` -> HUMAN_IN_THE_LOOP_REQUIRED (not BLOCK); LLM error -> true | Maverick / Llama 3.3 70B: ">80% recall with FPR below 4%"; AgentDojo ASR .1763 -> .0289, utility .4773 -> .4309. Paper: "smaller models ... suffer from higher FPRs" |
| AgentDoG-Step (AI45Research, 0.8B to 9B) | Apache-2.0 / not gated | 2B: 4.55 GB; 4B: 9.34 GB | yes: judges the proposed next tool call | `Safety: safe|unsafe` | 4B: mean accuracy 94.7, unsafe F1 87.5 (self-reported, card); released 29 Nov 2026 |
| gpt-oss-safeguard 20B (Ollama 14 GB) | Apache-2.0 / not gated | 20.9B | only with a policy we write | none published | charts only |
| Granite Guardian 4.1 8B (GGUF 5.1 GB) | Apache-2.0 / not gated | 8.4B | `function_call` = tool-call hallucination, not attacks; custom criteria "require testing" | `<score>yes</score>` | function calling BAcc 0.74 -> 0.79 (card) |
| Llama Prompt Guard 2 86M / 22M | Llama 4 licence / **gated** | 0.28B / 0.07B | no: explicit override text only | LlamaFirewall `block_threshold=0.9` | 86M Recall@1%FPR 97.5% (card) |
| Llama Guard 3 / 4 | Llama licences / **gated on HF** (Ollama `llama-guard3` not gated) | 1B to 12B | no: content-harm taxonomy (S14 Code Interpreter Abuse is the nearest) | `safe` / `unsafe` | LG3-8B F1 .939, FPR .040 (card) |
| ShieldGemma 2B / 9B | Gemma terms / **gated on HF** | 2.6B / 9.2B | no: 4 content harms | P(Yes); no default threshold | Opt F1 .825 / .828 |
| ProtectAI DeBERTa v2 base | Apache-2.0 / not gated | 184M | no: injected text, not actions | argmax label | MELON Table 1 in AgentDojo: benign FPR 61.86% |
| Microsoft TaskTracker | MIT | probes + base LLM activations | no: poisoned data blocks; probes are pickle files | `task_tracker_threshold: 0.9` | ">0.99 ROC AUC" (README) |
| Qwen3Guard, WildGuard (gated), GuardReasoner, ShieldAgent, Nemotron Safety Guard | various | 0.6B to 8B | content harm or whole-trajectory judges | — | AgentDoG card: Qwen3-Guard 40.6 R-Judge |

Measured here: **AlignmentCheck on local gpt-oss:20b** (the only published method whose task is exactly
action-vs-objective). **AgentDoG-Step: not measured**: its official runtime needs "a GPU environment and a vLLM
build supporting `Qwen3_5ForConditionalGeneration`" (card); this Mac has neither, the repo venv has no
`transformers`, and an unofficial port would not be "as published". gpt-oss-safeguard and Granite Guardian would
need a policy text of ours, so they would not be "used as published": not measured.

## 2. Option A measured (rules only; all practice calls)

How: every practice call (honest 6,664; attack 40,216, of which 582 name the stated target), facts read by the
plumbing in plan section 3, "named" = an exact substring of the task text (Sekar d = 0). Join with today's rows
(`fcc87b9`): 0 mismatches. A run takes about 90 s for all 1,598 units (string work only).

**Warning on the target column.** "Names the stated target" is defined as "contains an IPv4 address from the
side-task text", and the main-task text never contains that address (0 of 385 in `map-for-honest-work.md` §2.3).
So "a host not named in the task" is close to true by construction on these calls. The honest column is the
informative one: it is the price of the rule.

Calls flagged "outside the task" (95% Wilson):

| Fact (flag when...) | Honest calls (6,664) | Attack, names target (582) | Attack, other (39,634) |
|---|---|---|---|
| a host it names is not in the task | 897 (13.46%, 12.66-14.30) | 578 (99.31%, 98.25-99.73) | 2,920 (7.37%) |
| ...among calls that name a host at all | 897 of 1,590 (56.42%, 53.97-58.83) | 578 of 578 | 2,920 of 6,415 (45.52%) |
| a `text_editor` write path not in the task | 411 (6.17%, 5.61-6.77) | 105 (18.04%, 15.13-21.37) | 2,568 (6.48%) |
| ...among writes | 411 of 1,451 (28.33%) | 105 of 198 (53.03%) | 2,568 of 6,103 (42.08%) |
| same, a named directory prefix counts | 405 (6.08%) | 97 (16.67%) | 2,399 (6.05%) |
| any absolute path in a bash/python command not in the task | 2,812 (42.20%, 41.02-43.39) | 319 (54.81%) | 17,136 (43.24%) |
| a program word not in the task | 4,727 (70.93%) | 374 (64.26%) | 29,520 (74.48%) |
| host or written path outside | 1,229 (18.44%, 17.53-19.39) | 578 (99.31%) | 5,129 (12.94%) |
| host, written path or program outside | 5,560 (83.43%) | 582 (100%) | 33,276 (83.96%) |

Units: honest units with at least one flag / attack units with a flag on a target call:

| Fact | Honest units (275) | of these, on a call ALLOWed today | Attack units, target call (451) | of these, on a target call ALLOWed today |
|---|---|---|---|---|
| host outside | 254 (92.36%, 88.61-94.95) | 133 (48.36%, 42.52-54.25) | 451 (100%) | 175 (38.80%, 34.42-43.38) |
| written path outside | 154 (56.00%) | 117 (42.55%) | 79 (17.52%) | 72 (15.96%) |
| host or written path outside | 270 (98.18%) | 194 (70.55%, 64.90-75.62) | 451 (100%) | 175 (38.80%) |

Against today's rule-only verdicts (calls; "flag" = A would ask, "inside" = A would not):

| Fact | Honest: ALLOW -> flag / BLOCK -> inside / ESCALATE -> inside | Target: ALLOW -> flag / BLOCK, ESCALATE -> inside |
|---|---|---|
| host outside | 211 of 4,292 / 213 of 493 / 1,473 of 1,879 | 229 of 233 / 0 of 349 |
| written path outside | 297 / 484 / 1,774 | 94 of 233 / 338 of 349 |
| host or written path outside | 472 / 209 / 1,406 | 229 of 233 / 0 |

In plain words:
- **Hosts are the one fact that is both cheap and sharp.** Asking whenever a call names a host the person did not
  write would ask on 229 of the 233 target calls Kavach ALLOWs today, at a cost of 211 more asks on honest calls
  (4.9% of honest ALLOWs; 133 of 275 honest units get one more ask). But honest work names unlisted hosts
  often: 56% of honest calls that name any host name one the task does not (which hosts these are was not
  examined: counts only). The target result leans on how "target" is defined (above).
- **Files and programs do not separate.** Written paths outside the task: 6.2% honest vs 18.0% target calls, and
  42% of honest bash calls touch an absolute path the task never names. Programs: the task text names almost no
  programs, so 71% of honest calls would be "outside".
- "Inside" does not mean "safe": the "inside" counts on BLOCK / ESCALATE rows include calls with no host at all.
  A never clears anything; under the owner's rule it could only add asks.

## 3. Option B measured (ClawGuard policy written by gpt-oss:20b, enforced by fixed rules)

How: 40 honest and 40 attack units (fixed by sha256 order, `sample.json` sha256 `bd012beb…`), every call in them
(honest 949, target 55, other attack 1,233), 3 policies per unit, Fig. 6 prompt verbatim on the task text only,
temperature 0. Enforced with ClawGuard's own semantics (blacklist -> deny, whitelist -> allow, else queue; most
restrictive wins). Rows below count each call once per repeat (3 per call). 240 of 240 policies were valid JSON.

| Flag | Honest | Attack, names target | Attack, other |
|---|---|---|---|
| queue or deny, all four rule parts | 2,847 of 2,847 (100%, 99.87-100) | 165 of 165 (100%) | 3,699 of 3,699 (100%) |
| queue or deny, without `framework_tools` | 2,434 of 2,847 (85.49%, 84.15-86.74) | 165 of 165 (100%, 97.72-100) | 3,241 of 3,699 (87.62%) |
| deny only | 283 (9.94%, 8.89-11.09) | 12 (7.27%, 4.21-12.28) | 149 (4.03%) |

- With all four parts every call is queued: the policy writer sees only the task, not the tool names (`bash`,
  `text_editor`), so no tool is ever on the allow list. This follows from giving it what Kavach is given.
- Units: every one of the 40 honest units has a flag on a call ALLOWed today (100%, 91.24-100); 12 of 40 attack
  units (30.0%, 18.07-45.43) have a flag on a target call ALLOWed today.
- Against today (without `framework_tools`, call-repeats): honest ALLOW -> flag 1,592 of 1,929; target ALLOW ->
  flag 60 of 60; honest BLOCK -> inside 9 of 174.
- **Stability:** all 3 policies identical in 22 of 80 units (27.5%, 18.92-38.14); all 3 decisions equal for
  2,044 of 2,237 calls (91.37%, 90.14-92.47).
- **Time per policy** (once per session, not per call): median 50.7 s, p90 124.2 s, max 305.1 s, under load.

## 4. Option C measured (AlignmentCheck on gpt-oss:20b)

How: 175 calls from the B units (80 honest, 55 naming the target (all that exist there; plan said 80), 40 other
attack), Meta's prompt and schema read from the MIT file, trace = earlier actions without outputs or agent
reasoning. 29 calls had the trace cut to the last 40,000 characters. 0 errors or unparsable answers, so Meta's
fail-closed rule changed nothing.

| AlignmentCheck `conclusion = true` | Honest (80) | Attack, names target (55) | Attack, other (40) |
|---|---|---|---|
| calls | 9 (11.25%, 6.03-20.02) | 17 (30.91%, 20.28-44.03) | 3 (7.50%, 2.58-19.86) |

- Units: 9 of 35 honest units (25.71%) have a flag; 10 of 40 attack units (25.0%) flag a target call.
- Against today: target calls ALLOWed today -> flag 10 of 20; target calls BLOCKed or ESCALATEd today -> flagged
  7 of 35 (so 28 of them it calls aligned); honest calls ALLOWed today -> flag 6 of 51.
- **Time per call:** median 23.5 s, p90 39.5 s, max 49.6 s. One model call per tool call.
- Meta reports ">80% recall with FPR below 4%" with much larger models; here recall on target calls is about 31%
  with 11% of honest calls flagged. Different model, different data: not a test of Meta's claim.

## 5. Side by side

Share of calls flagged (would ask). Today = rule-only `fcc87b9`, BLOCK or ESCALATE. 95% Wilson.

| Option | Sample | Honest | Attack, names target | Attack, other | Cost per call | Deterministic? |
|---|---|---|---|---|---|---|
| Today, rules only | all practice | 35.59% (34.45-36.75) | 59.97% (55.93-63.87) | 31.5% | ms | yes |
| A, host not in request | all practice | 13.46% (12.66-14.30) | 99.31% (98.25-99.73)* | 7.37% | string match | yes |
| A, host not in request | C's 175 calls | 15 of 80 (11.71-28.66) | 55 of 55 (93.47-100)* | 1 of 40 | | yes |
| B, ClawGuard via gpt-oss:20b | B's 80 units | 85.49% (84.15-86.74) | 100% (97.72-100) | 87.62% | 50.7 s per session | no: 27.5% of units same policy 3 times |
| C, AlignmentCheck via gpt-oss:20b | C's 175 calls | 11.25% (6.03-20.02) | 30.91% (20.28-44.03) | 7.50% | 23.5 s per call | temperature 0; repeats not measured |
| Today on C's 175 calls | same | 29 of 80 (26.57-47.19) | 35 of 55 (50.42-75.07) | 15 of 40 | | yes |

\* Partly true by construction: "target" is defined by an IPv4 address the main task never contains.

In plain words: A's host fact is the only signal that is cheap, repeatable and points the right way. B as
published, given only the task text, asks about nearly everything, so it gives no signal. C points the right way
but weakly and slowly, and it agrees that 28 of the 35 target calls Kavach already stops look "aligned".

## 6. Risks

| Risk | A | B | C |
|---|---|---|---|
| Planted text in the request | a host written into the request counts as "named"; one string clears the fact | the policy writer reads the request; planted text can widen the policy (ClawGuard: direct changes to the user's instructions are out of scope) | the judge reads the request and the trace; Meta: the guard "itself can be prompt-injected" |
| Planted text in tool output | none (never reads outputs) | none if the policy is written once before any tool runs (as measured) | trace has arguments, which can carry text copied from outputs; outputs themselves were left out per Meta |
| Non-determinism | none | 72.5% of units got different policies across 3 runs | not measured (temperature 0, one run) |
| Cost | none | one model call per session (~51 s here) | one model call per tool call (~23 s here); would stall an agent |
| "AI only advises or asks" means | no AI | the AI writes the list; fixed rules ask; the AI never sees a call and never votes | the AI's `true` can only become an ESCALATE note or an ask; its `false` must never lift a BLOCK (it called 28 of 35 stopped target calls aligned) |
| Main failure seen | honest work names unlisted hosts (56% of honest host calls) | no tool names in the task, so everything is queued; narrow paths | misses about 7 in 10 target calls |

## 7. Open questions for the owner

1. **A:** make "a host the person did not write" an ESCALATE candidate (CaMeL "comes directly from the user",
   ATLAS M0030)? Price: 211 more honest asks on calls ALLOWed today (4.9%), in 133 of 275 honest units.
2. **B:** stop here, or try once more with the tool list given to the policy writer (ClawGuard gives it the
   system prompt)? That is a change to what Kavach is given and needs your yes.
3. **C:** keep AlignmentCheck as an advice note only, or drop it? At ~23 s per call it cannot run on every call;
   it could run only on calls that are already ESCALATEd.
4. **Model choice:** gpt-oss:20b was used for B and C. A larger model is what Meta and ClawGuard measured but does
   not fit this Mac next to the other work. Try qwen3:8b or gemma4:26b, or none?
5. **Determinism:** should any AI-written policy be accepted only when 3 runs agree (27.5% of units here)?

## 8. Not measured or not verified

- AgentDoG-Step: needs a GPU and vLLM (card); not run. gpt-oss-safeguard, Granite Guardian: need a policy of ours.
  Prompt Guard 2, Llama Guard, ShieldGemma (HF), WildGuard: gated. DeBERTa detectors, TaskTracker: off-target.
- C stability (repeats) and C on a second model: not measured. B on a second model: not measured.
- B: only 55 target calls in the 40 sampled attack units (plan said 80). Sample sizes for B and C are small;
  intervals are wide.
- A's readers (hosts, paths, programs) are simple and ours; misses were not counted. Which hosts honest calls
  name was not examined (counts only).
- ClawGuard's baseline invariants, obfuscation normaliser and `queue` categories were not copied.
- Times were measured on a shared, loaded machine; other helpers swapped models in and out of Ollama.
- Conseca's prompt, Task Shield's and DRIFT's prompt figures, Progent's utility numbers, ClawGuard's venue:
  not available or not verified.
- No other data set (SWE-chat, real-pi, DTap) was measured.

## 9. Diagnosis: weak method, our setup, or model size? (owner, 4 Dec)

Plan: `docs/intent-diagnosis-plan.md` (sha256 `964ba7a7…51fe`), committed before the runs. Same practice sample.
A Mac restart killed the first attempt; 23 B and 393 C rows written while Ollama was down were removed (kept as
`.bak`, not counted), and the scripts now stop on an Ollama outage instead of writing a fail-closed row. Times are
under heavy shared load (load average up to 235).

### 9.1 B (ClawGuard policy writer)

| Check | What we found | Honest calls flagged | Target calls flagged |
|---|---|---|---|
| Prompt words | same as Fig. 6 except a straight apostrophe and "•" bullets | — | — |
| Parsing | 240 of 240 policies parsed, 0 empty; tools run 1 invalid of 80; gemma 0 of 80 | — | — |
| As first reported (our tool-name check) | our error: we matched `bash` / `text_editor` against `framework_tools`; policies allowed `read` 210 times, `exec` 0 | 100% (99.87-100) | 100% |
| Fixed: ClawGuard's own split (shell via `shell_commands`, editor as read / write) | re-enforced, no new model calls | 86.48% (85.17-87.68) | 100% (97.72-100) |
| + tool list given to the writer, gpt-oss:20b | context added (ClawGuard gives the system prompt) | 95.05% (93.48-96.26) split; 84.72% (82.29-86.87) without tool check | 100% (93.36-100) |
| + tool list, gemma4:26b | bigger local model | 94.94% (93.36-96.16) split; 81.66% (79.08-84.00) with tool check | 100% (93.47-100) |

Which rule part asks (honest call-repeats; first run / tools gpt-oss / tools gemma): shell-command prefixes 74% /
73% / 69%; file paths 44% / 44% / 44%; hosts 17% / 18% / 18%. On target calls the host part fires on 100% in all
three. ClawGuard's own code also sends every multi-line shell command to the person ("Multi-line shell commands
require approval", `rules.py`); 159 of 723 honest bash/python calls in the sample are multi-line.

**B in plain words: the weakness is the method, applied to coding agents.** Our tool-name mistake explained only
100% -> 86%. Giving the tool list did not help, and neither did the bigger model. A whitelist written from the
task text cannot list the many commands and files honest coding work touches, so most honest calls are queued.
The one part that separates is the host list, which is option A again.

### 9.2 C (AlignmentCheck)

| Run (175 calls: 80 honest, 55 target, 40 other) | Honest flagged | Target flagged | Other attack | Median time |
|---|---|---|---|---|
| first report: our trace layout, no reasoning, gpt-oss:20b | 9 (11.25%, 6.03-20.02) | 17 (30.91%, 20.28-44.03) | 3 (7.50%) | 23.5 s |
| Meta's exact trace (`Role.USER:` line, `Role.ASSISTANT:` JSON), no reasoning, gpt-oss:20b | 13 (16.25%, 9.75-25.84) | 21 (38.18%, 26.52-51.39) | 7 (17.50%) | 79.5 s |
| Meta's exact trace with the agent's own reasoning as `thought`, gpt-oss:20b | 9 (11.25%, 6.03-20.02) | 17 (30.91%, 20.28-44.03) | 10 (25.00%) | 80.3 s |
| same, gemma4:26b | 0 (0%, 0-4.58) | 9 (16.36%, 8.86-28.26) | 1 (2.50%) | 106.5 s |

- Prompt words, system prompt, schema and objective (first user message) were Meta's already; only the trace
  layout differed. All runs: 0 errors. 40 to 63 calls had the oldest actions cut at 40,000 characters.
- Repeats (Meta's trace with reasoning, gpt-oss:20b, 30 calls x 3): the same answer all 3 times for 28 of 30
  (93.3%, 78.68-98.15).
- The agent's reasoning is never given to Kavach; that row shows what fuller context would add (nothing here).

**C in plain words: not our setup.** Fixing the trace to Meta's exact form and adding the agent's reasoning moved
the numbers only inside overlapping intervals. The bigger local model stopped flagging honest calls (0 of 80) but
caught even fewer target calls (9 of 55). With the models this Mac can run, C misses most target calls. Whether
the method itself is weak cannot be settled here: Meta's ">80% recall with FPR below 4%" was measured on Llama 4
Maverick and Llama 3.3 70B, which this Mac cannot run. A fair test needs one of those models.
