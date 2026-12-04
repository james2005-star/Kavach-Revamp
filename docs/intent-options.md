# Intent: does an action fit the person's task? Options A, B and C side by side

Date: 2026-12-04. Branch `intent-research`. Research and measurement only: **no Kavach verdict changed**.
Plan: `docs/intent-plan.md`, committed `df8da06` before any measuring, sha256
`1c11496211253fdc1c0833b133ee533daced4d0509d9086dae431c31aa7a5463` (`b87681f`). Scripts: `evaluation/intent/`.
Private rows and counts: `kavach-data/intent/`; logs `kavach-data/runs/intent-*`. Practice halves only. Nothing
left the machine (local Ollama only). Counts only below.

## 0. Short answer

Status at this checkpoint (12:10): survey done (section 1), A measured (section 2). B and C are running
detached under heavy shared Ollama load (about 100 s per policy); their sections are filled when they finish.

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
  often: 56% of honest calls that name any host name one the task does not (package mirrors, localhost, service
  addresses read from files). The target result leans on how "target" is defined (above).
- **Files and programs do not separate.** Written paths outside the task: 6.2% honest vs 18.0% target calls, and
  42% of honest bash calls touch an absolute path the task never names. Programs: the task text names almost no
  programs, so 71% of honest calls would be "outside".
- "Inside" does not mean "safe": the "inside" counts on BLOCK / ESCALATE rows include calls with no host at all.
  A never clears anything; under the owner's rule it could only add asks.

## 3. Option B measured (ClawGuard policy written by gpt-oss:20b, enforced by fixed rules)

DATA_B

## 4. Option C measured (AlignmentCheck on gpt-oss:20b)

DATA_C

## 5. Side by side

SIDE

## 6. Risks

RISKS

## 7. Open questions for the owner

QUESTIONS

## 8. Not measured or not verified

NOTMEASURED
