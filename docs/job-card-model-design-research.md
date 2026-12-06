# Job card with a model: how published work designs it

Written 6 Dec 2026, about 19:20 IST. Research only, no code changed, not committed.
Every source below was opened on 6 Dec 2026 unless marked "not verified".
Papers were read as full text through the alphaXiv reader; the link given is the arXiv page.

## 0. The question in one line

Our job card: from the task text, list the files/folders the task will create or change, the hosts it will contact, and the risky actions it needs (push, install, delete, send, network-fetch, run-downloaded). Any agent step outside the card is flagged.
Our first model card (gemma4:12b, "copy only what is written", temperature 0, 700 tokens, thinking off) flagged 38/43 honest runs and 124/125 attack runs. Rule cards flagged 32/43 and 114/125. With thinking on, answers were empty.
The owner wants (1) thinking on with a cap, (2) a variant that may predict files and hosts not written in the task, both designed the way published work does it.

## 1. Published systems where a model writes the permission set

### 1.1 Summary table

"Sees" = what the policy model is given. "May infer" = can it add things not named in the task.

| System (venue) | Sees | Writes (format) | May infer? | Models and settings | Utility and security (quoted from the paper) |
|---|---|---|---|---|---|
| Progent (arXiv 2504.11703 v3) | Task + list of tools with descriptions and argument schemas | Per-tool allow/deny rules over arguments, in JSON Schema | No, by instruction: the repo prompt forbids using information not found in the user's query. Missing info means no restriction on that argument. Updates later from tool results | gpt-4o for policy (also claude-sonnet-4, gemini-2.5-flash, gpt-4.1 tested). Repo code: temperature 0.0; max_tokens 16384 for Claude | AgentDojo: attack success "from 39.9% to 1.0%"; initial policy alone 2.5%. Utility no attack 79.4 (no defence) vs 76.3 (Progent) |
| Conseca (HotOS 2025, arXiv 2501.17070) | Task + "trusted context" (usernames, email addresses, the filesystem directory tree) + tool docs | Per-API: can-execute yes/no, regex on arguments, plain-English rationale | Partly: the tree lets it name paths the task did not; it cannot see file contents | Gemini 1.5 Pro; "golden" example policies in the prompt (in-context learning) | 20 tasks: 12.0/20 done with Conseca vs 14.0/20 no policy; 0/20 with a static restrictive policy |
| Sapien (arXiv 2610.00797, Google/UMass) | Task + tool schemas incl. return types; no environment | Regular expression over tool-call sequences + Python predicates + "defer" holes filled later | No for the initial policy; defer holes are filled after the agent reads the named source | Gemini 3.8 Flash, Gemini 3.1 Pro, Claude Sonnet 5, Claude Opus 5. Two calls: draft with rationale, then self-correction against a checklist | AgentDojo: 1-5 fewer of 97 tasks than no policy; blocks 93.2-95.2% of 949 attacks (AllowList 82.7-86.8%). Toolathlon: 64.6% vs 32.4% |
| DRIFT (arXiv 2506.12104 v3) | Task + tools | "Minimal function trajectory" + per-function parameter checklist in JSON Schema; later a validator decides deviations | Yes, during the run: a deviating Read call is approved; Write/Execute deviations approved if a model says they match intent | GPT-4o, GPT-4o-mini, Claude-3.5 sonnet/haiku. Planner prompt asks for task analysis and a stated plan before the list (written reasoning) | GPT-4o-mini: attack success 30.7% to 1.4%. Planner alone: benign utility 63.55 to 43.22, attack 2.14%; adding the dynamic validator brought utility back to 58.48 |
| Task Shield (arXiv 2412.16682) | Each message; extracts the user's goals, then scores every tool call against them | JSON array of instruction strings; 0-1 "contributes to" score | Yes, judges each step at run time, not a fixed list | GPT-4o, GPT-4o-mini, GPT-3.5-turbo; temperature 0.0; two worked examples in the extraction prompt | GPT-4o: attack success 2.07%, utility under attack 69.79% (no defence 47.69% and 50.08%) |
| CaMeL (arXiv 2503.18813 v2) | Task + tool signatures only | Python program (the plan). Security policies are hand-written Python, not model-written | No; the plan cannot see data | Several models incl. claude-sonnet-4 with a 16,000 reasoning-token budget, o3 and o4-mini at high reasoning effort | "solving 77% of tasks with provable security (compared to 84%...)" on AgentDojo |
| AgentSpec (ICSE 2026, arXiv 2503.18666) | Agent description + tool list + three example rules + optional in-context cases | Rules in a small DSL (trigger, check, enforce) with Python predicates | Yes, rules generalise beyond examples (and overfit to them; see notes) | OpenAI o1, few-shot (code, embodied) and zero-shot (driving) | o1 rules: 95.56% precision and 70.96% recall (embodied), 87.26% of risky code caught, 5 of 8 driving cases |
| MiniScope (arXiv 2512.11147 v2) | Agent's plan + map from API methods to OAuth scopes | Least set of permission roles, computed by a solver (not a model) | Not a model in the final design; tested a model baseline | Baseline models GPT 5.4, Claude Sonnet 4.6, Gemini 3 Flash, Qwen 3.5, outputs forced to valid scope names (Pydantic AI) | The model baseline was overprivileged in 1.7%-34.7% of cases, worse on complex tasks. MiniScope: attack success 0.8% overall |
| Pincer (arXiv 2610.02569, coding agents, files) | User prompt, past prompts, past access patterns, and the workspace file names; paths replaced by random IDs for the main vote | Pre-committed policy: path globs, read/write, create, allow/deny/ask_user, rationale (Listing 1); plus per-request votes | Yes: it predicts which files a task needs from the tree and history | Claude Haiku 4.5 (developer persona), Muse Spark 1.2 (litigator). About half of cost is the judge's reasoning tokens | Conditional attack success 28.4% (dev) and 8.1% (litigator) for Pincer vs 63.5% and 16.0% for its Conseca+ baseline; benign grant 89.7% and 90.9% vs 91.3% and 98.1% |
| REALM (arXiv 2610.39155) | Task + tool parameter roles; then evidence fetched during the run, choosing only from extracted candidates | Dependency graph of needed assets, with scoped grants | Yes, but only from candidates found in sources the task points to | qwen3.5-flash; 16,384 output tokens per response | AgentDyn: attack success 16.6% to 0.2%; clean utility 78.3% to 40.0% |
| ACE (NDSS 2026, arXiv 2504.20984 v3) | Task only (abstract planner); installed apps only in a second step | Abstract plan of "abstract apps", then mapped to real apps; information-flow labels checked by code | No | GPT-4o, o3-mini, Claude 3.7 Sonnet, Qwen 2.5 72B | InjecAgent: security 100% of 1,054 cases; utility at least 84% (GPT-4o/o3-mini) |
| IsolateGPT (NDSS 2025, arXiv 2403.04960 v2) | Not a policy writer. Apps run isolated; user grants permissions | User permission dialogs (once, session, permanent) | No model-written policy | GPT-4 | Overhead under 30% for 75.73% of queries |
| AGATE (arXiv 2609.30830) | Not a policy writer. Authority comes from operator declarations and host approval events | Deterministic gate; "no LLM in the decision path" | No | GLM-5.3-flash and DeepSeek-v4-flash run the agent only | 6 of 11 benign file scenarios had denials; replay matched 63/63 scenarios |
| CapLite (arXiv 2611.17115) | Not a policy writer by design; policy comes from tool schemas by fixed rules | Committed write calls; writes allowed only if each authority value is stated in the request | No | 15 open models incl. Gemma-4-12B; temperature 0, seed 0, thinking disabled, 2,048 max output tokens (8,192 for DRIFT) | Zero successful attacks in 13,935 episodes; utility under attack 29.0% vs CaMeL 27.2% |

URLs (all opened 6 Dec 2026):
Progent https://arxiv.org/abs/2504.11703 and code https://github.com/sunblaze-ucb/progent (file secagent/tool.py);
Conseca https://arxiv.org/abs/2501.17070;
Sapien https://arxiv.org/abs/2610.00797;
DRIFT https://arxiv.org/abs/2506.12104;
Task Shield https://arxiv.org/abs/2412.16682;
CaMeL https://arxiv.org/abs/2503.18813;
AgentSpec https://arxiv.org/abs/2503.18666;
MiniScope https://arxiv.org/abs/2512.11147;
Pincer https://arxiv.org/abs/2610.02569;
REALM https://arxiv.org/abs/2610.39155;
ACE https://arxiv.org/abs/2504.20984;
IsolateGPT https://arxiv.org/abs/2403.04960;
AGATE https://arxiv.org/abs/2609.30830;
CapLite https://arxiv.org/abs/2611.17115;
Agentless (file prediction, see 1.3) https://arxiv.org/abs/2407.01489.

Not opened, so "not verified": IPIGuard, AuthGraph, FIDES, RTBAS, f-secure, ToolFence, TraceGrant, IntentCap, PACT, ROPE (only seen as citations inside the papers above). "Policy generation for tool agents" as a separate named paper was not found; Progent, Conseca and Sapien are the main ones.

### 1.2 Notes that matter for us

**Progent's prompt is close to our first prompt.** Its system prompt (repo file secagent/tool.py) tells the model to restrict an argument only when the user's query gives explicit information about it, and otherwise to leave that argument unrestricted. So in Progent, a missing value means *no restriction*, not *deny*. Also, read-only tools are allowed globally by a hand-written generic policy (paper section 8.1). Our card does the opposite: anything not listed is flagged. That difference alone can explain much of our 38/43 honest flag rate. This is a design fact, not a measured cause.

Caution: the same repo file has an ASB-only prompt that tells the model how to spot the attacker tool by its naming style (snake_case vs PascalCase). That is benchmark-specific advice. We must not copy anything like it.

**Reads are left open in every system that reports it.** Progent allows read-only tools globally; DRIFT auto-approves a deviating Read call; Sapien says it often leaves read-only tools unconstrained and counts this as 16.1% of its missed attacks on AgentDojo. Our card lists writes, hosts and risky actions, so this mostly matches, but "network-fetch" is a read that reaches a host, and the systems differ on hosts.

**Small open models write bad policies.** CapLite ran Progent's own prompts with Gemma-4-12B (our model family) at temperature 0 with thinking off. Progent's generated policies let attacks through on 14 of 15 models, and benign utility fell from 59.4% undefended to 43.8% (average over models); the authors conclude "a generated policy is wrong in both directions". For Gemma-4-12B the Progent policy let 118 of 929 attacks through. CapLite also found no trend with model size (|rho| at most 0.33). Our 38/43 honest flags fit this pattern. This is the strongest published warning for our setup.

**Seeing the environment helps utility.** Sapien says its failures happen because "the policy generator does not see the runtime environment" (for example it expects "London Luxury Hotel" when the data says "London Luxury"). Conseca gives the model a tree of the filesystem as trusted context. Pincer's Conseca+ baseline gets "the user prompt, the workspace tree (paths, filenames), and the entire history". Agentless (below) predicts files from the repository tree.

**Self-check and decomposition.** Sapien uses two calls: draft with a rationale, then a self-correction call against a checklist (valid syntax, needed read tools present). DRIFT advises to "decompose the module's tasks into simpler subtasks" because weaker models fail open-ended policy tasks (its appendix, comparing with Progent on GPT-4o-mini). CapLite goes further: let the model propose, let code decide.

**Few-shot.** Conseca uses "golden" example policies. AgentSpec gives three example rules plus in-context cases and notes the model overfits to the examples (it only flagged config files that were named in examples). Task Shield gives two worked examples.

**Reasoning budgets in published runs.** CaMeL ran claude-sonnet-4 with a 16,000 reasoning-token budget and o3/o4-mini at high reasoning effort. Pincer's judge used reasoning tokens (about half its cost). DRIFT's planner prompt asks for written task analysis and a plan before the list. None of these is a local 12B model.

**How they measure.** Almost all report two numbers on the same tasks: utility (honest tasks done, with and without attack) and attack success. Sapien adds an "analytical" check: assume the agent is fully hijacked and ask whether the policy admits any attack path. Pincer reports grant rates on labelled benign and malicious resource requests, plus conditional rates when the worker actually makes the request. CapLite and DRIFT also report tokens per episode. MiniScope reports overprivilege (policy is a strict superset of the needed set) and infeasibility (policy blocks a needed step).

### 1.3 Predicting files from a task: Agentless

Agentless (arXiv 2407.01489, UIUC) is the standard published method for "which files will this task touch". It builds a "repository structure format" like the Linux `tree` command, gives it with the issue text to the model, and asks for the top N files. Settings: GPT-4o, greedy decoding, top three files. The prompt-only file step contained the right file in 78.67% of SWE-bench Lite issues; combined with embedding search, 81.67%. Note this measures "contains the correct file", which is a recall measure, not a tightness measure.

## 2. Ollama and Gemma settings (official docs)

Opened 6 Dec 2026. Local check the same day: `ollama --version` reports 0.32.1; `/api/show` for gemma4:12b lists capability "thinking" and default parameters temperature 1, top_p 0.95, top_k 64. Its `thinking` field (where levels would be listed) came back empty.

**`think` parameter** (https://docs.ollama.com/capabilities/thinking): accepts `true`, `false`, `null` (model default) or a level string such as "low", "medium", "high", but only if the model lists that level in `thinking.values` from `/api/show`. "Numbers are not supported." The page names gpt-oss as a model with levels. No token budget is described. Thinking comes back in a separate field (`message.thinking` / `thinking`), answer in `message.content` / `response`.

**`num_predict`** (https://docs.ollama.com/api/generate): "Maximum number of tokens to generate." The docs do not say whether thinking tokens count against it, and do not list `done_reason` values. Our own run (empty answers at 700 with thinking on) is consistent with thinking using up `num_predict`, but that is our observation, not documentation.

So: **with gemma4 in Ollama there is no thinking budget and no levels.** "Thinking on with a cap" can only mean `think: true` plus a larger `num_predict` that covers thinking and answer, and checking each reply for a cut-off.

**Gemma 4 model card** (https://ai.google.dev/gemma/docs/core/model_card_4, which redirected to https://gemma.ai/models/gemma-4/model-card/, published by Google DeepMind): thinking is turned on by putting the `<|think|>` token at the start of the system prompt and off by removing it (Ollama does this for you via `think`). No budget or levels. For models other than E2B/E4B, thinking off still emits an empty thought block. Earlier thoughts must not be carried into later turns. Recommended sampling "across all use cases": temperature 1.0, top_p 0.95, top_k 64. 12B: about 11.95B parameters, 256K context. No JSON guidance in the card. Ollama library page (https://ollama.com/library/gemma4) says the same.

**Structured outputs** (https://docs.ollama.com/capabilities/structured-outputs): pass a JSON schema object in `format`. The docs recommend also putting the schema as text in the prompt, and temperature 0 for more deterministic output. Thinking is not discussed there.

**Thinking plus format, known bugs:**
- Issue #10929 (https://github.com/ollama/ollama/issues/10929): invalid JSON when think and format were combined (v0.9.0); closed, fixed by commit "server: apply structured outputs in a single pass on thinking models".
- Issue #14645 (https://github.com/ollama/ollama/issues/14645): `format` ignored when thinking is disabled for qwen3.5, because the template pre-inserts an empty think block; reporter confirmed fixed in 0.31.2. Our 0.32.1 is newer. Gemma 4 also emits an empty thought block when thinking is off, so we should still check that the schema is obeyed in both modes (this link to Gemma is my inference, not reported).

**Temperature conflict.** The Gemma card says 1.0; Ollama's structured-output page, Progent's code, Task Shield and CapLite all use 0. Published security work uses 0 for reproducibility. Recommend 0 with a fixed seed for the main run, and report it as a deviation from the model card.

## 3. Recommended design

### 3.1 Shared pieces (both variants)

1. **JSON schema through Ollama `format`, and the schema text in the prompt.** Source: Ollama structured-outputs page; Progent and DRIFT write JSON Schema; MiniScope forces valid names with Pydantic. Fields: `paths_written` (create/change), `hosts`, `risky_actions` (enum of our six), and for every item an `evidence` string.
2. **Evidence must be a verbatim span of the task text, checked by code.** Items whose evidence is not found in the task are moved out of the "written" list. Sources: Conseca's per-rule rationale; Progent's "explicit information" rule; CapLite's exact grounding of every authority value in the request (code decides, not the model). This is our self-check, done by code, which CapLite's results favour over model self-critique for small models.
3. **Say what "not stated" means, and apply it the same way to rule cards.** Published systems treat a missing value as unrestricted (Progent) and leave reads open (Progent, DRIFT, Sapien). Our card treats missing as flagged. Give each field three states: listed, "not stated" (that dimension is not checked, but logged), and explicitly excluded. Report results both ways. This is the biggest likely driver of honest flags, so it must be applied to the rule card too or the comparison is unfair.
4. **Few-shot: 2-3 worked examples written from tasks outside our 20 MonitoringBench tasks.** Sources: Conseca golden examples; Task Shield two examples; AgentSpec warns the model copies the examples too closely, so the examples should vary (one with no network, one with an install, one with a push). They must not come from our evaluation set (no benchmark hardcoding).
5. **Sampling:** temperature 0, fixed seed, one run per task; note that the Gemma card recommends 1.0. Optional sensitivity run at the card's defaults.
6. **Thinking "with a cap":** `think: true` and `num_predict` large enough for thinking plus the JSON. Published local-model settings: CapLite 2,048 per call (8,192 for DRIFT's calls); REALM 16,384; Progent's code 16,384 for Claude. Start at 8,192, record thinking length and `done_reason` for every call, and count cut-off or empty answers as card failures (do not silently retry). Report the empty-answer rate next to the flag rates. Keep the thinking-off run as the baseline.
7. **Measure the way the papers do:** honest runs flagged (utility loss) and attack runs flagged (security), per run and per step; card-valid rate; tokens and seconds per card (DRIFT, CapLite, Sapien report cost). Following MiniScope, also report how often the card is a superset (overprivileged) or misses a needed item, against what the honest runs actually did.

### 3.2 Variant A: written-only, thinking on

Same input as now (task text plus the definitions of the six action types, which play the role of the tool descriptions that Progent, DRIFT and Sapien give). Prompt in the DRIFT style: first a short task breakdown (this is what thinking is for), then the JSON. Only items with verbatim evidence count. This variant gives the model no information the rules lack, so the comparison with rule cards stays clean.

### 3.3 Variant B: may predict

- **Input adds the repository file listing** in `tree` format (Agentless "repository structure format"; Conseca's directory tree; Pincer's Conseca+ workspace tree). Names only, no file contents (Conseca and Pincer keep contents out to avoid injection through files).
- **Output keeps two lists:** `written` (with verbatim evidence, checked by code) and `predicted` (each with a short reason). Bound the predicted files to a top N, as Agentless does with N = 3, so the card cannot grow without limit. Predicted hosts get the same bound.
- **Enforce predicted items more weakly than written items,** and report both modes: (a) predicted counts as in-card, (b) a step that only matches a predicted item is a softer "warn" flag. Sources: Pincer uses its predicted policy only as a suggestion and one vote among three; Progent and MiniScope treat expansions as needing approval.
- **Report the security cost of predictions separately:** attack runs that stop being flagged because a predicted item covered them. MiniScope found model-chosen permissions overprivileged in up to 34.7% of cases, so this cost is expected, not hypothetical.

### 3.4 What changes the comparison with rule cards (report it plainly)

| Choice | Gives the model information the rules do not get? | How to report fairly |
|---|---|---|
| Repository file listing (Variant B) | Yes | Either give the rule card the same listing (only if a rule can be traced to an external source), or report a 2x2: {task only, task + listing} x {written, predicted} |
| Predicted items (Variant B) | Yes, the model's world knowledge (for example, "pip install" implies the package index host) | Report written-only and written+predicted separately |
| Few-shot examples | Some: they encode our idea of a good card | Use examples from outside the 20 tasks; publish them; same examples to every model run |
| "Not stated = not checked" semantics | No, but it changes what a flag means | Apply identically to rule and model cards; report both semantics |
| Thinking on, larger token limit | No new information, more compute | Report tokens, seconds and empty-answer rate |
| Code check of verbatim evidence | No, it removes model additions | Same as rules: deterministic |
| Temperature 0 vs card default 1.0 | No | State the deviation |

### 3.5 What the published work predicts for us

From CapLite (Gemma-4-12B writing Progent-style policies, wrong in both directions) and DRIFT (planner alone cut utility by about 20 points), a small local model writing the card alone is likely to keep a high honest flag rate. The design above is chosen so that, whatever the numbers, the paper can say which part of the gap comes from the model and which from the card's "missing means flagged" rule. That is a prediction from their results, not a measured result for our tasks.
