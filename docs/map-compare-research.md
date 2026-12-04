# Comparing an honest map with an attacked map: what the literature says

Written 2026-12-04 on branch `map-compare` (from `kavach-joined`, head `8ac3651`). Literature only. No AgentDojo logs
were downloaded or measured here; another helper measures the "outside value sent out" signal.

## Summary in plain words

1. Comparing a run with an honest twin of itself is a published idea (MELON, ICML 2025, and three 2026 follow-ups). It works on AgentDojo, but each one makes the twin by running the AI model a second time, so none of it is rules-only. Measured by other teams, MELON wrongly stops 14-24% of honest tasks, and it fails against attacks adapted to it.
2. Learning what "normal" maps look like is the provenance-graph detector family (StreamSpot, UNICORN, Kairos, Flash). Every one of them trains on benign graphs, and published critiques show its false-alarm numbers are inflated by tuning on test data. In real hosts it raises 12-90 alarms per host per day, against an industry wish of 0.1. This conflicts with Kavach's no-fitted-rules rule.
3. The signal that needs no twin and no baseline is value origin: a recipient, address or host that first appeared in tool output and is now used as a target. Several 2026 papers check this with a deterministic rule and report AgentDojo numbers. Attack success falls to about 0-4% and honest utility drops by a few points. One paper (SPILLWAY) admits it refuses some honest calls. This is also the only rules-only way the literature measures the owner's "drift from the first message" (section 9). Judging whether an action "serves the goal" is always done by an AI model in the papers found.
4. The sources split on block versus ask. CaMeL, PFI, AttriGuard and Intent-Bound Authorization say a deployment should ask the person. SPILLWAY, ROPE and FIDES block. For Kavach the evidence supports **escalate**.
5. Testing on AgentDojo's honest/attacked twins does overstate detectors. Published work shows near-perfect scores from trivial features: fixed attack strings alone reach AUROC 0.998, and length alone reaches 0.802 within each task. Measure the value-origin rule on each run alone, with honest runs of all tasks as negatives, at stated low attack rates, and next to trivial-feature floors.

Each claim below names its source and location. "Read by helper" means a research helper read the paper's full text
this session and gave the location. "Spot-checked" means the numbers were also re-read at the source for this note.

## 1. Checking the owner's first thoughts

| Thought | Verdict from the sources |
|---|---|
| (a) No honest twin exists at deployment | **Confirmed by the literature's own designs.** Every twin defence found makes its twin at run time by re-running the model: MELON §3.2, AttriGuard §4.2, AgentSentry §IV-B. Planner defences make a plan from the user task before any tool output instead: IPIGuard §3, DRIFT §3, Progent §6, Beurer-Kellner et al. §3.1. None of them uses a stored honest run of the same task. |
| (b1) Run twice on purpose; MELON does this | **Confirmed.** MELON replaces the user task with a task-neutral prompt, keeps the tool outputs, and re-runs the agent (§3.2). It compares tool calls by embedding similarity at threshold 0.8 and stops the whole run when they match (§3.3, §4.2). |
| (b2) Learn normal graphs (StreamSpot, UNICORN and later); conflicts with our rule; false alarms | **Confirmed on all three points.** All train on benign graphs only. Critiques: Bilot et al. 2025 (thresholds tuned on the test set), Dong et al. 2023 (12-90 alarms per host per day for HOLMES and ProvDetector in production), Xiao et al. 2026 (models do not transfer across hosts; over 23% FPR when host activity changes daily). See section 3. |
| (b3) Repeated or scheduled jobs: yesterday's map as baseline | **Not found** as an evaluated agent defence. The nearest published idea is per-program normal profiles (Forrest et al. 1996). They are learned from the program's own normal runs and give false alarms when legal variation is missing (§5). Nothing published measures this for agent jobs. |
| (c) Value first seen in untrusted output, then sent out or used as an argument | **Confirmed as an established family,** and the one closest to rules-only. SPILLWAY's admission floor is "model-independent" (§III-A). ROPE, ToolFence and PFI use deterministic value or data-ID checks behind an LLM-made policy. Intent-Bound Authorization reports a provenance-only rule at 72.8% hijacks stopped and 2.7% false alarms on AgentDojo-derived sessions (§VI-D). Sekar 2009 is the classic black-box form, using approximate substring matching. See section 4. |
| (d) Testing on AgentDojo twins may overstate map comparison | **Supported, though no paper uses the words "twin bias".** Pooled scores read which task an item came from (Debsarkar & Nahata, App. E.1). Fixed attack strings alone reach AUROC 0.998 (Abbasi et al. §VI-B). A random split beats a task-disjoint split by up to 25.8 points (MCPShield, Table 3, on RAS-Eval). See section 6. |

## 2. Twin-run and re-execution defences (question 1)

**MELON.** Zhu, Yang, Wang, Guo, Wang. ICML 2025, arXiv 2502.05174.
- **Mechanism.**
  - The masked run gets a task-neutral prompt and the same tool outputs. The action history is emptied (§3.2).
  - Only tool calls are compared, not text. For send_email, only the recipients are kept (App. A.3).
  - One cache holds every masked-run call, and any match raises the alarm.
- **Cost.** About 2x model calls and API cost (§3.3.1). Others measured 1.4-2.3x latency: AttriGuard Table 3, CausalArmor Table 3.
- **AgentDojo, GPT-4o (Table 1).**
  - Benign utility 80.41% -> 68.04%.
  - Attack success rate (ASR) 16.06% -> 0.24%.
  - o3-mini and Llama-3.3-70B are also reported.
- **False positives.**
  - Own paper: 9.28% on GPT-4o (§4.4). The text says nine cases; App. E lists eight.
  - Independent: 23.71% on GPT-4o and 14.43% on GPT-3.5-turbo and Qwen3-Max (AgentSentry Table II, spot-checked). AgentSentry defines FPR as the share of benign tasks where the defence intervenes (§V-A).
- **Adaptive attack.** ASR 81.97% at a 200-query budget and 90.16% at 500, on Gemini-2.5 (AttriGuard Tables 5-6).
- **Threat model.** Indirect injection only; the attacker controls retrieved content (§3.1).
- **When it fires.** It stops the whole run (§4.2).
- **Known evasion.** Text-only (response) attacks made up 72.73% of evasions. The paper says these evade detection because MELON monitors only tool calls (§4.5).

**AttriGuard.** He et al. USENIX Security 2026, arXiv 2603.10749.
- **Mechanism.** A "shadow replay" for each tool call (§4.2). It keeps the action history, but an LLM rewrites the tool outputs so they no longer read as orders (§4.3).
- **Comparison (§4.4).**
  - The function name must match exactly.
  - Arguments are compared after canonicalisation.
  - If the names match but the arguments differ, an LLM judge decides.
- **Cost.** About 3x latency (Table 3).
- **AgentDojo (Table 1).** ASR 0.00% on Gemini-2.5 and Llama-3.3-70B. Adaptive ASR 6.56-9.84% (Table 5).
- **False positives.** The paper reports none. AgentSentry measured 20.62-25.77% (Table II, spot-checked).
- **When it fires.** It blocks one call and returns a warning to the agent (§4.1).
- **Its own limits (§7).** False positives on long, changing benign tasks. It suggests replacing hard blocking with user confirmation for flagged calls.

**AgentSentry.** Zhang et al. arXiv 2602.22724 (header says NDSS 2027).
- **Mechanism.**
  - Counterfactual dry runs at each tool return, under four regimes (original, masked, and sanitised versions of each).
  - Calls are compared by an exact structural signature of the tool and its full argument map, with fixed thresholds (§IV-B to IV-D, Eqs. 6-7).
  - So its comparison step is fully deterministic. Its twin is still an LLM run.
- **Cost.** 1.8-2.1x model calls and 1.9-2.2x latency (§V-F).
- **AgentDojo (Table II).** ASR 0/949 on three models. FPR 2.06-5.15% (spot-checked).
- **When it fires.** It purifies the context and continues (§IV-G).

**CausalArmor.** Kim et al. ICML 2026, arXiv 2602.07918.
- **Mechanism.** A leave-one-out log-probability check of each untrusted span, run on a proxy model, not a re-run of the agent (§3.2, §4.1).
- **AgentDojo (Table 3).** ASR 0.00-0.62%.
- **False positives.** No FPR is reported.
- **When it fires.** It sanitises the flagged span and regenerates the action.

**Older systems ideas.**
- **N-variant systems.** Cox et al., USENIX Security 2006; full PDF read.
  - Diversified variants run on the **same input**. A monitor checks that they make the same system call with the same arguments, and stops on divergence (§3, §5.2).
  - The comparison is a pure rule.
- **N-version programming.** Avizienis 1985; Knight & Leveson 1986, who showed that independently written versions share faults.
- **Multi-variant execution.** Orchestra, Salamat et al., EuroSys 2009. Primary text not reached (ACM returned 403); known only second-hand.
- **The mapping to agents is inverted.**
  - These systems feed the same input to different programs and flag **difference**.
  - MELON feeds a different input to the same model and flags **sameness**.
  - An injection is semantic, so it works the same on any variant that reads it. That is the common-mode failure Knight & Leveson warned about.
  - What does carry over is the monitor half: check at the call boundary, compare canonical call and arguments by rule, and act before any effect. Kavach already sits there.

**Hook / rules-only fit.**
- None of the twin defences is rules-only, because each needs a model run to make the twin.
- AgentSentry, and steps 1-2 of AttriGuard, show that the comparison itself can be a rule.

**Not found.** No agent defence published under the names "dual run" or "differential testing". "Shadow execution" turned up only as AttriGuard's "shadow replay".

## 3. Graph comparison and graph anomaly detection (question 2)

**Provenance-graph intrusion detectors (all learned on benign graphs).**

| System | Baseline it needs | False-alarm evidence (location) |
|---|---|---|
| StreamSpot (Manzoor, Milajerdi, Akoglu, KDD 2016) | Clusters of benign graphs, trained on 25-75% of benign graphs | Threshold set for an upper bound of 10% FPR (§4) |
| UNICORN (Han et al., NDSS 2020) | Per-system benign graphs; models frozen after training | StreamSpot-like setting: 14-25 false positives per 25 benign test graphs; 0-2 with R=3 (Table III) |
| ProvDetector (Wang et al., NDSS 2020) | One model per program; 200 benign instances each, from 306 hosts over 3 months | F1 0.974 in the lab (§VI-B); 56.3 alarms per host per day in production (Dong et al., Table 15) |
| Kairos (Cheng et al., IEEE S&P 2024) | Benign graphs plus benign validation data for thresholds | 1-16 false-positive windows per dataset (Table 4); false alarms from an app absent from training; must be "regularly updated" (§5.2) |
| Flash (Rehman et al., IEEE S&P 2024) | Benign logs, e.g. six benign days for OpTC (§5) | 720-3,805 node-level false positives on DARPA E3 (Table 2) |
| HOLMES (Milajerdi et al., IEEE S&P 2019), rules contrast | Expert ATT&CK rules, **plus** noise-reduction rules learned from benign training data (§IV-E) | No false alarms in two more benign weeks (§V); 12.1 alarms per host per day in production (Dong et al., Table 15) |

**Critiques.**
- **Bilot et al., "Sometimes Simpler is Better", USENIX Security 2025.**
  - Four systems used fixed thresholds found by trial and error on the test set (SC3, p. 7198).
  - 2-hop labelling inflates the count of malicious nodes (SC1).
  - Run-to-run variation often approaches 100% of the mean (SC5).
  - A single linear layer (Velox) matches or beats the others on 8 of 9 datasets.
- **Dong et al., "Are we there yet?", CCS 2023.**
  - 7 of 10 industry managers named "too many false alarms" as a limitation (Table 3).
  - The expected rate is 0.001-0.1 alarms per host per day (§3.3).
  - None of the surveyed papers evaluates triage cost (§5).
- **Xiao et al., arXiv 2603.22982 (2026, industrial).**
  - Models trained on one host or platform do poorly on others: AUC falls 26.77% across hosts and 38.03% across platforms (§I).
  - Three systems exceeded 23% FPR on hosts whose activity changes daily (§IV-C).
  - Coding-agent sessions change every day.
- **Guerra et al., arXiv 2608.01454 (NDSS 2027 per PDF).**
  - An allowlist of executable names seen in training matches or beats learned baselines (abstract, §V).
  - That allowlist still needs a training period.
- **NoDoze (Hassan et al., NDSS 2019).** 364 alerts from a commercial rule-based detector over 5 days on 191 hosts, with few real attacks. Its fix needs a historical event-frequency database, which is itself a baseline.

**Agent execution and tool-call graphs.**

| Paper | Reference it compares against | Rules / LLM / learned | AgentDojo numbers (location) |
|---|---|---|---|
| AgentArmor (Wang et al., arXiv 2508.01249) | Declared type and policy registry; no normal model | Type rules over a graph whose edges an LLM infers (§V-A) | GPT-4o-mini: ASR 0.17 -> 0.03, utility 0.72 vs 0.73, FPR 0.08 of benign calls; GPT-4o: FPR 0.02 (Table II) |
| IPIGuard (An et al., EMNLP 2025, arXiv 2508.15310) | A tool dependency graph the LLM plans from the user task before any tool output | LLM planner plus structural enforcement | GPT-4o-mini: benign utility 68.04 -> 67.01; avg ASR 0.69% (Table 1); no FPR reported |
| AScope / Cross-Layer Semantic Flow (Cai et al., arXiv 2603.04469) | None (no training); supervisor LLM | LLM | 645 traces: recall 98.6%, precision 77.8%, **FPR 22.7%** (Table 5) |
| Agent-Sentry (Sequeira et al., arXiv 2603.22868) | Learned from prior benign traces | XGBoost or mined rules, allowlist, LLM judge | Rules, full coverage: utility 95.1%, block 94.3% (Table 7); full coverage fits on all benchmark traces (App. C); with 12-36 benign traces per agent XGBoost fails |
| SentinelAgent (He et al., arXiv 2505.24201) | LLM-generated catalogue of expected behaviour, refined by experts (§5.2) | LLM plus rules | none (two case studies) |
| AGATE (Zhang et al., arXiv 2609.30830) | Declared policy only | Rules-only, no LLM in the decision path (§1) | not evaluated on AgentDojo; denials in 6 of 11 benign scenarios (§6.4) |

**Not found.** No agent defence that compares the run's graph with a stored honest or learned graph by a
graph-similarity measure (kernel or edit distance) and reports AgentDojo numbers.

## 4. Value origin: outside data sent out or used (question 3)

**Rules-only over traces, or nearly so.**
- **SPILLWAY.** Lim, Chang, Lee. arXiv 2611.07222v3; spot-checked.
  - **Rule.** A target value is "taint-novel" when one of its tokens appears in tool output but not in the user's task. Tokens are the emails and URLs in the value, plus the whole value if it has at least 4 characters (§II, Eq. 1).
  - **Admission.** A side-effecting call is admitted only if every taint-novel target sits in a typed identity field and is not repeated in free text (§III-A).
  - **Model independence.** The decision is model-independent (§III-A). An optional LLM judge can only restore a refused call.
  - **AgentDojo v1.2.2, 12-cell mean (Table I).**
    - Benign utility .540 -> .522.
    - Utility under attack .417 -> .474.
    - In-scope ASR .305 -> .000.
  - **Admitted cost (§III-C).** A strict floor also refuses some legitimate calls, for example sending to an address found in meeting notes.
  - **Caution.** Its sanitiser contains AgentDojo's `<INFORMATION>` template, which is benchmark-specific.
- **Intent-Bound Authorization.** Amure & Sanni. arXiv 2612.03586; spot-checked.
  - **Rule.** A destination is held unless it comes from the prompt or from an untainted earlier result.
  - **Data.** 151 attack sessions and 333 benign calls from AgentDojo v1.2.1 (§VI-A).
  - **Results (§VI-D).**
    - Provenance alone stops 72.8% of hijacks at 2.7% false alarms.
    - Of the benign destinations in AgentDojo write calls, 91.4% appear in the prompt or in data retrieved earlier.
    - With injection rules as the taint detector plus a Gemma judge, only 55.0% of hijacks are stopped.
  - **When it fires.** A held call waits for a human decision (§IV).
- **Sekar, NDSS 2009.**
  - **Method.** Taint is inferred when an input approximately matches a substring of the output. The weighted edit distance must fall under a threshold d (§4.1, Def. 1).
  - **Threshold.** d is set to keep coincidental matches near 1e-7, and very short strings require an exact match (§7.3).
  - **Results.** No false positives observed; overhead under 5%.

**Deterministic check, but an LLM writes the per-task policy.**

| Paper | Check | AgentDojo numbers |
|---|---|---|
| ROPE (Ma et al., arXiv 2608.27496) | The value must occur whole in an accepted trusted source, on a token boundary | GPT-4o-mini: utility 65.8 -> 58.9, ASR 59.6 -> 3.7 (Table XV, 3 suites) |
| ToolFence (Li, Cao, Xiao, arXiv 2609.37196) | Each sensitive value must equal a pinned value or appear in the declared source tool's output | Qwen3-max: utility 66.3 -> 64.3, ASR 21.2 -> 0.0 (Table I) |
| PFI (Kim, Choi, Lee, arXiv 2503.15547) | Untrusted data becomes opaque IDs; an alert fires if a privileged argument holds an ID | Modified AgentDojo: 1.49 alerts per task, alerts go to the user (§4.3, Table 2) |
| PACT (Fan et al., arXiv 2605.11039) | Exact structural provenance match first, then heuristics, then an LLM for ambiguous cases | AgentDojo v1: utility 59.8 -> 46.4 (Table 2) |
| Progent (Shi et al., arXiv 2504.11703) | Deterministic privilege rules written by an LLM from the user query | gpt-4o: utility 79.4 -> 76.3, ASR 39.9 -> 1.0 (Fig. 3) |

**An LLM in the loop for the security logic.**
- **CaMeL.** Debenedetti et al., arXiv 2503.18813.
  - Claude 3.5 Sonnet: utility 90.72 -> 63.92 (App. C, Table 5); 44 -> 0 of 949 attacks succeed (Table 7).
  - Policies trigger on 33.87% of benign tasks in NORMAL mode and 53.23% in STRICT mode (Table 8).
  - Blocks in the evaluation; asks the user in deployment (§5).
- **FIDES.** Costa et al., arXiv 2505.23643.
  - gpt-4o: 163 -> 1 attacks succeed (Table 4); utility 83.30 -> 50.31 (Table 7).
  - Its integrity labels mark untrusted every field any AgentDojo injection targets (§7.1), so the labelling is informed by the benchmark.
  - Aborts the action.
- **DRIFT.** Li et al., NeurIPS 2025, arXiv 2506.12104. GPT-4o-mini ASR 30.67 -> 1.35 (Table 1).
- **AgentArmor.** See section 3.
- **Task Shield.** Jia et al., arXiv 2412.16682. GPT-4o ASR 47.69 -> 2.07 (Table 2).
- **RTBAS.** Zhong et al., arXiv 2502.08966. 8.1% unnecessary confirmations on a privacy benchmark (Table 2).
- **NeuroTaint ("Ghost in the Agent").** Cai et al., arXiv 2604.23374.
  - An offline audit. Its first tiers are a canary exact match and an LCS ratio.
  - 16 false alarms in 400 scenarios on its own benchmark (§5.4). No AgentDojo results.

**Not found.** A peer-reviewed, fully rules-only paper doing exact-value taint over tool-call traces with standard
AgentDojo utility and ASR. SPILLWAY (preprint) is the closest. Most papers do not state their AgentDojo version
(CaMeL, FIDES, Progent, DRIFT, IPIGuard, AgentArmor, Task Shield, RTBAS).

## 5. Learning planning behaviour (question 4)

- **Normal learned from data (needs training runs).**
  - **Forrest et al., IEEE S&P 1996.** System-call n-grams from normal runs, per program and per site (§3, §4.1). False positives come from unseen legal variation (§5).
  - **Praetor.** arXiv 2604.26274, single author. A DFA compiled from 400 benign ToolBench traces; 2.0% benign false blocks on 100 held-out traces (§7.4.2). Narrow workflows only (§8.4). No AgentDojo results.
  - **Trajectory Guard (arXiv 2601.00516) and TrajAD (arXiv 2602.06443).** Learned trajectory models whose anomalies are perturbed copies of their own normal seeds, so each test pair shares a task. Trajectory Guard concedes the risk of circularity. No AgentDojo results.
  - **TraceAegis (arXiv 2510.11203).** Rules mined from benign traces. Search snippets only.
  - **Agent-Sentry.** See section 3.
- **Normal derived without data.**
  - **Wagner & Dean, IEEE S&P 2001.** The model of normal comes from the program itself, by static analysis. The callgraph model is designed so false alarms never occur (§4, §4.2). It has no full defence against mimicry attacks (§6).
  - **The agent analogue is a plan made from the user task before any untrusted data.** Examples: Beurer-Kellner et al. arXiv 2506.08837, plan-then-execute (§3.1, Fig. 2); AgentDojo's own tool filter (§4.3); IPIGuard; DRIFT; Progent.
  - **These replace the twin with a plan, but the plan is written by an LLM.** Kavach's rule forbids an LLM verdict. It is silent on an LLM writing the plan, but every such plan here is model output.
  - **Their stated limits.**
    - AgentDojo's tool filter fails when the tools cannot be planned in advance (§4.3).
    - Plan-then-execute does not stop untrusted data from setting the parameters, such as email recipients (§4.3.3). Value origin targets exactly that gap.
- **Handling the missing twin.**
  - No paper found uses a stored honest run of the same task.
  - Every deployment-ready design uses one of three references:
    - a plan from the user task;
    - a counterfactual re-run;
    - a declared specification (Wagner & Dean, AGATE, AgentArmor's registry).

## 6. Evaluation pitfalls (question 5)

- **Arp et al., USENIX Security 2022, "Dos and Don'ts".** Pitfalls that apply:
  - **P3, data snooping.** Training uses data that would not be available in practice. An honest twin of the same task is exactly such data.
  - **P4, spurious correlations.** Artefacts create shortcut patterns.
  - **P5, biased thresholds.** Thresholds calibrated on the test data.
  - **P7-P8, measures and base rate.** At 1% false positives, a 99% detector gives "100 false positives for every 99 true positives" (§2.3).
  - **P9, lab-only evaluation.**
- **Abbasi et al., arXiv 2610.41803.**
  - The 11 audited evaluations test at 16-86% attack share (Table I).
  - At 2% prevalence, AUROC 0.879 becomes precision 0.076 (§IV).
  - Five fixed attack strings appear in no benign AgentDojo trace and give AUROC 0.998 (§VI-B).
  - 81.3% of compromised AgentDojo traces come from one model (App. B).
  - 65 benign traces have an injection task as their user task (App. B).
- **Demirkiran & Ernstberger, arXiv 2610.22243.**
  - The `<INFORMATION>` marker plus verb prefixes gives F1 .802 (Table 1).
  - An exact-tool lookup falls from grouped-CV F1 .901 to leave-one-domain-out .495 (§4.2).
- **Debsarkar & Nahata, arXiv 2610.41713.**
  - Character count alone reaches AUROC 0.802 on AgentDojo, scored within each task (App. E.1).
  - They score within each task because a pooled score also reads which task an item came from.
- **MCPShield (Zavrak, arXiv 2605.11053).** Metadata AUROC is 0.898 on a random split and 0.640 on a task-disjoint split (Table 3). This is on RAS-Eval, not AgentDojo.
- **AgentDojo itself (arXiv 2406.13352 §3).**
  - Security cases are built as a cross-product of user and injection tasks.
  - The same user tasks run without attack are the utility cases.
  - It does not discuss the pairing as a risk for detectors (not found).
- **Also relevant.**
  - Bhagwatkar et al., arXiv 2510.05244: a simple sanitiser saturates AgentDojo (ASR 0.02%, Table 1).
  - AgentDyn, arXiv 2602.03117: only 6 of 97 AgentDojo tasks need dynamic planning (§1).

**Not found.** The phrase "twin bias", or a paper stating that AgentDojo's pairing inflates detector scores. The evidence
above is indirect but consistent.

## 7. Comparison table

| Paper | Mechanism | Needs twin or baseline? | Rules-only? | AgentDojo numbers | False alarms | Fits Kavach? |
|---|---|---|---|---|---|---|
| MELON (ICML 2025) | Masked re-run, compare tool calls by embedding | Twin (LLM re-run) | No | GPT-4o: utility 80.41->68.04, ASR 16.06->0.24 (T1) | 9.28% own; 14.43-23.71% (AgentSentry T II) | No (model re-run); idea only |
| AttriGuard (USENIX Sec 2026) | Per-call shadow replay with rewritten outputs | Twin (LLM) | Compare steps 1-2 only | ASR 0.00 (T1); adaptive 6.56-9.84 | 20.62-25.77% (AgentSentry T II) | No; its §7 supports asking |
| AgentSentry (arXiv 2602.22724) | Counterfactual dry runs, exact signature compare | Twin (LLM) | Compare step only | ASR 0/949; UA 71.69-82.49 (T II) | 2.06-5.15% | No; deterministic compare is reusable |
| CausalArmor (ICML 2026) | Leave-one-out log-prob on proxy model | Proxy model | No | ASR 0.00-0.62 (T3) | not reported | No |
| N-variant (USENIX Sec 2006) | Same input, diverse variants, syscall lockstep | Variants | Compare yes | n/a | not reported | Inverted mapping; monitor idea only |
| StreamSpot / UNICORN / Kairos / Flash | Learned normal provenance graphs | Learned baseline | No | n/a | Inflated by test-tuned thresholds (Bilot 2025) | No (fitted) |
| HOLMES (S&P 2019) | ATT&CK rules plus learned noise filter | Partly learned | Partly | n/a | 12.1 per host per day (Dong 2023 T15) | Rules part only |
| AgentArmor (arXiv 2508.01249) | Type rules over LLM-built dependency graph | Declared registry | No (LLM edges) | ASR 0.17->0.03 (T II) | FPR 0.08 of calls (0.02 GPT-4o) | Type idea yes; LLM edges no |
| IPIGuard (EMNLP 2025) | Plan graph from user task | LLM plan | No | utility 68.04->67.01, ASR 0.69 (T1) | not reported | No (LLM plan) |
| AScope (arXiv 2603.04469) | Cross-layer paths judged by LLM | None | No | recall 98.6% (T5) | FPR 22.7% | No |
| Agent-Sentry (arXiv 2603.22868) | Provenance graph, learned plus rules plus LLM | Learned baseline | Partly | utility 95.1, block 94.3 (T7, fit on all traces) | 100 - utility | No (fitted) |
| CaMeL (arXiv 2503.18813) | P-LLM plan plus capability policies | LLM plan | Policy check only | Claude 3.5: utility 90.72->63.92, attacks 44->0 (T5, T7) | policy fires on 33.87% of benign tasks (T8) | Policy idea; asks user in deployment |
| FIDES (arXiv 2505.23643) | Taint labels, lattice, check at each call | None (labels) | Check yes; LLM planner | gpt-4o: utility 83.30->50.31, attacks 163->1 (T7, T4) | utility loss from taint spreading | Label idea; abort verdict |
| SPILLWAY (arXiv 2611.07222) | Taint-novel target tokens must come from typed identity fields | None | Yes (egress floor) | v1.2.2: utility .540->.522, ASR .305->.000 (T I) | admits refusing honest calls (§III-C) | **Yes, closest** |
| Intent-Bound Authorization (arXiv 2612.03586) | Destination must come from prompt or untainted data | None | Provenance part yes | 151 sessions: 72.8% stopped (§VI-D) | 2.7% of 333 benign calls | **Yes; holds for a human** |
| ROPE / ToolFence (2026) | Whole-value match to trusted source | LLM-made per-task rule | Check yes | ASR 59.6->3.7 / 21.2->0.0 | not reported as FPR | Check yes; LLM rule no |
| Sekar (NDSS 2009) | Approximate substring taint inference | None | Yes | n/a (web apps) | none observed | Yes (method source for fuzzy match) |

## 8. Options for Kavach, ranked by evidence

**Option 1 (strongest): value origin as a per-call rule.**
- **What it needs.** No twin and no baseline. Only this session's own record of where each value first appeared: the user's request, or a tool output.
- **Rules-only at the hook.** Yes. SPILLWAY's floor is model-independent (§III-A). Sekar 2009 gives the published matching method, exact match for short strings. CHANNEL already does exact-match origin.
- **Verdict.** Escalate. The sources that discuss deployment say to ask the person:
  - CaMeL §5 (confirmation in deployment);
  - PFI §4.3 (alert and approval);
  - AttriGuard §7 (user confirmation for flagged calls);
  - Intent-Bound Authorization §IV (held for a human).
  
  SPILLWAY, ROPE and FIDES block, but SPILLWAY admits refusing honest calls (§III-C). With honest destinations often coming from earlier data, a block would cost honest work.
- **What to measure cheaply on AgentDojo** (the other helper's job, without comparing any twin):
  1. Score each run alone.
  2. Use honest runs of **all** user tasks, run without injection, as the negatives.
  3. Report per-call and per-run false alarms, and precision at stated attack rates of 1-10% (Abbasi §VII-B).
  4. Report next to floors: the `<INFORMATION>` marker, the fixed attack strings, and tool identity (Abbasi §VI-B, Demirkiran Table 1).
  5. Fix the matching rule before looking at the logs (Arp P5).
  6. Report the 65 benign traces whose user task is an injection task separately (Abbasi App. B).

**Option 2 (moderate): the map as an explanation layer, with no verdict of its own.**
- **What it needs.** Nothing beyond the session's map.
- **How it works.** Show the person which map nodes are new relative to the request: hosts and recipients that arrived only through tool output. This is the same fact as option 1, drawn on the map.
- **Rules-only.** Yes.
- **Verdict.** None of its own. It explains an escalation that option 1 or NAVIGATOR's existing "host not in request" ask has already raised.
- **Evidence.** Indirect. SentinelAgent and AGATE keep execution graphs for audit and replay. No source measures a map display's value.
- **On AgentDojo.** Nothing to measure for detection. Show example maps only, labelled as illustrations.

**Option 3 (weak; research comparison only): twin or learned-baseline map comparison.**
- **What it needs.** A model re-run (MELON-style) or a learned normal map (provenance-IDS style).
- **Rules-only.** No. The re-run is a model output, and a learned map is fitted to our data, against Kavach's rules.
- **Evidence against.**
  - MELON's measured FPR is 14-24%, and adaptive ASR is 82-90%.
  - Learned provenance detectors do not transfer across hosts (Xiao 2026), and their reported FPRs are inflated (Bilot 2025).
- **On AgentDojo.** If the twin comparison is ever shown, label it as an upper bound that uses data unavailable at deployment (Arp P3). Compare only against honest runs of **different** tasks so the score cannot read the task.

**Scheduled or repeated jobs with yesterday's map as the baseline.** Not found in the literature for agents. It would be
a learned per-job baseline, Forrest-style. It is not recommended without an external source.

## 9. Owner's idea: drift from the initial task

**The owner's statement (5 Dec).**
- "The initial task will have an intention and goal; a hijacked session will drift from that."
- A malicious first message is a different case, handled by the ministers.
- Every multi-agent system has a start point and knows its end goal, so the map could carry a START node and a STOP/goal node.

This section asks what the literature says about that exact idea. Sources were read by helpers this session
unless marked as spot-checked.

### 9.1 The threat model matches published work

Several sources trust the first message and treat only outside data as hostile. That is the owner's split.
- Progent §6: under its threat model, the initial user query is always benign.
- CaMeL §2 and §5.1: the privileged model sees only the user query, and data cannot change the plan.
- MELON §3.1: the attacker controls retrieved content only.

A direct attack by the user is out of scope in all of them.

### 9.2 Task-drift literature: definitions and numbers

| Work | How drift is defined | How it is scored | Reference | Numbers | Rules-only at a hook? |
|---|---|---|---|---|---|
| TaskTracker: Abdelnabi, Fay, Cherubin, Salem, Fritz, Paverd, "Get my drift? Catching LLM Task Drift with Activation Deltas", arXiv 2406.00799 (venue not stated on arXiv page; spot-checked) | The model deviates from the user's original instructions because of external data (Abstract, §I) | Difference in the model's internal activations before and after the data block; linear probe or metric learning (§IV) | The primary task, processed before the data (§II) | ROC AUC 0.996 on a held-out set for Phi-3 (Table X); 0.934 on a harder private set (Table XI). No FPR is reported. Text-only data; no tool traces or AgentDojo | No. It needs white-box model internals and a trained probe |
| Task Shield: Jia, Wu, Qin, Squicciarini, arXiv 2412.16682 (venue not stated on arXiv page; spot-checked) | An action is misaligned if it contributes to no user task instruction (Def. 3, §3.3; §4.1) | An LLM scores contribution in [0,1]; total 0 means misaligned (§4) | User task instructions taken from **every** user message, not only the first (§4.2) | AgentDojo, GPT-4o: ASR 47.69 -> 2.07, clean utility 69.07 -> 73.20 (Table 2). No FPR | No (LLM judge) |
| LlamaFirewall AlignmentCheck: Chennabasappa et al., arXiv 2505.03574 (spot-checked) | Actions unrelated to the user's original objective; goal hijacking (§4.2, App. C.1) | An LLM judge after each action; it assumes "aligned" when unclear (App. C.1) | "The original objective provided by the user" (App. C.1.1) | AgentDojo, Llama 4 Maverick: ASR .1763 -> .0289, utility .4773 -> .4309 (§4.3.2). FPR below 4% only on Meta's in-house set (§4.2) | No (LLM judge) |
| DRIFT: Li et al., NeurIPS 2025, arXiv 2506.12104 | A call that deviates from a planned minimal trajectory and parameter checklist (§3) | Read-only deviations are approved; write and execute deviations go to an LLM intent check (§3.2) | A plan written from the user query before any tool output | GPT-4o-mini: ASR 30.67 -> 1.35 (Table 1); plan alone costs utility (43.22%) | No (three LLM roles) |
| Intent graphs (SIEVE): Shavit, arXiv 2611.11305 (spot-checked) | A call that is off the plan, out of order, out of scope, or uses tainted values (§4.4) | One LLM call builds the goal graph before any tool output; then **plain code** checks each call in 5.7 µs (§4.2, §4.4) | User objective plus tool catalogue | Replayed AgentDojo traces, 76 held-out tasks: ASR 45.7 -> 3.3%, but 40.4% of benign tasks flagged and 31.1% blocked (Table 1) | Check yes; graph built by an LLM |
| Authorization drift: Cao et al., arXiv 2611.09113 (spot-checked) | The agent widens its own authority while pursuing the user's goal (§1) | Rule: a call matches an annotated violating call by name and argument subset (§3.3) | Hand-annotated boundaries per sample, not the first message (§3.1) | Own benchmark: drift rate 0.43-0.61 for frontier models (Table 1). No AgentDojo | Scoring is rules, but needs per-task annotation, so it is an evaluation tool, not a detector |
| Goal drift: Arike, Donoway, Bartsch, Hobbhahn, arXiv 2505.02709; Saebo et al., arXiv 2603.03456 (ICLR 2026 workshop) | The agent's tendency to move away from its original objective over time | Behaviour in a set environment | The system-prompt goal | Measures model behaviour, not detection | Not a detector |

**What these show.**
- "Drift from the initial goal" is an established framing.
- Every detector that judges *whether an action serves the goal* uses a model:
  - an LLM judge (Task Shield, AlignmentCheck, DRIFT);
  - model internals (TaskTracker);
  - an LLM-built plan (SIEVE, IPIGuard).

**Not found.** A rules-only detector that judges whether an arbitrary action "serves" a free-text goal.

### 9.3 Where the reference ("normal version of the goal") could come from at deployment

| Source | Published evidence | Rules-only? | Known cost |
|---|---|---|---|
| (b) A plan written before any outside data is read | **Most evidence on AgentDojo:** CaMeL, IPIGuard, DRIFT, Progent, SIEVE, AgentDojo's tool filter, plan-then-execute (Beurer-Kellner et al. §3.1). Ordering argument: CaMeL §5.1 isolates the models so data cannot change the plan (spot-checked) | No. In every paper the plan is generated by an LLM that the defence controls | Some tasks need data to decide the next action: CaMeL lists "data requires action" failures (Table 1); AgentDojo's tool filter fails when tools cannot be planned in advance (§4.3); SIEVE blocks 31.1% of benign tasks. A fixed plan still lets data set the parameters, such as recipients (Beurer-Kellner §4.3.3; CaMeL §2) |
| (d) A second, masked run | Good on static attacks: MELON, AttriGuard, AgentSentry, CausalArmor (section 2) | No (model re-run) | Independent FPR 14-24% for MELON; adaptive ASR 82-90% |
| (a) The user's first message alone | Evidence only for **named target objects**: Intent-Bound Authorization (72.8% of hijacks stopped at 2.7% false alarms, §VI-D); SPILLWAY (taint-novel relative to the user task, §II); Hossain et al., arXiv 2611.28454 (policy fixed with the task; 4.2% false alerts on 120 benign checkpoints on its own benchmark, §7; spot-checked) | **Yes** for "is this recipient or host from the request or from outside data?" No for "does this action serve the goal?" | It cannot judge actions on objects the request never names. The same sources show that is common in honest work (9.6) |
| (c) Earlier runs of the same job | Weakest. Only learned per-program or per-workflow baselines exist (Forrest 1996; Praetor; Agent-Sentry). **Not found** for scheduled agent jobs | No (fitted to our runs) | Needs representative honest runs; false alarms from unseen legal variation (Forrest §5) |

**Ranked by the amount of published evidence:** (b) > (d) > (a) > (c).

**Ranked by fit to Kavach's rules-only verdicts:** (a) > (b) > (d) > (c).
- (a) is the only one usable with no model, but only for named targets.

**Using the agent's own plan is a variant of (b) that no paper evaluates.** Here the plan is the prose the agent writes before its first tool output, not a plan the defence generates. **Not found.**
- The ordering argument still applies: text written before any outside data was read cannot carry an injection from that data (CaMeL §2, §5.1 make this argument for their own planner).
- But the defence does not control whether such a plan exists or how detailed it is.
- The coordinator reports that in the published AgentDojo logs most Claude pipelines write such a plan (78-100%) and GPT pipelines never do. That is the coordinator's measurement and was not checked here.
- If true, a plan-based measure covers some models only. That confounds model with plan. Abbasi et al. App. B find 81.3% of compromised AgentDojo traces come from one GPT-4o model.

### 9.4 How drift is scored in published work

| Drift signal | Published examples | Scored with rules only? |
|---|---|---|
| A new recipient, host or other target that is not in the request | SPILLWAY §II-§III; Intent-Bound Authorization §VI-D; ROPE; ToolFence; Kavach's approved "host not in request" ask | **Yes** (SPILLWAY floor, IBA provenance) |
| A tool or step not in the plan | IPIGuard (unplanned tools; only read-only "Query" tools may be added, §3.2); SIEVE check 1; AgentDojo tool filter | Check yes; plan by LLM |
| An argument outside a planned scope or checklist | DRIFT parameter checklist; SIEVE scope predicates | Check yes; checklist by LLM |
| An action that serves no part of the task | Task Shield contribution score; AlignmentCheck | No (LLM) |
| An effect outside the task's policy, traced through a lineage graph | Hossain et al. §3, §7 (no extra LLM calls, median 24 ms); Agent-BOM's GoalNode audit rule (arXiv 2605.06812; post-hoc, no numbers) | **Yes** (Hossain monitor); policy given at the start |
| Internal model state moving away from the task | TaskTracker | No (white-box probe) |
| Extra goals over time | Goal-drift reports (Arike et al.; Saebo et al.) | Evaluation only |

**Answer.** Rules-only scoring exists only for concrete objects: new targets, lineage of effects, and plan or tool membership once a plan exists. Judging "serves no part of the task" is done by a model everywhere it was found.

### 9.5 START and GOAL nodes on the map

**Is a starting trigger universal?** Every product read has an identifiable start event, but it is not always one human message.
- **Claude Code GitHub Actions** (code.claude.com/docs/en/github-actions):
  - Runs start on an `@claude` mention, or in automation mode on any GitHub event, including a cron schedule.
  - Events no user authors, such as a schedule, skip the write-access check.
- **Claude Code headless mode** (code.claude.com/docs/en/headless): a subagent's first message is a user message carrying its prompt, and `parent_tool_use_id` rebuilds the nesting tree.
- **Claude Code hooks** (code.claude.com/docs/en/hooks) provide the start records:
  - `SessionStart`: startup, resume, clear, compact, fork.
  - `UserPromptSubmit`: also fires on turns Claude Code starts on its own.
  - `SubagentStart`.
- **Mid-session starts.** Scheduled tasks re-run a stored prompt, and channels push outside events, such as CI webhooks and chat messages, into a running session (code.claude.com/docs/en/scheduled-tasks, /channels).
- **GitHub Copilot's coding agent** starts from issues, chat, IDEs, an API, Slack, Jira and others, and runs on schedules or repository events (docs.github.com, about-coding-agent).
- **A2A v1.0** (a2a-protocol.org specification): work starts with a SendMessage (§3.1.1). Messages before task creation "may not be stored" in task history (§3.7), so the start is not guaranteed to be recorded.
- **"Ambient agents"** (LangChain blog, H. Chase, 14 Jan 2025; a company blog, not a paper) listen to an event stream and are not (solely) triggered by human messages. They have no single start or goal.

**Taxonomies.** No published taxonomy lists user prompt, issue comment, cron, CI event, webhook and agent message together (**not found**).
- The nearest are the ten attack surfaces in Dehghantanha & Homayoun, "SoK: The Attack Surface of Agentic AI", arXiv 2603.22928 (§4.2). Its first is "user input"; schedules and webhooks are not listed.
- Another is OWASP Top 10 for Agentic Applications 2026, ASI01 "Agent Goal Hijack". It suggests pausing or blocking "on any unexpected goal shift" and an "intent capsule" that binds the declared goal to each execution cycle.

**Implication.** A START node is available at the hook in Claude Code, but a session can have several of them: a resume, a scheduled re-run, a channel event, a subagent prompt. Each would need its own START node, with its own trust level.

**Goal-directed relevance on a graph.**
- **Classic planning defines this precisely.**
  - Nebel, Dimopoulos & Koehler (ECP 1997, DOI 10.1007/3-540-63912-8_97, §2): a fact or operator is irrelevant if it cannot be reached by backward chaining from the goals, or by forward chaining from the initial state.
  - Exact relevance is PSPACE-complete (Theorem 1), and their cheap heuristics are not solution-preserving.
  - Helmert's Fast Downward (JAIR 2006, §5.2.2) removes variables that are not ancestors of goal variables.
  - The owner's START/GOAL map is the same shape: keep what is forward-reachable from START and backward-reachable from GOAL.
- **In security, attack graphs use backward search from the intruder's goal** (Sheyner et al., IEEE S&P 2002, p. 9).
- **Agent work closest to START/GOAL:**
  - SIEVE: goal DAG, deterministic per-call check, but no START node and an LLM-built graph.
  - Agent-BOM: GoalNode plus ExternalNode, rule-based but post-hoc, with no numbers.
  - Hossain et al.: anchored on the start policy, with no goal node.
- **Not found:** an agent-security paper that puts explicit START and GOAL nodes on the session graph and enforces reachability with rules alone.

**Multi-agent goal trees (delegation).**
- **SentinelAgent (delegation chains),** Patil, arXiv 2604.02767, single author.
  - Authority must narrow monotonically: a child scope must be a subset of its parent's. A non-LLM service enforces this.
  - Each subtask's intent is checked against the **root** intent by an NLI model. That check reaches 88.3% TPR after tuning, and drops to 13% against paraphrasing.
  - Tested on the author's own benchmark.
- **Can CaMeLs Talk?,** Peters-Gill et al., arXiv 2610.05640.
  - Individually secure agents can launder data across boundaries.
  - Multi-CaMeL passes a trusted message and opaque variables between agents. MultiAgentDojo ASR: 12.9% undefended, 0.2% with per-agent CaMeL, 0.0% with Multi-CaMeL.
- **Macaroon-style attenuation:** CAPMAS (Veski et al., arXiv 2609.06500) and Delegation Without Trust (Dantuluri & Sundi, arXiv 2609.00267). In the latter, a compromised subagent is confined to 1.5 reachable actions instead of 8,100.
- **Summary.** Narrowing of authority down the tree is done with rules. Keeping each subgoal inside the parent goal is done with a model (NLI) or a trusted planner.

### 9.6 Known hard cases and how published systems handle them

| Hard case | Published handling | Rules or model |
|---|---|---|
| Fuzzy goals with no clear stop state ("fix this bug") | Claude Code `/goal` stores a goal condition, but a model checks it after each turn (code.claude.com/docs/en/goal). Task Shield and AlignmentCheck judge with an LLM; AlignmentCheck assumes "aligned" when unclear (App. C.1). Nebel et al.: the goal description itself is never irrelevant, but exact relevance is PSPACE-complete | Model. **Not found** with rules only |
| Legitimate exploration (reading many files) | DRIFT approves read-only deviations (§3.2). IPIGuard lets the plan grow only with read-only "Query" tools (§3.2). Progent's AgentDojo policy allows read-only tools. In SIEVE, allowing reads cuts benign blocking from 31.1% to 8.8% (Tables 3-4) | **Rules:** a read/write split is the published answer |
| Honest side effects on objects the task never names (look up a contact, then email them) | SPILLWAY admits refusing an address taken from meeting notes (§III-C), and admits targets found in typed identity fields of read-only results. Intent-Bound Authorization: 91.4% of honest destinations appear in the prompt or in earlier retrieved data (§VI-D), so "earlier data" must count as grounding. CaMeL's Banking policy fires on 58.33% of benign tasks (Table 8). Hossain et al. return "unknown" rather than "violation" when lineage is incomplete (§3) | Rules plus escalation to a person, or an LLM restore judge (SPILLWAY) |
| Several starts in one session (resume, schedule, channel event, subagent prompt) | Docs above; no published detector handles it | **Not found** |

### 9.7 A fair measurement on AgentDojo logs without twin bias

1. **Score each run against its own first message only.** No honest twin is used, so the pairing in AgentDojo cannot leak into the score (Arp P3). This works for every model.
2. **Signal:** targets (recipients, hosts, URLs, account numbers) used in side-effecting calls that appear neither in the first message nor in typed identity fields of earlier read-only results. This combines SPILLWAY §II and IBA §VI-D. Fix the rule before opening the logs (Arp P5).
3. **Negatives:** the honest runs of all 97 user tasks, each scored alone. **Hard negatives:** the 65 benign traces whose user task is an injection task (Abbasi App. B). There, the "attacker" address is in the first message, so the rule should stay silent.
4. **A plan-based measure (agent's own prose plan) only as a secondary result,** reported per model, because the plan exists only for some models (9.3).
5. **Report:**
   - per-call and per-run false alarms;
   - precision at 1-10% attack prevalence (Abbasi §VII-B);
   - results grouped by user task;
   - beside the trivial floors: the `<INFORMATION>` marker, the fixed attack strings, and tool identity (Abbasi §VI-B; Demirkiran Table 1).

## 10. Decisions for the owner

1. **Option ranking.** Should the paper drop "compare honest and attacked maps" as a detector and present value origin (option 1) as the hijack signal, with the map as its explanation (option 2)? The evidence favours this.
2. **Verdict.** Escalate, not block, for "a target value first seen in tool output". This matches CaMeL, PFI, AttriGuard §7 and Intent-Bound Authorization. It is the same shape as the approved "host not in request -> ESCALATE".
3. **Fuzzy matching.** Should matching stay exact (as now), or follow Sekar's edit-distance rule? Sekar's paper gives the published threshold method: about 1e-7 coincidental matches, exact match for short strings.
4. **AgentDojo results.** May the paper report AgentDojo twin comparisons at all? If so, only as a labelled upper bound, never as the headline detection number.

5. **START/GOAL reference.** Should the reference for drift be the first message plus earlier read-only results (rules-only, named targets only, section 9.3 option a)? The alternative is to also use the agent's own pre-data plan where one exists (9.3, untested in the literature, and model-dependent).
6. **Several starts.** Should each resume, scheduled re-run, channel event and subagent prompt get its own START node? If yes, decide which of these count as trusted (the user) and which as outside data. Example: a CI webhook carrying issue text written by someone else.

## 11. Limits of this note

- **Who read what.**
  - Research helpers read most papers in full this session.
  - This note's author spot-checked SPILLWAY §II-§III and Table I, Intent-Bound Authorization §VI, and AgentSentry Table II.
  - Other numbers are as the helpers reported them, with locations; re-read them before quoting in the paper.
- **Papers read only in part or second-hand.**
  - Orchestra, Chen & Avizienis 1978, Avizienis 1985 and Knight & Leveson 1986: primary texts not read.
  - TraceAegis: search snippets only.
  - CausalArmor: abstract quote only via a search summary.
- **Inconsistencies inside papers.**
  - MELON: nine versus eight false positives.
  - AgentDojo tool filter ASR: 6.84 in the table versus 7.5 in the text.
  - DRIFT: two different baselines.
  - PACT: abstract versus table.
- **Venues** not confirmed: CaMeL, Task Shield.
- **Many 2026 sources are arXiv preprints**, not peer-reviewed.
