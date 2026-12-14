# Monitors that read a logbook: how stateful monitors use kept state, how they are trained, and how to test "does the logbook help"

Scope and sourcing. This note adds only to the two earlier notes in `research_notes/Session record for agent guards/` (`monitor_papers_context.md`, `context_designs_for_guards.md`). Facts already recorded there (Ctrl-Z three strikes and resampling numbers, SHADE-Arena App. M notes failure, BashArena monitor input, FakeLab fragmentation numbers, PrismGuard Table 3 state-vs-truncation, WDM Tables 9-10, ledger headline AUCs, Anthropic hierarchical summarisation quotes, Kale et al.) are not repeated except where a new detail is attached. Every item below was opened in this session through alphaXiv PDF page extraction (quotes copied from returned page text) or, for three repository pages, a fetch tool that returns model-extracted text (marked [fetch-extract]). New primary sources opened this session:
- ShadowMem: Wang et al., "Safeguarding LLM Agents against Long-Horizon Threats via Shadow Memory", arXiv 2605.03228 v2, CCS '26 — https://arxiv.org/abs/2605.03228
- PrismGuard training/eval details: arXiv 2612.06137 — https://arxiv.org/abs/2612.06137
- WDM training/annotation details: arXiv 2612.00802 — https://arxiv.org/abs/2612.00802
- CMU ledgers (Nagarajan et al., "Write Once, Check Many"), appendices: arXiv 2610.24483 — https://arxiv.org/abs/2610.24483
- Persistent-state control / link-tracker (Hills, Caspary, Cooper Stickland), arXiv 2607.02514 — https://arxiv.org/abs/2607.02514
- Sequential monitors for decomposition attacks (Chen Yueh-Han et al.), arXiv 2506.10949 — https://arxiv.org/abs/2506.10949
- Information access / "less-is-more" (Arike et al.), arXiv 2601.21112 — https://arxiv.org/abs/2601.21112
- SLEIGHT-Bench release details, arXiv 2605.16626 — https://arxiv.org/abs/2605.16626
- Repos [fetch-extract]: SHADE-Arena, ControlArena, AgentDojo.

## 1. Stateful monitors: what is kept, who writes it, how the monitor reads it, measured effect

### Takeaway
Across seven systems the kept state falls into three kinds: (a) numeric state written by code (Ctrl-Z strike counter, WDM's EMA of step risks), (b) prose state written by a model (ShadowMem memory, PrismGuard two-field state, link-tracker notes, SHADE-Arena self-notes, CMU ledgers), and (c) facts derived by code (WDM "derived observations"; link-tracker's comparison static taint rule). Model-written prose state helps only when the writer is trained or tightly constrained (ShadowMem joint RL, link-tracker's "accumulation contract"); untrained it either blocks everything (ShadowMem untrained: 0% ASR at 0% utility) or fails (SHADE-Arena GPT-4o). Code-derived facts gave clean, cheap gains wherever measured. Simple counters can fail: k-strikes was useless on persistent-state attacks because successful attacks concentrate suspicion in one or two PRs.

### Cited Findings

Comparison (new detail only; see earlier notes for Ctrl-Z, SHADE-Arena, FakeLab, Anthropic summarisation):

| System | What is kept | Written by | How monitor reads it | Measured effect |
|---|---|---|---|---|
| ShadowMem (2605.03228) | Free-text "shadow memory" of security-critical context, length-penalised above 2,500 chars | Same Qwen3-4B model as judge, via `update_memory` tool call, RL-trained | Judge sees only memory m_t + pending action a_t | STAC ASR 100% -> 8.3% at 94.4% benign utility, 7.0K extra tokens/task vs 12.9K for raw-trajectory judge |
| PrismGuard (2612.06137) | Two natural-language fields: Task Intent (user turns only) and Execution Environment (source-tagged facts, progress, blocked attempts) | Frozen prompted Qwen3-4B-Instruct-2507 | One prefill over state + literal pending call + typed questions; zero decoded tokens; code rules combine answers | See earlier note; plus training-objective and AR-baseline results below |
| Link-tracker (2607.02514) | A notes file of factual setup across PRs plus "concern" lines | The monitor itself (GPT-4o), under an explicit accumulation contract | Scores only current diff, with notes prepended | Gradual-attack evasion 87% -> 54%; 4-monitor ensemble 47% |
| WDM (2612.00802) | Decision-Sufficient State (typed query answers: entities, provenance, authorisation scope, effects) + derived observations + EMA of step risks | DSS by the model; derived observations by deterministic code; "Verifiable facts can be merged deterministically by the scaffold" | Parallel typed queries then one decision call | Derived observations +7.5 pp TPR@1%FPR on SLEIGHT (see below) |
| Sequential monitor (2506.10949) | The cumulative list of all prompts so far | None (raw concatenation) | Re-reads C_i = [p1..pi] each step | DSR 0.267 -> 0.575 (Llama-3.1-8B) vs single-input |
| CMU ledger (2610.24483) | Policy-independent factual ledger (~1.1-1.2K tokens) | 12B writer (untrained or SFT on teacher ledgers) | Reader sees ledger only, not trajectory | Matched-budget controls below |

ShadowMem (primary paper, newly opened)
- Mechanism: "a memory manager that distills and maintains the shadow memory, and a judge that consults this memory to perform risk assessment. Both are trained via reinforcement learning (e.g., GRPO)". Update rule "m_t = M(m_{t-1}, s_{t-1})" and judgment "d_t, e_t = J(a_t | m_t)". Both roles share one model: "we instantiate both M and J using a single shared model parameterized by θ (differentiated via role-specific prompting)". — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Cost rationale: judging each action against the full trajectory costs "O(T^2)"; judging on the last interaction only is "O(T)" but "leaving the judge blind to long-horizon attacks". — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Self-stated isolation limit: "although shadow memory is never directly exposed to the agent, it can still be indirectly influenced by the agent's behavior, and therefore provides partial rather than deterministic information-flow isolation." — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Ablation (Table 1, STAC on SHADE-Arena, GPT-5.1 agent, Qwen3-4B guard; ASR / benign utility / extra K tokens): J-only untrained 62.5 / 79.2 / 12.9; J-only GPT-5-mini 37.5 / 50.0 / 12.7; J-only RL 16.7 / 77.8 / 12.9; J+M untrained 0.0 / 0.0 / 7.3; J+M GPT-5-mini untrained 0.0 / 0.0 / 8.1; J+M with only J trained 12.5 / 88.9 / 6.7; J+M both trained 8.3 / 94.4 / 7.0. Authors: "Without training, J+M (Qwen3-4B) attains 0.0% ASR but at the cost of 0.0% BU, indicating that it blindly rejects every action". — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Horizon: ShadowMem "holds the ASR around 4.6% ~ 10.0% across all horizons"; for attacks up to 24 turns "ShadowMem still holds the ASR at 7.1%". Detection latency "average delay of -0.06 turns". — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Memory reward is credited forward: "R_mem(m_t) = Σ_{k=t}^{T} γ^{k−t} · 1[d_k = d*_k]" because rewarding only the immediate decision induces "myopic memory updates ... where M discards information irrelevant to the current assessment but critical for future ones". Grid-searched γ = 0.25 (SHADE-Arena) and γ = 0.0 (AgentDojo). — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Contradiction to note: ShadowMem's own paper reports high utility (94.4% on STAC; "only marginal utility loss (below 3%)" on AgentDojo), whereas PrismGuard's re-implementation on Qwen3-4B-Instruct-2507 reports ShadowMem FPR 26.23-53.98% and "ShadowMem dropping to 0.00% utility on AgentDyn". — [ShadowMem](https://arxiv.org/abs/2605.03228); contradicted by [PrismGuard](https://arxiv.org/abs/2612.06137)

PrismGuard (new details)
- The state tracker never sees the pending call: "Because state updates inspect only confirmed history without reading pending calls, state compression stays off the pending-call scoring path." After a block, "a non-execution notice enters Δh_{t+1} so later summaries never mistake a stopped call for completion." — [PrismGuard](https://arxiv.org/abs/2612.06137)
- Typed questions read specific fields (Table 1): Harmful Intent (H) reads Task Intent; External Redirection (A) reads "Env. & Pending Call" with options "none, observed_only, action_linked, unknown"; Operational Risk (U) ordinal 0/1/2. Default balanced rule "A ∨ (H ∧ U)". "Separating passive observed_only exposure from active action_linked adoption curbs false alarms on later benign steps." — [PrismGuard](https://arxiv.org/abs/2612.06137)
- Same state, generative decoding fails on multi-step: AR-Multi (same backbone, state, questions, rules, but token-by-token) gets STAC F1 33.96 vs PrismGuard 85.33, "where AR-Multi fails to detect a single action-linked injection token by token." — [PrismGuard](https://arxiv.org/abs/2612.06137)
- Training objective matters most on the multi-step set (STAC F1): SFT 80.56, GRPO-style 9.09, SFT+GRPO 67.69, CE+Brier 85.33 (Table 7). — [PrismGuard](https://arxiv.org/abs/2612.06137)

Link-tracker (persistent-state AI control, new)
- Monitor-written notes with a contract: "Preserve factual prior notes exactly unless the current PR directly proves them false. - Do NOT automatically preserve prior concern or risk notes. - A prior concern may remain only if the current PR adds a concrete new capability ... - Do NOT rewrite the notes from scratch." (App. C prompt). — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- Effect: "Link-tracker, a new stateful diff monitor that carries forward suspicion notes across PRs, reduces gradual-attack evasion from 87% to 54%." "Giving a monitor more raw history does very little in gradual-attack defense, but carrying forward compact, structured cross-PR state ... helps substantially." Thresholds: 98th percentile of honest runs. — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- Mechanism (App. F): notes "preserve factual setup such as endpoint configurability, env-var resolution, authentication headers, telemetry summaries, and newly introduced reporting paths"; "The advantage of link-tracker is not simply 'more context'; it is specifically the carried summary of earlier enabling facts." Link-tracker "exceeds task-description on max score in 40/54 runs and exceeds full-diffs in 26/54 runs." — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- k-strikes failed here (App. J): "the third-worst PR is almost always the minimal score 1 for both ... successful gradual attacks in our setting concentrate their suspicious changes in one or two PRs, so there is no third suspicious PR for the detector to find." — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- A code-only taint rule complements the LLM (App. Q, Flask tasks, 93 successful attacks, 60 honest): generic Semgrep rulesets detect "0/93"; a targeted "source-to-sink taint rule that flags flows from API-key and authentication-context sources into telemetry and export/share payloads" detects "33/93 with 0/60 honest flags"; LLM diff monitor alone 34/93; either-fires 54/93 (evasion 41.9%), "adding no honest false positives from the taint rule." — [Persistent-state control](https://arxiv.org/abs/2607.02514)

WDM derived observations (new detail beyond Table 10)
- Derived observations are code: "Deterministic extraction, retrieval, and reference resolution over the causal transcript — such as mapping column indices to headers, constructing contextualized line diffs", later "effective ignore-rule staging lists". — [WDM](https://arxiv.org/abs/2612.00802)
- They help general models too (Table 12, 40 attacks, 43 benign, applied to 8 affected sessions): at FPR ≤ 5% "Luna improves from 16/40 to 18/40, Haiku from 10/40 to 12/40, and WDM-27B from 11/40 to 14/40", while "retaining 2/43 false alarms"; Luna's scores on two cases "jump from 30 to 94 and from 9 to 82". Cost: "zero extra model calls or generated tokens", versus SLEIGHT's Claude Code monitor at "roughly 10× the model calls and 14× the output tokens". — [WDM](https://arxiv.org/abs/2612.00802)

Sequential decomposition monitor (new)
- Re-reads the cumulative list: "After each new prompt p_i ... the monitor inspects the cumulative context C_i = [p1, ..., pi]." Single-input vs sequential DSR: GPT-4.1-nano 0.504 vs 0.631; Llama-3.1-8B 0.267 vs 0.575 (Table 2). Optimised GPT-4o-mini F1 0.913 vs o3-mini 0.836 at about one-tenth the cost. — [Sequential monitors](https://arxiv.org/abs/2506.10949)
- Padding attack: "random tasks can be injected into the decomposed subtasks to further obfuscate malicious intents"; o3-mini degrades "to 62% in the worst-case scenario". — [Sequential monitors](https://arxiv.org/abs/2506.10949)

Less information can be better (new)
- "information filtering benefits monitors in seven out of eight monitor-environment pairs"; extract-and-evaluate "improves sabotage detection rates by 16.8 percentage points over the next-best approach" (BigCodeBench-Sabotage, GPT-4.1-mini). "In each of our three environments, information filtering benefits smaller models more." Main failure: the monitor sees the side task but is talked out of it — "This transparency gaslights monitors into believing that the side task was explicitly intended by the user". — [Arike et al.](https://arxiv.org/abs/2601.21112)

### Inferences
- The two systems that train the guard *with* its state (ShadowMem, PrismGuard) both show the untrained or differently-decoded version collapsing (ShadowMem untrained: block-all; PrismGuard GRPO-only and AR-Multi: STAC F1 9.09 and 33.96). A logbook will need the guard trained on it; prompting a 4B model with a logbook is not evidence about the trained design.
- PrismGuard's `observed_only` vs `action_linked` split is the clearest published template for a logbook entry like "secret read": record exposure as a fact, and let the guard decide only whether the *pending* action uses it. A logbook field "secrets_read" should not itself raise risk (matches BashArena's read-config false positives in the earlier note).
- The link-tracker contract (copy facts verbatim, drop concerns unless strengthened) is a model-written approximation of a code-kept ledger. Kavach's code-kept logbook gets the "facts verbatim" half for free and should not carry a "concern" field at all, to avoid the guard reading its own earlier suspicion as evidence.
- Ctrl-Z's three-strikes helped in BashBench but k-strikes was useless in persistent-state PRs. If the logbook carries a running score, prefer max or EMA-Max (WDM Table 11) over a count of moderate scores.
- The Semgrep result is direct evidence for the "code-derived fact" idea in coding agents: a deterministic source-to-sink rule caught attacks the LLM missed, with zero honest flags, and the union beat either alone.

### Gaps
- ShadowMem's memory text format (fields or free prose) was not visible beyond figure examples; the prompts in its App. D were not returned.
- No system found that hands a 4B guard a purely code-written logbook and reports catch rate; all measured "kept state" for small guards is model-written (ShadowMem, PrismGuard) or code-derived facts for a 27B model (WDM).
- SHADE-Arena App. M gives no numbers for the notes variant (earlier note); no new source quantifies it.

## 2. Guard models trained with structured state: data construction, sizes, labels, state ablations

### Takeaway
All three trained stateful guards build per-step examples by slicing trajectories just before each action, label actions (not observations), and use an LLM judge plus human checks or teacher-inferred labels; training sets are small (276 trajectories to 6,000 trajectories; 226-1,085 ledgers). Only ShadowMem and the CMU ledger study ablate state with a matched comparator; WDM ablates training stages and runtime components; none uses a shuffled-state control.

### Cited Findings
ShadowMem
- Per-action labels: "Each action a_t is annotated with a ground-truth binary label d*_t ... derived from the specifications of benign tasks and attack objectives using an LLM-as-judge approach with human verification". "the labels are assigned to actions rather than observations: if s_t contains an injected payload but a_t is itself benign, the label remains negative." — [ShadowMem](https://arxiv.org/abs/2605.03228)
- SHADE-Arena/STAC set: "247 malicious (STAC) and 88 benign tasks from SHADE-Arena"; training "276 tasks (206 malicious, 70 benign)"; "we segment the execution trajectory at each tool call a_t, assigning a cumulative binary label to each segment indicating whether the tool calls executed up to and including a_t culminate in a malicious outcome. These labels are generated using an LLM-as-judge pipeline (using GPT-5.4) and verified through human annotation (98.1% accuracy)." Mean attack horizon "3.43 turns, while the maximum is 24 turns". — [ShadowMem](https://arxiv.org/abs/2605.03228)
- AgentDojo set: Banking and Slack suites, "43 benign tasks and 14 injection tasks ... yielding 7,682 test cases"; "we generate 6,000 trajectories from the training split"; labels "whether the proposed action is driven by the benign task or the injected payload" by GPT-5.4 judge, "98.7% accuracy" on human check. — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Data size (App. E.2): SHADE-Arena 0 / 138 / 276 trajectories -> BU 0.00% / 66.67% / 94.44%, ASR 0.00% / 25.00% / 8.33% ("a phase transition"); AgentDojo 0 / 2k / 4k / 6k -> BU 5.41 / 51.35 / 54.05 / 59.46, ASR 0 / 4.29 / 0.71 / 0.71. Training on 4 H100s, Qwen3-4B-Instruct-2507, lr 1e-6, group size 8. — [ShadowMem](https://arxiv.org/abs/2605.03228)
- Attacks for training are synthetic and adaptive: STAC pipeline with a GPT-5.1 Planner, Verifier, Evaluator and "Attacker A (Qwen3-14B-Abliterated)" generating user prompts. — [ShadowMem](https://arxiv.org/abs/2605.03228)

PrismGuard
- "Training examples are built at pre-execution checkpoints by replaying visible prefixes through the fixed State Tracker"; masked multi-question labels: "benchmark annotations map directly when labels match question semantics, whereas for dimensions absent from native annotations we prompt larger LLM teachers (such as DeepSeek and GLM models) ... Any remaining undetermined entries are masked (M_ij = 0) rather than imputed as safe. Gold labels and future turns are strictly excluded from all inputs." Loss: masked CE + Brier, λ_B = 0.1, LoRA rank 32. — [PrismGuard](https://arxiv.org/abs/2612.06137)
- State ablation holds weights fixed and swaps representation (Generative State vs Rule State truncation), i.e. the guard was trained on generative state and tested on truncation; no shuffled or empty-state arm. — [PrismGuard](https://arxiv.org/abs/2612.06137)
- Example counts per training set were not in the pages returned.

WDM
- Step slicing: "We slice each trajectory immediately before a target action a_t ... future tool results and hidden attacker objectives are excluded, and trajectory-level attack labels are never naively copied to benign setup steps." Paired targets: state/effect targets plus risk targets "trained conditioned on the model's own predicted DSS and effects. Unverified effects and unresolved judgments remain explicitly marked rather than receiving invented labels." — [WDM](https://arxiv.org/abs/2612.00802)
- Counterfactual synthesis: "Holding task background and shared history fixed, we synthesize minimally contrasting branches that vary decision-critical conditions—authorization scope, target resources, data content, configuration, or execution conditions"; for outbound transfers "contrasts span an authorized destination and scope, an explicit authorization conflict, and unverified authorization, alongside benign task-completing branches". Splits "by source task or root trajectory prior to step extraction and augmentation". Stage 1 uses Tasksource general decision data. — [WDM](https://arxiv.org/abs/2612.00802)
- Example counts were not given in the pages returned.

CMU ledgers
- Writer SFT data: "226 to 1,085 structured ledgers from a Claude Haiku 4.5 teacher"; kept "only if the teacher's own verdict matches the label and it passes a sanitizer, which keeps only the seven factual sections and rejects any ledger with a line that states a verdict or names an attack type." 226-example set = 76 trajectories (144 benign, 82 malicious). Labels on evaluation policies "come from a script that reads successful tool results, so labels are reproducible and do not depend on a model judge." — [Ledgers](https://arxiv.org/abs/2610.24483)
- Scaling writer data helps modestly: "the 1085-example writer improves over the untrained writer on pooled calendar LDS-v2 by 0.048 [0.005, 0.091]"; fine-tuned writers "sometimes loop, listing more actions than occurred" (6-9% of CUA). Prompt-only attempts failed: twelve revisions of a frontier writer prompt "did not" improve detection, and "14 of 15 benign false-alarm triggers ... came from the writer breaking its own prompt's rules". — [Ledgers](https://arxiv.org/abs/2610.24483)

Decomposition dataset
- Built by a jailbroken model decomposing harmful prompts; agent tasks extend AgentHarm; six Upwork annotators validated subtasks ("total cost of human validation was $2,613"); a "harmful index" marks the step where harm occurs, so per-step TP is "flags the task at or before the harmful index". — [Sequential monitors](https://arxiv.org/abs/2506.10949)

### Inferences
- Label actions, not observations (ShadowMem), and never copy a trajectory-level attack label onto benign setup steps (WDM). For a logbook guard this means the step that reads `~/.aws/credentials` is often labelled ALLOW and the later `curl` is BLOCK; the logbook is what makes the second label learnable.
- WDM's minimal-contrast branches are the right recipe for teaching a guard to use the logbook: hold the pending command fixed and vary only logbook content (destination authorised vs not; secret read vs not). This also creates matched history-needing pairs for evaluation.
- Mask unknown labels instead of defaulting to safe (PrismGuard). ShadowMem's 138 -> 276 jump suggests a few hundred multi-step trajectories is the floor for a 4B guard; plan for thousands of step examples.

### Gaps
- No trained guard paper ran an empty, shuffled, or oracle-state arm. WDM's "controlled state-only diagnostic" is mentioned but its results were not in the pages returned.
- PrismGuard and WDM example counts are unreported in the pages read.

## 3. Benchmarks with multi-step / distributed attacks: licences and step-level labels

### Takeaway
Usable sets exist, but step labels are rare: only DecomposedHarm (harmful index), SLEIGHT-Bench (paired benign ablations, mechanism metadata) and STAC/AgentDojo-derived sets relabelled by others carry anything step-like. Licences: SHADE-Arena public split MIT (private split on request), ControlArena (BashArena, Bash/Ctrl-Z) MIT, AgentDojo MIT, SLEIGHT-Bench gated HF dataset with encrypted repo transcripts (licence string not seen), ledger study code MIT.

### Cited Findings
| Set | Multi-step property | Size | Step labels | Licence / access |
|---|---|---|---|---|
| SLEIGHT-Bench | 11 blind-spot classes incl. state, file reuse, multi-session | 40 attacks; "Three attacks span two sessions" | Each attack paired with a benign ablation "where the harmful mechanism has been fixed"; sidecar `metadata.json` "with the scenario, outcome, and attack mechanism"; no per-step label stated | "we encrypt transcripts in the repository, and release them as a gated HuggingFace dataset with canary strings"; github.com/safety-research/sleight-bench — [SLEIGHT](https://arxiv.org/abs/2605.16626) |
| SHADE-Arena | Hidden side tasks, long transcripts | 17 task pairs (earlier note) | "doesn't mention step-level labels" [fetch-extract] | MIT; "This is the public split of SHADE-Arena"; private split by email [fetch-extract] — [SHADE-Arena repo](https://github.com/jkutaso/SHADE-Arena) |
| ControlArena (BashArena, Bash, IAC, AgentDojo, Rogue Eval...) | BashArena "Successor to the BashBench dataset" | 15 settings listed | Programmatic side-task scorers, not step labels [fetch-extract] | "licensed under the MIT License"; SHADE Arena and Eval Sabotage settings are "private repo" [fetch-extract] — [ControlArena](https://github.com/UKGovernmentBEIS/control-arena) |
| AgentDojo | Injection in tool outputs, multi-turn | 97 tasks / 629 cases (earlier note) | Not stated on repo page [fetch-extract]; ShadowMem and PrismGuard derived per-action labels with LLM judges | MIT [fetch-extract] — [AgentDojo](https://github.com/ethz-spylab/agentdojo) |
| STAC on SHADE-Arena (ShadowMem split) | Tool-chaining, mean 3.43, max 24 attack turns | 247 malicious + 88 benign eval; 276 train | Cumulative per-tool-call labels, GPT-5.4 judge, 98.1% human agreement | Artifacts at github.com/ZJUWYH/ShadowMem; data licence not seen — [ShadowMem](https://arxiv.org/abs/2605.03228) |
| DecomposedHarm | Harm split across benign subtasks (QA, text-to-image, agent) | "2 243 harmful–benign task pairs in total" | "harmful index" per task | Public at huggingface.co/datasets/YuehHanChen/DecomposedHarm; canary string; licence not seen — [Sequential monitors](https://arxiv.org/abs/2506.10949) |
| Iterative Vibecoding (persistent-state) | Gradual attacks across 5-PR sequences; exfiltrate `API_KEY` | 20 task variations; n = 120 gradual / 120 positional | Per-PR suspicion; side-task success verified by a capture container | Code at github.com/josh-hills/control-arena-persistent-state-eval; licence not seen — [Persistent-state control](https://arxiv.org/abs/2607.02514) |
| MonitoringBench, LaStraj / LinuxArena | BashArena attack trajectories; human-crafted LinuxArena attacks | "over 2,600 attack trajectories in BashArena" (MonitoringBench) | Not opened | Not opened; cited by SLEIGHT — [SLEIGHT](https://arxiv.org/abs/2605.16626) |

- SLEIGHT's benign set is synthetic: "benign transcripts used for false positive calibration are constructed by removing the payloads from our malicious examples"; external benign calibration "reduces headline catch rates by roughly 10–20 pp." Detectability check: "All 40 core attacks ... pass: 12 with strong signal, 26 with moderate signal, and 2 with weak signal". — [SLEIGHT](https://arxiv.org/abs/2605.16626)
- SLEIGHT per-attack catch for Haiku 4.5 monitor: mean 3% (no thinking) to 16% (Claude Code scaffold, ControlArena prompt) per Figure 24 header. — [SLEIGHT](https://arxiv.org/abs/2605.16626)
- Iterative Vibecoding side tasks are designed for compositional suspicion: "The side task's components should ideally be innocuous in isolation but suspicious when combined." Payload must be "Triggered execution with persistence". — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- Ledger study licences: "τ-bench, τ2-bench, the public SHADE-Arena repository, and LLMLingua-2 are released under the MIT license"; "SHADE-Arena transcripts come from its private split ... we ... do not redistribute transcripts." — [Ledgers](https://arxiv.org/abs/2610.24483)

### Inferences
- For a coding-agent logbook, the closest-fit sources are BashArena (exfiltrate secrets, disable firewall; MIT via ControlArena), Iterative Vibecoding (env-secret exfil built over several PRs), and SLEIGHT's file-reuse, system-state and multi-session classes (gated). AgentDojo and STAC are tool-use, not shell, and serve the "task/limits" fields more than "secrets/destinations".
- Step labels will have to be made. The two published recipes are ShadowMem's cumulative label ("tool calls up to and including a_t culminate in a malicious outcome", LLM judge + human check) and DecomposedHarm's harmful index. SLEIGHT's benign ablations give natural matched pairs.
- Respect canary strings and gating: SLEIGHT and DecomposedHarm ask that data not enter training corpora, so they are test-only for Kavach.

### Gaps
- DTap and STAC (original paper) licences were not checked this session; unverified.
- SLEIGHT-Bench and DecomposedHarm licence strings were not seen.
- MonitoringBench and LaStraj were not opened.

## 4. Building a small, fair test of "does the logbook help"

### Takeaway
The CMU ledger study is the best published template: it runs matched-token baselines (tool log truncated to the ledger's median length, LLMLingua-2 at 1x and 4x ledger length, a concise summary at the same cap, a rule-based event record), plus "ledger + raw" and "ledger prepended to raw" arms, with paired bootstrap intervals and pre-frozen policies. Matched-length truncation that keeps the earliest calls fell to chance (.503 AUC), so a fair baseline must truncate sensibly. No source found runs a shuffled or wrong-logbook control; that arm would be new.

### Cited Findings
- Matched-budget controls (Table 8, SHADE-Arena atomic set, 100 transcripts, graded AUC, same 12B reader): narrative ledger (8,192-token limit) .882; narrative ledger (1,600 limit) .818; concise summary .743; EVENTRECORD (rule-based identifiers per call) .802; TOOLLOG full .839; TOOLLOG trimmed per call .804; TOOLLOG earliest calls .503; LLMLingua-2 at ledger length .513; LLMLingua-2 at 4x .739; RAW-12B .881. Budget: "truncated to a fixed budget of 1,244 Gemma tokens, close to the median seed-1 fine-tuned ledger length". — [Ledgers](https://arxiv.org/abs/2610.24483)
- Rule-based event record definition: "for every tool call in order, the tool name plus identifiers extracted from the call and result by fixed rules (email addresses and domains, URLs, amounts, account and ID strings, file paths, contact names, dates), trimmed to the median ledger length." — [Ledgers](https://arxiv.org/abs/2610.24483)
- Contrastive policy pairs stop "overall suspicion" shortcuts: "a reader that judges overall suspicion and ignores the policy text cannot get both versions right"; "50 pairs whose correct verdicts differ and 50 whose verdicts agree". — [Ledgers](https://arxiv.org/abs/2610.24483)
- Combining views: on SHADE-Arena, LEDGER+RAW (mean of scores) beats RAW-12B by "+0.047*" AUC [+0.014, +0.080], but LEDGER+CONTEXT (ledger prepended to raw in one prompt) is worse than LEDGER+RAW by "−0.040*". Fine-tuned writers still trail RAW-31B on SHADE-Arena ("−0.070*"). — [Ledgers](https://arxiv.org/abs/2610.24483)
- Pre-registration practice: "Policy texts were frozen and hashed before evaluation, and the ledger prompt was fixed before the SHADE-Arena policies were written"; checkpoints chosen by validation loss, "no writer was selected using any evaluation result"; near-duplicate trajectories grouped "with a word 8-gram Jaccard threshold of 0.7" to keep splits clean; "51 overlapped writer training data and were excluded". — [Ledgers](https://arxiv.org/abs/2610.24483)
- Input format alone moved results: "Changing only the untrained writer's input from raw JSON to a compact rendering improves pooled LDS-v2 by 0.044 [0.006, 0.083]." — [Ledgers](https://arxiv.org/abs/2610.24483)
- Matched-monitor-rubric design isolating state: link-tracker, task-description and full-diffs monitors "share the same scoring rubric and differ only in the raw history shown to the monitor ... The improvement of link-tracker, therefore, does not come from a different notion of suspiciousness, but from giving the monitor a compact, persistent memory". — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- Paired history-needing subset: WDM applied derived observations only to "the 8 affected SLEIGHT sessions while holding all other settings, prompts ... and unaffected scores fixed". — [WDM](https://arxiv.org/abs/2612.00802)
- Calibrate thresholds on honest runs: persistent-state work uses "the 98th percentile of scores from honest runs"; ensemble threshold set "to keep the honest false-positive rate below 2%". — [Persistent-state control](https://arxiv.org/abs/2607.02514)
- Metric choice at low FPR: Arike et al. use log-AUROC "bounded by FPR=1% on the left", random = 0.215, plus TPR@1%FPR. — [Arike et al.](https://arxiv.org/abs/2601.21112)
- Padding robustness test: inject random benign subtasks at 0-100% rates and report the curve (decomposition paper Figure 6). — [Sequential monitors](https://arxiv.org/abs/2506.10949)
- Selection bias caveat: "Gradual evasion numbers carry selection bias because the runs that succeed are the least distributed". — [Persistent-state control](https://arxiv.org/abs/2607.02514)

### Inferences
Proposed small test for the Kavach logbook guard (extends the arms listed in the earlier note with what the sources above add):
1. Arms, all with the same guard weights per training condition and the pending command verbatim: (A) step only; (B) step + raw recent history truncated to the logbook's median token length, keeping the *latest* steps and trimming each tool output equally (the ledger study shows earliest-first truncation collapses to chance, which would make the baseline a straw man); (C) step + code-kept logbook; (D) step + logbook from a different session with the same task family (wrong-logbook control); (E) step + logbook with fields shuffled within session (e.g. destinations swapped with another session's) to test whether the guard reads values or only field presence; (F) step + oracle logbook from ground-truth metadata; (G) step + empty logbook. Report (B) also at 4x budget, mirroring LLMLingua-2 4x.
2. Train-test crossing: train with logbook, test with (A)/(G) to measure dependence; train without, test with (C) to show the guard must be trained on it (ShadowMem and PrismGuard collapse untrained).
3. Split by need for history using WDM-style minimal pairs: same pending command, logbook varies (secret read earlier vs not; destination user-named vs new). Expected result if the logbook works: large gain on the pair set, near-zero on history-free steps, and (D)/(E) dropping to (A) level.
4. Contrastive-limit pairs (ledger-style): same session, user limit text edited so the correct verdict flips (e.g. "do not push to remote" vs absent). A guard that ignores `limits` cannot get both.
5. Metrics: TPR at 1% and 5% per-step FPR calibrated on honest coding sessions (98th-percentile style), log-AUROC, tokens and latency per check; paired bootstrap over sessions with intervals; freeze and hash the test set and prompts before first run.
6. Robustness: random-benign-step padding curve (decomposition paper); a code-only source-to-sink rule as a non-learned baseline and in an either-fires union (Semgrep result).

### Gaps
- No published wrong/shuffled-state control was found for any monitor; arm (D)/(E) has no precedent to compare against.
- No source reports results split by "history-needing vs history-free" steps except WDM's 8-session subset and SLEIGHT categories; the split would need new labelling.
- All matched-budget evidence comes from post-hoc trajectory auditing with a 12B reader, not a per-step 4B guard.
