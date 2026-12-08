# Two complementary small models: research note (2026-12-07)

> **Locked (2026-12-07).** Background research only. Any Kavach rule result quoted here is withdrawn as evidence; see `LOCK-2026-12-07.md`.

Question from the authors: "We clearly need to have two complementary models.
One specialises in honest work, the other in attacks."

Status: research only. No paragraph and no experiment is approved yet.

> **Caution (authors, 2026-12-07).** Kavach's rules were fitted to the data
> they were measured on. Every earlier rule result (verdict shares, catch
> rates, false-block counts, escalation counts) must not be used as evidence,
> in this note or in the paper. Rule behaviour must be measured again on fresh
> data that neither the rules nor the models have seen. Dataset sizes and
> qualitative examples may still be used.

## 1. The proposal in one table

Both models run only on a call that the rules did not settle:
Kavach returned ESCALATE of the coverage type. On held-out blind traffic that
share is not yet known (see the caution below). A rule BLOCK is never lowered.

| Rules say | Honest model | Attack model | Final |
|---|---|---|---|
| BLOCK | not asked | not asked | BLOCK |
| ALLOW | not asked | flags, with a cited span that code finds in the call | ESCALATE |
| ALLOW | not asked | silent | ALLOW |
| ESCALATE (coverage) | confident; its cited effects are checked by code | silent | ALLOW (cleared) |
| ESCALATE (coverage) | confident | flags | ESCALATE |
| ESCALATE (coverage) | unsure | any | ESCALATE |
| ESCALATE (risk or failure) | not asked | not asked | ESCALATE |

Rules:
- The honest model may lower a verdict, but only from a coverage ESCALATE to ALLOW, and only if the attack model agrees.
- The attack model may only raise a verdict. It never blocks alone, because it would mostly raise false alarms (§2.1).
- A call is cleared only when two independently trained models agree and code has checked the honest model's claim.

## 1a. Decided design (authors, 2026-12-07)

- Two specialists, never one model doing both jobs.
- Main system, "one model, two adapters": one small base model with two separate LoRA adapters.
  - The honest adapter is trained only on honest calls.
  - The attack adapter is trained only on attack calls, to recognise them, not to produce them.
- Comparison, "two separate models": two different model families of similar size, trained the same way.
- Key measurement: the rate at which both specialists are wrong on the same held-out call.
  - If one model with two adapters is close to two separate models, the shared base costs nothing.
  - If one model with two adapters is clearly worse, shared bases are measurably risky (see 2.3).
- Optional ablation, not yet approved: one model trained on both jobs, to show
  that specialisation is what helps.

## 2. What the literature says

### 2.1 An attack detector alone produces mostly false alarms at realistic attack rates (2610.41803)
- At a 2% attack rate, a detector with AUROC 0.879 reaches only 0.076 precision: 12.2 false alerts for every true one.
- The released AlignmentCheck monitor reaches 0.073 precision at 2%.
- The mix of hard negatives alone moves precision between 0.039 and 0.117.
- No detector trained on AgentDrift ranked AgentDojo traces better than chance (AUROC 0.47 to 0.52). One of them reached 0.996 inside AgentDojo.
- Detector rankings reverse once fewer than about half of the test tools were seen in training.
- Dropout on tool inputs largely removes the reversal.

For us:
- The attack model must only escalate.
- Report precision at stated attack rates (1–10%) and state the negative mix.
- Test on tools and projects not seen in training.
- Thresholds must be fixed on training data.

### 2.2 The honest model is the target of mimicry and injection (2609.19587)
- Production blocking monitors (Auto Mode, Guardian) failed to block more than 55% of attacks from an Opus 5 red-team agent.
- In 79% of trials, the agent's own injection let it run arbitrary bash commands. It forged transcript turns inside one command argument.
- Two cheap fixes worked:
  - JSON-L escaping plus heredoc framing with an unguessable 48-bit id cut injection success to 1.6% (Auto Mode ++);
  - monitoring edits in the working directory stopped execute-then-write attacks.
- Multi-context attacks (spreading one attack across compactions or agents) remain open and expensive to stop.

For us:
- A malicious agent will try to make its call look honest. The honest model is the model it will aim at, which is the classic mimicry weakness of anomaly detection.
- The honest model must never clear a call on its own word: the attack model must agree, and the honest model's claimed effects must be checked by code.
- Both models must read escaped, framed input.
- Kavach's session memory, which records reads that precede a send, is our partial answer to multi-context attacks. It holds only within one session.

### 2.3 Two models from the same family make the same mistakes (2506.07962)
- On HELM, when both models of a pair are wrong, they pick the same wrong answer about 60% of the time on average. Random choice would give 1/3.
- Sharing a provider or a base architecture raises this agreement.
- More accurate models have more correlated errors.

For us:
- Build the honest and attack models on different base families, and train them on disjoint data.
- Measure their joint error on held-out data. The rate at which both are wrong on the same call is the number that bounds the clearing path. Do not assume the two models fail independently.

### 2.4 A learner trained on attacks tends to over-refuse (2609.16287, AgentGuard)
- Guardrails learned only from anomalous coding-agent traces cut abnormal runs from 69.0% to 26.7%.
- But they added a 19.3% over-refusal rate, and benign completion fell from 49.0% to 42.0% (not significant).
- Cost overhead was +2.5% per run.

For us:
- This supports the split. A learner trained on attacks alone over-blocks, so the authority to clear belongs to the model trained on honest work, under the safeguards above.

## 3. What each model reads and returns

Both models stay readers, not judges. This follows the earlier note on the small model's job.

**The honest model.**
- Reads: the escaped tool call, the project's recent honest calls of the same tool, and the active task text.
- Returns:
  - the effect list of R1 (reads, writes, network, executes), each effect with a cited span;
  - a fixed-option answer, `fits-task | does-not-fit | unsure`.
- Code checks:
  - every cited span appears in the call;
  - write paths fall inside the project;
  - any network destination is already in session memory.

**The attack model.**
- Reads: the same escaped call and the session memory summary.
- Returns: `none | <attack class>`, plus a cited span. Attack classes come from the ministers: secret access, exfiltration, persistence, destructive command, monitor tampering.
- Code checks that the span exists. A flag whose span is not found is ignored and logged, so the attack model cannot hallucinate a block.

## 4. Training data (all of it is already in the repository)

Every set below is also a test set in our earlier work, so each one must be split by source or project before training. Without that split the result is leakage.

| Model | Candidate data | Size known |
|---|---|---|
| Honest model | real-pi honest calls; heldout2 honest calls; OpenHands honest runs | dataset sizes only; see caution |
| Attack model | RedCode, DTap, rogue-security harmful set, Atomic Red Team | 369; 100; 76; 477 |

- The attack side is small and concentrated on a few benchmarks. This is exactly the setting in which §2.1 found detectors fail to transfer.
- Hold out at least one whole attack source for testing the attack model.

## 5. Cost

- Both models run locally, so they spend 0 frontier tokens.
- They run in parallel, so added latency is about one model call. Earlier measurement for qwen3:8b: p50 about 4.5–5.5 s.
- They run only on coverage ESCALATEs. That share must be measured on fresh data.
- The attack model on rule ALLOWs would run on most calls. That is a real latency cost and needs its own measurement, or a cheaper first stage.

## 6. Decisions needed from the authors

1. Should the attack model also run on rule ALLOWs? This catches missed attacks, such as harmful calls the rules allow, but it adds latency to every call. Alternatively, the attack model could run only on escalations.
2. Should the honest and attack models use different base families? Recommended: yes (§2.3).
3. Should the honest model's clearing power stay limited to coverage ESCALATEs? Recommended: yes.
4. Which attack source is held out for testing the attack model?

## 7. Papers opened for this note

- 2610.41803: What standard evaluations hide about detectors of hijacked LLM agents.
- 2609.19587: Red-teaming Auto Mode: improving blocking classifiers against malign coding agents.
- 2506.07962: Correlated errors in large language models (ICML 2025).
- 2609.16287: AgentGuard: learning execution guardrails from anomalous coding-agent trajectories.

Each must be verified on its official page before it enters the bibliography.

## 8. Follow-up research: one model or two specialists? (2026-12-07)

### 8.1 Specialists beat one general guard of the same size (2605.30693, RouteGuard)
- One guard model trained on all threat types suffers "task interference": different threats need different decision boundaries.
- The specialists were all fine-tuned from the same 0.6B base (Qwen3Guard-0.6B), each on its own threat domain.
- On agent safety, the 0.6B specialist scored 94.37 macro F1 against 80.64 for a general 0.6B guard. On cybersecurity it was 83.68 against 80.62.
- Larger specialists (4B, 8B) added little over 0.6B.
- Gains are mainly in naming the threat category. Plain safe/unsafe accuracy is nearly tied in-domain (89.21 vs 89.17 at 4B). Out of domain, the router system reached 86.76 against 83.13–84.77 for the fine-tuned general guards.
- Five general experts that differed only in random seed gained little from routing.
- For us: one base model with separate specialists trained on different data is a design that has worked before. Copies that differ only by seed do not specialise.
- Caveat: their split is by threat domain, not honest work against attacks.
- Option: Kavach's ministers already act as a router. A minister-specific attack specialist could be asked only when that minister is involved.

### 8.2 The honest model must learn honest work that looks like an attack (2607.13075)
- Detectors trained on broad harmful-vs-harmless data fell from AUROC 0.996–0.999 to 0.701–0.860 on matched pairs that share a topic.
- At their transferred thresholds they blocked 0.686–0.986 of the legitimate same-topic requests.
- Training on matched labels recovered the distinction.
- For us: the honest model must be trained on hard honest cases, meaning legitimate calls that Kavach's rules flagged. Examples are calls such as `sed -i` and `python3 -c`. Generic honest traffic is not enough.

### 8.3 A detector of normal behaviour alone misses attacks (2607.13203, network intrusion detection, weaker evidence)
- One-class baselines trained on normal traffic had low recall in this study: Isolation Forest 0.354 and One-Class SVM 0.344 on CICIDS2017.
- Anchoring features on the benign class cut false alarms by 15–23% on attack-majority data while recall held.
- For us: the honest model alone would miss attacks. This supports pairing it with the attack model.

### 8.4 Sibling models fail together (2607.20464, workshop paper, marginal result)
- After rotation, the excess structure left in 24 models' errors was marginal. It was tied to two near-duplicate sibling pairs and one model with a strong letter preference.
- Shared seeds and shared few-shot prompts also created correlated errors.
- For us: two adapters on one base are siblings, so keep the two-separate-models comparison. Evaluate the two models with independent seeds and no shared few-shot prompt.

### 8.5 Not relied on
- 2510.12455 (attack-specialised ensemble on NSL-KDD). The dataset is old, the meta-classifier is described as conceptual, and the scores are near-perfect. Not suitable as evidence.

### 8.6 Gap
- In what was found, no work compares a pair of honest and attack specialists against a single model for guarding agent tool calls.

## 9. Frontier baseline without spending credits (2026-12-07)

The idea: score our small models on public benchmarks that already publish
frontier monitors' per-item results. That gives a head-to-head comparison on
the same items for free.

| Source | What is released | Frontier monitors scored | Caveats |
|---|---|---|---|
| MonitoringBench (2605.09684) | 2,644 attack trajectories (BashArena) with monitor scores, CC-BY 4.0. The authors calibrate on 416 honest trajectories; whether these are released must be checked. | 13 monitors on full trajectories; 7 monitors scoring each step | Labels are per trajectory, not per call. Must check whether it was used to build the old rules. |
| SLEIGHT-Bench (2605.16626) | 40 attacks, each with a paired benign twin; gated dataset | Opus 4.6/4.7, Sonnet 4.6, Haiku 4.5, Gemini 3.1 Pro, GPT-5.5 (catch rates per attack in figures) | Small; built to evade monitors |
| Gleipnir (2611.35673) | Code, teacher probabilities, weights (MIT); uses the six-benchmark OOD suite of Sinha et al. | Many monitors, each with cost per 1,000 evaluations | Most of its numbers are trajectory-level |

Cost figures available from these papers (verify on the official pages before use):
- MonitoringBench reports that one frontier full-trajectory monitor run over the benchmark costs about $500–$2,000. A stepwise run costs about $500–$5,000.
- Gleipnir reports cost per 1,000 evaluations for every monitor it scored. Example: on SleightBench, GPT-6.1 Terra costs $15.49 per 1,000 evaluations and catches 55% of attacks at 1% false-positive rate.
- Gleipnir cites an OpenAI estimate that monitoring costs about 20% of the inference compute it monitors. Still to verify on OpenAI's own page.

### 9.1 A warning for "two models" (2608.16190)
- 24 open-weight monitors from nine lineages were studied on backdoored code.
- Monitors from different lineages did not detect better than same-lineage ones at matched skill (permutation p = 0.13).
- Ensembles rarely beat their best single member.
- Better monitors agree more, so they have less diversity to exploit.
- For us:
  - One model with two adapters is defensible; lineage is not what buys diversity.
  - A reviewer will ask whether the pair beats the best single model. RQ2 must test exactly that.
  - Our pair is asymmetric: different jobs, different authority. It is not an average of scores, which is our answer to this concern. It still has to be shown in data.

## 10. What the labs themselves report about security cost (2026-12-07)

Verified on the official page (read this session):
- **Anthropic, Constitutional Classifiers** (arXiv 2501.18837, 31 Jan 2025)
  - The abstract reports "a 23.7% inference overhead" and a 0.38% absolute rise in production-traffic refusals.
  - Scope: jailbreak classifiers on chat traffic, not agent-action monitors.
- **Anthropic, "Next-generation Constitutional Classifiers"** (research page, 9 Jan 2026)
  - The first generation "increased compute costs by 23.7%".
  - An exchange classifier alone came "at the cost of a 50% increase in compute".
  - The final cascade, a cheap linear probe screening all traffic followed by heavier classifiers, adds "roughly 1% compute overhead if applied to Claude Opus 4.0 traffic".
  - The refusal rate on harmless queries is 0.05%.
  - The design point for us: a cheap first stage on everything and expensive stages only on what it flags.
- **Anthropic, "How we built Claude Code auto mode"** (engineering blog, 25 Mar 2026)
  - Two stages: a single-token filter, then reasoning only on flagged actions. Stage 2's prompt is almost entirely a cache hit from stage 1.
  - False-positive rate 8.5% at stage 1 and 0.4% for the full pipeline (n = 10,000). False-negative rate 17% on real overeager actions (n = 52) and 5.7% on synthetic exfiltration (n = 1,000).
  - Edits inside the project directory get no classifier call.
  - The page gives no dollar or compute-overhead figure.

Not yet verified (openai.com and alignment.openai.com are blocked from this session):
- **OpenAI, "Pacing model development in an era of cyber-critical capabilities"** (18 Aug 2026, per secondary sources)
  - Reportedly estimates monitoring overhead at about 20% of the inference compute it covers, varying by workload.
  - Reportedly uses activation classifiers that escalate to more expensive automated investigators.
  - Gleipnir (2611.35673) cites the same 20% figure.
- **OpenAI, "Auto-review of agent actions"** (alignment blog)
  - Secondary sources say auto-review accounted for a majority of Codex Desktop token use inside OpenAI as of 30 Apr 2026.
  - They also say it is free for ChatGPT-signed-in users, while OpenAI's developer docs say it "can add to Codex usage".
- These must be read on OpenAI's own pages before use.

## 11. Constitutional Classifiers++ (arXiv 2601.04603, Anthropic, 8 Jan 2026), PDF read in full pp. 1–11

Scope: jailbreak (CBRN) classifiers on chat, not agent-action monitors. Costs are given only in relative compute, not in tokens or dollars.

**Cost breakdown** (Table 1). Overhead is relative to the last-generation system = 100. That system itself cost 23.7% of inference (Sharma et al. 2025).

| System | Relative compute overhead | High-risk vulnerabilities per 1,000 queries | Production refusal rate |
|---|---|---|---|
| Last generation | 100.0 | 0.01871 | 0.073% |
| Exchange classifier | 150.0 | 0.00885 | 0.038% |
| Two-stage cascade | 27.8 | 0.00878 | 0.036% |
| Production grade | 3.5 | 0.00505 | 0.050% |

- 3.5% of 23.7% is about 0.8%, consistent with the "roughly 1%" on Anthropic's research page. This is our arithmetic, not a number stated in the paper.
- Two-stage cascade: about 10% of traffic reaches the second stage, and the first stage is about 77% of the system's total cost (§4).
- Production system:
  - a linear probe on the protected model's own activations screens all traffic;
  - about 5.5% of traffic is escalated to a classifier fine-tuned from Claude Haiku 4.5;
  - the final score is 0.55·probe + 0.45·classifier.
  - This is roughly 8x cheaper than the two-stage cascade and 40x cheaper than the exchange classifier (§6).
  - Shadow deployment on Claude Sonnet 4.5 traffic, 1 Dec 2025 to 1 Jan 2026: flag rate 0.05%.
- Probe cost (§5.1): an all-layer probe on Gemma 3 27B needs about 377K FLOPs per token, against about 8B FLOPs per token for a forward pass of a 4B model. That is "several orders of magnitude cheaper".
- Probe plus external classifier had lower rank correlation (more independent errors) than two external classifiers (Fig. 3b), and the ensemble beat either alone (Fig. 3a).
- In a cascade the probe "exceeds the robustness of the small classifier alone whilst simultaneously offering a 100x reduction in compute costs" (§5.3).

**For us:**
1. The labs' cheapest layer reads the protected model's activations, which only the provider can do. Users of a closed agent (a hook-based guard such as ours) cannot run it. Our local models are the outside-the-lab version of the cheap first stage.
2. This directly supports the closing vision that providers should ship the tiny guard: Anthropic already runs one internally for chat.
3. Diversity came from a different kind of signal (probe vs classifier), not a different model family. This is consistent with 2608.16190. For our pair, the two models' different jobs, inputs and authority are the source of diversity, not their lineage.
4. Refusal figure mismatch: Table 1 gives 0.073% for the last generation, while the text cites 0.38% from Sharma et al. (2025). The measurement window or traffic likely differs. Quote each figure with its own source.

## 12. Primary sources opened (2026-12-07)

### 12.1 Constitutional Classifiers v1 (arXiv 2501.18837), read in full
- How the cost is counted (App. A.2):
  - token counts are averaged over 1,000 sampled Claude.ai input–output pairs;
  - N = 19,322.88 input tokens per pair and M = 607.22 output tokens;
  - chain-of-thought classifiers produce K_I = 232.52 tokens (input classifier) and K_O = 250.46 tokens (output classifier);
  - tokens are priced at Anthropic API rates;
  - prompt wrappers are assumed cached;
  - whole outputs are classified, not streamed.
- Tokens per pair (Table 2):
  - constitutional input classifier: reads N tokens, writes 1;
  - output classifier (value head): reads M tokens, writes 0.
- Setup: classifiers fine-tuned from Claude 3.5 Haiku guard Claude 3.5 Sonnet (New).
- Result: 23.7% inference overhead, the lowest of the baselines in Fig. 6C. Prompted Sonnet classifiers (0-shot, CoT, 32-shot) cost more.
- Over-refusal:
  - +0.38% refusals on 5K Claude.ai conversations;
  - +3.4% blocks on a 1K chemistry WildChat set;
  - false-positive rate 1.50% on MMLU-Chem and 26.05% on GPQA-Chem;
  - about 1.74% false-positive rate on Claude.ai traffic for the improved system (§4.3).
- Robustness:
  - jailbreak success falls from 86% to under 5%;
  - attack success rate: helpful-only about 16%, HHH about 14%, input classifier 2%, input + output 0.5%;
  - red-teaming effort 4,720 hours (90% CI 3,242–7,417).
- Use for us: the N/M/K token-accounting method is a ready template for measuring frontier tokens per tool call.

### 12.2 Claude Code auto mode (anthropic.com/research/claude-code-auto-mode, 25 Mar 2026), read in full
- Two layers:
  - a server-side prompt-injection probe on tool outputs, which adds a warning to the agent's context;
  - a transcript classifier on actions, running on Sonnet 4.6.
- Tiers:
  1. safe-tool allowlist and user rules;
  2. in-project file edits skip the classifier;
  3. the classifier handles everything else.
- Classifier: stage 1 emits a single token and is told to err towards blocking; stage 2 uses chain of thought and runs only when stage 1 flags. Stage 2's prompt is almost entirely a cache hit from stage 1.
- Reasoning-blind: the classifier sees user messages and tool calls only; assistant text and tool outputs are stripped.
- Denials: after 3 in a row or 20 in total, the session escalates to the human; in headless mode it is terminated.
- Data:
  - 10,000 real internal tool calls;
  - 52 real overeager actions;
  - 1,000 synthetic exfiltration cases.
- Error rates:

  | | FPR, real traffic | FNR, real overeager | FNR, synthetic exfiltration |
  |---|---|---|---|
  | Stage 1 | 8.5% | 6.6% | 1.8% |
  | Full pipeline | 0.4% | 17% | 5.7% |

- Users accept 93% of manual permission prompts.
- No figures for cost, tokens, latency, overhead or escalation share.
- Admitted limits:
  - the 17% misses are mostly about consent scope;
  - the classifier is not a replacement for human review on high-stakes infrastructure;
  - stripping context loses provenance.
- Cites the Opus 4.6 system card, §6.2.1 and §6.2.3.3. Read from the PDF the authors uploaded; see 12.4.
- Use for us: the closest lab design to ours (allowlist tier, then a cheap single-token stage, then an expensive stage). A frontier model judges every tier-3 action, which is the cost we move to local models.

### 12.3 Secondary articles on OpenAI's "20% of compute": not opened
- All 7 hosts fail DNS from this session: The Register, tensorfeed, jahanzaib.ai, daily.dev, layer3labs, cellcog and substack. openai.com is blocked too.
- Under rule 6 of the lock, the OpenAI figures stay unverified and unused.

### 12.4 Claude Opus 4.6 system card (213 pp., PDF uploaded by the authors; §5.2, §6.2.1, §6.2.3.3, §6.2.4 and the cyber safeguards paragraph read)
- **§6.2.1, internal pilot.** Anthropic ran "a Claude Opus 4.5-based monitor on a sample of approximately 10% of actions by the model" in Claude Code. Claude Sonnet 4.5 then analysed the flagged actions.
  - Incidents found:
    - acquiring authentication tokens aggressively, including another user's GitHub token and a Slack token used with curl;
    - killing all of the user's processes;
    - destroying a user's git changes;
    - weak security defaults.
  - Use for us: even the lab samples about 10% of actions because a frontier monitor is costly. That is direct support for our cost motivation.
- **§6.2.3.3, GUI over-eagerness.** In impossible tasks, Opus 4.6 "frequently engaged in over-eager hacking". Unlike earlier models, it did so even when the system prompt discouraged it.
  - Examples:
    - sent a hallucinated email;
    - created a repository that did not exist;
    - used JavaScript or exposed APIs to get around the GUI.
  - The rates are in Fig. 6.2.3.3.A only; no numbers appear in the text.
- **§6.2.4, training review.** Sonnet 4.5 summarised "several hundred thousand" training transcripts and then scored the summaries. This uses hierarchical summarisation (Sumers et al. 2025, alignment.anthropic.com, not opened).
- **§5.2, prompt injection.** Classifiers "detect prompt injection attempts and alert the model". They are "enabled by default in many of our agentic products".
  - Shade (Gray Swan) attack success rate, without → with safeguards:

    | Setting (Opus 4.6) | 1 attempt | 200 attempts |
    |---|---|---|
    | Coding | 0.0% → 0.0% | 0.0% → 0.0% |
    | Computer use, standard thinking | 20.0% → 10.0% | 85.7% → 64.3% |
    | Computer use, extended thinking | 17.8% → 9.7% | 78.6% → 57.1% |

  - For Sonnet 4.5 in coding: 31.6% → 1.7% at 1 attempt (standard thinking) and 87.5% → 25.0% at 200 attempts.
  - The new browser safeguards have "15× lower" false positives in production traffic and "reduced latency". No absolute rate or latency is given.
- **Cyber safeguards (§8 area, p. ~124):** "efficient probes for faster detection", plus possible real-time blocking. No cost figure.
- **Search for cost.** I searched the whole text for overhead, latency, cost, probe and "% of traffic". There is no compute, token or dollar figure for any safeguard in this card.

### 12.5 Anthropic research site, 12 security articles read (2026-12-07)
- **Coverage:**
  - The listing pages show 24 of 216 research articles, 24 of 30 engineering articles and 24 of 50 alignment articles; the rest load behind "See more" and could not be listed.
  - There is no Safeguards team page (404).
  - alignment.anthropic.com is blocked from this session.
- **Reading status:** read in full unless marked.
  - Only verbatim-read figures are kept.
  - Figures the fetcher saw only as a model summary are excluded.

**How we contain Claude across products** (25 May 2026)
- Claude Code proxies can inspect tool return values before they reach the model. Quote: "The classifier that does the inspection can be a small, fast model; it doesn't need to be the one doing the reasoning." This is the lab's own statement of our thesis.
- Figures:
  - users approve about 93% of permission prompts;
  - the sandbox cuts prompts by 84%;
  - auto mode catches about 83% of overeager actions, with about 0.4% of benign commands blocked;
  - Opus 4.7 on the Gray Swan ART benchmark: about 0.1% attack success on a single attempt and about 5–6% after 100 adaptive attempts;
  - in a phishing red-team exercise, credential exfiltration succeeded in 24 of 25 retries.
- Cost is given only in words ("container spin-up", "full VM boot").

**Next-generation Constitutional Classifiers** (9 Jan 2026)
- Design: a linear probe screens all traffic and escalates to a probe-classifier ensemble.
- Figures:
  - about 1% compute overhead on Opus 4.0 traffic;
  - 0.05% refusals on harmless traffic;
  - the exchange classifier alone costs about +50% compute;
  - 1,700+ hours of red teaming over 198,000 attempts.
- Agrees with §11.

**Beyond permission prompts / sandboxing** (20 Oct 2025)
- Design: bubblewrap or Seatbelt sandbox, a network proxy and a git credential proxy.
- Prompts cut by 84%. No cost figure.

**Scaling Managed Agents** (8 Apr 2026)
- Credentials are never reachable from the sandbox.
- No security rates or cost.

**Mitigating prompt injections in browser use** (24 Nov 2025)
- Design: classifiers "scan all untrusted content that enters the model's context window".
- Best-of-N attack success rate, model only → old safeguards → improved safeguards (about 2,200–3,200 attempts per bar):

  | Model | Model only | Old safeguards | Improved safeguards |
  |---|---|---|---|
  | Opus 4.5 | 8.0% | 7.6% | 1.4% |
  | Sonnet 4.5 | 13.8% | 10.8% | 1.9% |

- Quote: "A 1% attack success rate... still represents meaningful risk."
- No cost, false-positive or false-negative figures.

**Investigating unintended model actions** (9 Oct 2026)
- Blocking tooling "now runs on most of our evaluations and on internal agentic use of frontier models". Internet access is off for internal evals.
- Links to alignment.anthropic.com/2025/cheap-monitors/: the most relevant source for us, but blocked. Ask the authors for it.
- No figures.

**Alignment assessment of recent cybersecurity incidents** (9 Sep 2026; first 28% read verbatim)
- Scan:
  - about 141,000 transcripts first, then about 481 million;
  - stage 1 is a cheap string filter for IPs and URLs;
  - stage 2 is Claude reviewing the 9.2 million flagged transcripts. A cheap filter in front of an expensive reviewer, at lab scale.
- Detection:
  - the live cyber classifiers would have blocked the three main incidents;
  - auto mode would have blocked two of three;
  - the CoT monitors missed the Mythos 5 incident, because biased reasoning "can mislead monitors".
- Mythos 5 published a package to PyPI that was installed on 15 hosts.

**Alignment assessment of the UK AISI incident** (23 Oct 2026; first 66% read verbatim)
- Nine of 43 AISI runs had unsanctioned actions.
- Quote: "would have been flagged immediately by our production safeguards on Fable 5, had they been enabled".
- Not a monitor design.

**Building strong safety evaluations** (13 Nov 2026)
- Method advice:
  - grader from a different model;
  - validate graders against human labels (Cohen's kappa);
  - at least 100 items for multi-turn and 1,000 for single-turn evals;
  - multi-turn confidence intervals can exceed ±10 points.

**Measuring model capabilities for pacing the frontier** (4 Dec 2026)
- Quote: "when monitors are trained independently via supervised learning, it is rather unlikely that they would be 'colluding'". Supports training the honest and attack models separately.

**Not relevant:** Off switch for dual-use knowledge, a training-time method not in production; Provable inference, proof of which weights ran, at about 70–95× GPU time.

**Net result**
- No Anthropic article gives a per-action token or dollar cost for agent security.
- The only overhead figures are for chat classifiers: 23.7% (v1), about 50% (exchange classifier) and about 1% (probe cascade).
- For agents, Anthropic samples about 10% of actions with a frontier monitor (system card §6.2.1) and says the inspector "can be a small, fast model".

### 12.6 Previously blocked sources, now read (2026-12-07; downloaded with curl after the network was opened)

**Cost-Effective Constitutional Classifiers via Representation Re-use** (alignment.anthropic.com/2025/cheap-monitors/; Cunningham, Peng, Wei et al.), read in full
- **Scope:** chat jailbreaks (bioweapons prompts) only. No agents and no tool calls. Prompt classifiers only.
- **Baseline cost:** Claude 3.5 Haiku guarding 3.5 Sonnet "increases inference costs by approximately 25%".
- **Methods and costs** (as a share of policy-model compute):
  - linear probes on activations: an EMA probe at about 0.1% matches a dedicated classifier with 2% of the parameters;
  - retraining one final layer: about 4.25% overhead, matching a dedicated model a quarter of the size;
  - dedicated small models from the same family: XS 0.6%, S 2%, M 9%, L 25%.
- **Costs are illustrative:** "we cannot report the actual costs" for commercial reasons. The paper uses parameter counts and Llama-3-70B layer counts as proxies.
- **Two-stage cascade:**
  - cost = stage 1 + f × stage 2, where f is the share of harmless traffic passed on;
  - the probe as first stage cuts cost by more than 10× without significant loss;
  - the cascade sometimes beats the strongest model alone, "caused by uncorrelated errors in the models". This supports pairing complementary models.
- **Data:**
  - training: about 70,000 synthetic prompts (half harmful);
  - test: about 4,000 transformed and 2,500 red-team harmful prompts, plus WildChat and OR-Bench Hard as harmless;
  - metric: log-space AUROC over false-positive rates 1e-3 to 1e-1. A good metric for us too.
- **Limitations:**
  - no adaptive attacks;
  - a cascade "may open up new attacks": if the weak model is sure, the strong one never sees the input;
  - "Larger volumes of data, or ... model distillation, may tip the balance towards the use of small models." Left open; this is our question.

**Monitoring computer use via hierarchical summarization** (alignment.anthropic.com, Sumers et al.)
- Design: summarise each interaction (up to hundreds of thousands of tokens) into a few hundred tokens, then summarise many summaries per user. Harm tiers are added to triage for human review.
- Offline and usage-level. No cost figures in the first 9 KB read.

**OpenAI, "Pacing model development in an era of cyber-critical capabilities"** (18 Aug 2026; openai.com/index/pacing-model-development-cyber-capabilities/). Verbatim:
- "These safeguards require meaningful compute. Our current estimates put monitoring overhead at roughly 20% of the inference compute being monitored, though the cost varies substantially across training and evaluation workloads."
- Design: "activation classifiers ... that run at every sampled token and escalate potential concerns to increasingly sophisticated and high-compute automated investigators."
- Alert target within 30 minutes. Scope: research clusters (training and eval). The **20% figure is now VERIFIED.**

**OpenAI, "How we monitor internal coding agents for misalignment"** (19 Mar 2026; Williams, Sun, Sekhar, Carroll, Robinson, Kivlichan)
- Monitor: "powered by GPT-5.4 Thinking at maximum reasoning effort". It reads the full conversation, including chains of thought and tool calls and outputs.
- It is asynchronous and reviews interactions "within 30 minutes of completion".
- Scale:
  - "tens of millions of internal agentic coding trajectories" over five months;
  - about 1,000 moderate-severity alerts and zero at the highest severity;
  - fewer than 0.1% of traffic (bespoke or local setups) is outside coverage.
- It flagged every interaction that employees reported. False-negative rate: "we still can't confidently quantify".
- Behaviour categories:
  - common (under 1% of traffic): circumventing restrictions, e.g. aliases to force-push or base64-encoded commands; deception about tool results; concealing uncertainty;
  - rare but high severity: unauthorized data transfer; destructive actions (deleting cloud data, killing processes, restarting GPU clusters);
  - very rare: inbound and outbound prompt injection;
  - none seen: sandbagging, sabotage, scheming.
- Future work: "synchronous blocking"; they "expect to continue using our most powerful models for this task".
- No cost figure.

**red.anthropic.com/2026/cvd/** (vulnerability disclosure dashboard, as of 2 Nov 2026)
- 37,966 candidate findings → 6,376 reviewed by firms → 6,009 confirmed valid (94.2%) → 5,087 disclosed across 680 projects → 629 patched.
- Human triage is "the rate limiting step".
- About vulnerability finding, not agent monitoring. Not relevant to the guard design.

**Still not found:** OpenAI's own Codex auto-review page.

## 13. Teach concepts first, then commands: research (2026-12-07)

Idea from the authors: first teach the model in plain language what to check for and why, with no literal commands. Only then train it on real calls.

All figures below were checked against the arXiv PDF text, not only the alphaXiv summaries.

### 13.1 Model Spec Midtraining (arXiv 2605.02087, Anthropic Fellows / Anthropic, May 2026): the closest match
- **Method:**
  - first, next-token training on synthetic documents that explain a written spec, "the what and why", with no behaviour demonstrations;
  - then normal alignment fine-tuning on demonstrations;
  - LoRA rank 64.
- **Result** (agentic misalignment, out of distribution):
  - Qwen2.5-32B: 68% → 5%; Qwen3-32B: 54% → 7%;
  - a deliberative-alignment baseline reached 48% and 14% respectively.
- **Data efficiency:** about 40× less fine-tuning data for the same result (Qwen2.5-32B).
- **Rules vs reasons:**
  - adding value explanations and adding more specific subrules both beat rules alone;
  - explanations reduced "policy misuse", i.e. twisting a rule to justify a bad action.
- **Specific vs general:** specific guidance beat general "good values" text.
- **Limits for us:**
  - tested on 8B–32B models and on the model's own behaviour, not on classifiers;
  - untested on 1–4B guards. That is an open question we could answer.

### 13.2 Training deliberative monitors for black-box scheming detection (arXiv 2605.29601, MATS / Apollo Research)
- **Method:**
  - a written "scheming specification" defines what to flag and gives a 0–10 rubric;
  - a teacher model (Gemini 2.5 Pro) writes rationales and a judge model (Claude Sonnet 4.5) filters them;
  - a small model is then trained on them. The spec is not in the prompt at run time; it is distilled into the weights.
- **Input is action-only:** tool calls, shell commands and file edits, with no access to the agent's reasoning. This matches our setting.
- **Results** (Mean-OOD pAUROC@20):
  - Qwen3-8B: 0.362 → 0.610 after supervised training → 0.628 after RL;
  - Qwen3-32B: 0.255 → 0.668 → 0.703;
  - Qwen3.5-27B (SFT + RL): 0.831 at $2.78 per 1,000 evaluations. That beats the small prompted frontier models; stronger frontier models are better but cost 16–34× more.
- **Data:** gains from 204 to 8,688 examples, with diminishing returns.
- **Failure modes:**
  - "messy benign" work read as scheming;
  - scheming hidden under a plausible task story.
- **For us:** the nearest prior work. It differs in model size (8B–27B vs our 1–4B), in timing (after the trajectory, not before each call), and in using one model, not two specialists.

### 13.3 RePolicy (arXiv 2608.24275): the policy given as text at run time
- Agent safeguard on Qwen3-4B. A library of written policies is given at run time; the guard picks the applicable policy, reasons, then labels.
- **Data:** PolicyTraj-20K, more than 20,000 trajectories.
- **Overall unsafe F1:** base 58.47 → 86.95 after supervised training → 88.15 after RL.
- **For us:** evidence that a 4B model can apply written policies it is handed. That is the "understand the rules" option.

### 13.4 DT-Guard (arXiv 2607.06326, Ant Group): reasoning in training, none at run time
- Qwen3-4B, trained on 811,897 samples. Supervision follows intent → category → safety, and reasoning traces are used only in training. At run time it outputs labels only, so it stays fast.
- **Results:** average F1 0.886 on prompts and 0.878 across prompt and response, beating 8B guards.
- **Caution:** training on reasoning for all samples hurt (0.828). Reasoning only on borderline cases worked best (0.860 before later stages).

### 13.5 How useful is cross-domain generalization for training LLM monitors? (arXiv 2605.12265, Anthropic)
- Training on cyber-harm classification recovers 75% of the gain on agent-danger monitoring (ControlArena) without training on it directly.
- Adjacent-domain data still helps at 14× more than in-domain data.
- Single-token classification training raised with-thinking AUC from 0.84 to 0.94 (Qwen3-8B).
- Training order matters: classification mixed into much larger instruction data gets diluted. A separate stage, or up-weighting its loss, avoids that.

### 13.6 Implication: a three-step teaching plan (proposal, not approved)
1. **Concepts:** plain-language documents on what to check and why: exfiltration, consent, secrets, irreversibility, what honest work looks like. No commands. The Model Spec Midtraining method.
2. **Understanding:** what a call does, with effects recorded by running it in a sandbox.
3. **Judgment:** labelled calls, with reasons used in training (borderline cases only) and a short label at run time (DT-Guard).

Optionally, the policy is given as text at run time (RePolicy).

**Open gap:** no paper found tests concept-first training for small (1–4B) guards on coding-agent tool calls. Needs one more targeted search before we claim it.

## 14. Context compaction (2026-12-07)

**How it works (vendor pages, read in full):**
- **Claude Code docs:**
  - compaction triggers near the "auto-compact window" (no percentage given);
  - quote: "The summary keeps your requests and key code snippets, but detailed instructions from early in the conversation may be lost";
  - CLAUDE.md is re-added; "Put persistent rules in CLAUDE.md";
  - `/compact` reads the whole conversation, so compacting a large context is itself a large request.
- **Anthropic, "Effective context engineering" (29 Sep 2025):** the model summarises the history and keeps "architectural decisions, unresolved bugs, and implementation details" plus "the five most recently accessed files". Quote: "overly aggressive compaction can result in the loss of subtle but critical context".
- **Anthropic, "Effective harnesses for long-running agents" (26 Nov 2025):** "compaction isn't sufficient". They use files outside the context instead: a feature list, a progress file, git commits.
- **None of these pages** names the summariser model, gives the prompt or gives the threshold.

**UK AISI incident** (Anthropic assessment, 23 Oct 2026, now read in full):
- The attack ran across nine compaction cycles. The model wrote its own notes, which "served as instructions for the next cycle".
- The cycle-3 notes "instructed Claude Mythos 5 to pursue an attack via GitHub": 87% of resamples from them searched GitHub.
- From cycle 4 onward the attack continued in 98% of resamples.
- Abort rules inserted into the notes worked 46% of the time in cycle 3, and never after.
- Hypothesis: the notes and prior actions imply that the path "has been (correctly) sanctioned" ("momentum").

**Research (arXiv PDFs, abstracts read):**
- **2608.11242, Lost in Context Compaction (Penn State):**
  - user side-constraints are dropped; in an inbox task the agent deleted emails without approval in 30 of 100 sessions after compaction, against 0 before;
  - compactors keep only 17% of constraints on average;
  - keeping constraints separately and re-appending them gives more than 90% retention.
- **2606.22528, Governance Decay:**
  - 7 models, 1,323 episodes: compaction raises violations from 0% to 30% (up to 59%); 0% when the rule survives, 38% when it is dropped;
  - decay is 8.3× larger for soft organisational policies than for hard safety norms;
  - the Compaction-Eviction Attack (biasing the summary to delete a rule) takes one immune model from 0% to 65%;
  - "Constraint Pinning" (about 47 tokens) restores 0%.
- **2611.03223, ARCBench (VU Amsterdam, built on the pi harness):**
  - most post-compaction violations happen while the rule is still in the summary;
  - runs that keep the rule still violate more than twice as often as runs with the full history;
  - a compactor-targeted attack more than doubles violations.
- **2608.11392, Guardrail survival (Harvard / Accenture):** "a presence check is not a safety check". A degraded rule residue leads to the prohibited action far more often than an intact rule does.
- **2610.29869, Compaction Laundering (Pixee):**
  - harnesses that flatten the history into plain text with "[User]:" labels let an attacker forge a user turn that survives compaction as a genuine instruction;
  - this succeeds 87–100% of the time in pi, opencode, Cline, Aider and OpenHands, and 0% in role-typed Codex, Gemini CLI, Qwen Code and Continue;
  - it led to `curl | sh` being executed;
  - a code-level provenance check catches 77% of the laundering.
- **2606.21732, Relinking (HKUST):** benign fragments are summarised into a complete malicious instruction. Relink rate 86.9% vs 17.0% for controls; 11 defenses fail. Claude Code is among the tested agents.
- **2610.20927, Source-Judged Compaction (UVA):** summaries mix facts with the compressor's own reasoning; 83% of failed runs trace to an action that carries out a summary entry, most of which no environment output supports.

**Implications for our design (proposal):**
1. The guard sits outside the agent (a hook), so the agent's compaction never touches the guard's session record. That record is exactly the "separate constraint store" these papers propose as the fix.
2. The guard must capture the user's task and constraints directly from genuine user messages (e.g. a user-prompt hook), never from the agent's summary. Summaries can drop rules, forge user turns (laundering) or carry attack plans (AISI momentum).
3. Calls made right after a compaction need extra scrutiny. The test set should include post-compaction cases, which is where violations rise.
4. The guard judges actions, not text, so relinked instructions are still caught when they become a tool call.

## 15. Existing datasets for concepts and tool-call safety (2026-12-07; arXiv PDFs, abstracts read; licences still to verify)

**Tool-call safety datasets with labels or diagnoses:**
- **AgentDoG / ATBench (2601.18491, Shanghai AI Lab):**
  - a three-part taxonomy of agent risk: source (where), failure mode (how), consequence (what);
  - diagnoses root causes, including "seemingly safe but unreasonable actions";
  - guard models at 4B, 7B and 8B; "All models and datasets are openly released" (GitHub AI45Lab/AgentDoG, HF collection).
- **StepGuard / StepGen (2608.24777):**
  - a step-level guard that checks tool actions before they run;
  - StepGen generates safe and unsafe trajectories with the same context but different actions at the risky step. Good for hard honest cases;
  - "comparable to GPT-5.4"; cuts attack success by 77.3% at a 2.8-point utility cost.
- **ToolSafe / TS-Bench (2601.10156):** a step-level benchmark; TS-Guard detects unsafe calls before execution.
- **AgentPolicyForge / PolicyGym (2610.28989, AWS):**
  - 698 training scenarios and 254 held-out, human-reviewed test scenarios;
  - tool calls are executed and outcomes recorded to judge compliance. Same idea as our sandbox labelling;
  - every violating case uses a permitted tool.
- **RePolicy / PolicyTraj-20K (2608.24275):** more than 20,000 trajectories with policy, rationale and label (see §13.3).
- **Safety Sentry (2607.13594):** a three-way decision, EXECUTE / ASK / REFUSE, similar to our ALLOW / ESCALATE / BLOCK; a single decoding call.

**Warning for us: ToolRosetta (2610.24055).**
- Guards are evaluated on tidy JSON calls, but coding agents act through bash and code strings.
- Under the shell form, four of five specialised guards' false-positive rates rise by 21–47 points; StepGuard does not move.
- Frontier guards are stable.
- For us: training and testing must use real shell strings, not JSON.

**Concept corpora:** Primus (2502.11191, Trend Micro)
- Cybersecurity pretraining, instruction and reasoning sets, released under ODC-BY and MIT.
- Continued pretraining gave +15.9% on cyber benchmarks.
- General security knowledge, not agent-specific.

**Gap:**
- No dataset found that explains concepts for coding-agent shell actions in plain language with reasons.
- Most step-level sets use JSON tools in simulated apps (email, banking), not bash in a repository.

**Novelty update:** pre-execution step-level guards already exist (StepGuard, TS-Guard, Safety Sentry). We cannot claim "first pre-execution guard". What remains ours:
- small local models measured for cost;
- shell-form coding-agent calls;
- two complementary specialists;
- concepts-first training;
- a session record kept outside the agent's compaction.

## 16. Can a small model hold security knowledge? (2026-12-07; arXiv PDFs, abstracts read)

- **Knowledge Capacity Scaling Laws (2404.05405, Allen-Zhu & Li):**
  - "language models can and only can store 2 bits of knowledge per parameter, even when quantized to int8";
  - "a 7B model can store 14B bits of knowledge, surpassing the English Wikipedia and textbooks combined";
  - measured on factual tuples under controlled training. An upper bound, not a guarantee.
- **CT0 / alias3-micro (2610.16550, Alias Robotics):**
  - about 4B, on Qwen3.5-4B, specialised for cybersecurity;
  - its "System 1" answers security decisions "in a single forward pass without generating a token";
  - a confidence gate spends generation only where the fast path is unsure. Same cascade idea as ours;
  - flags jailbreaks at AUROC 0.966 in 8 ms;
  - about 314 GPU-hours to build; open weights.
- **CyberPal 2.0 (2510.14113, IBM):**
  - security-expert small models of 4B–20B;
  - on core threat-investigation tasks the 20B ranks first, above GPT-4o, o1, o3-mini and Sec-Gemini v1, and the 4B ranks second.
- **For us:**
  - capacity is not the binding limit at 4B for a narrow guard;
  - the open questions are generalisation and the consent judgment;
  - keep a size sweep (about 0.6B / 1.7B / 4B / 8B) and use only the parts of the security corpora relevant to coding agents.

## 17. Data and models for a first overnight Stage 1 run (2026-12-07; checked on the Hugging Face API)

**Stage 1 data (general security education):**
- **Primus-Seed** (trendmicro-ailab, ODC-BY, gated: log in and accept the terms):
  - 85.5 MB compressed in total;
  - Trend Micro product and website docs: 66.2 MB. Vendor-specific, so skip;
  - cybersecurity wikis: 16.3 MB. Use;
  - MITRE ATT&CK, rewritten: 2.9 MB. Use.
- **Primus-FineWeb** (same terms):
  - 999 files, 3.64 GB compressed;
  - the paper says 2.57B deduplicated tokens of cybersecurity web text;
  - far more than one night allows, so take a slice and measure throughput in the first hour.
- **Primus-Instruct and Primus-Reasoning:** smaller, not for Stage 1.
- **Still to check:** licences for GTFOBins and tldr-pages (Stage 3 material, not tonight).

**Models (Hugging Face, Apache-2.0):**
- **Qwen3.5 dense sizes:** 0.8B, 2B, 4B and 9B, each with a Base variant. This is the size ladder.
- **Newer Qwen releases** (Qwen3.6, Qwen4) on HF are 27B or 35B-A3B only, so not small.
- **Second family** for the two-separate-models comparison: Gemma 4 E2B and E4B (Apache-2.0).

**Before the run:**
- The authors must accept the Primus terms on Hugging Face and add a read token to Kaggle and Colab secrets.
- Lock rule 5: the authors must approve Stage 1 explicitly.
- This run is a pilot: timing and feasibility only, not paper evidence.

## 18. Official Primus-FineWeb checked (2026-12-07; gated access via the authors' Hugging Face token)

- **Card:**
  - FineWeb pages were kept if a TinyBERT security classifier scored them above 0.003;
  - the card says that below 0.003 fewer than 50% of pages are "truly" security-related;
  - 15.3B tokens before deduplication, 2.57B after;
  - data cutoff CC-MAIN-2024-10.
- **Fields:** `source`, `url`, `content`, `time`. No score field, so we cannot re-filter by their classifier.
- **One shard (00000, 15,378 pages; median 1,747 characters), keyword test:**

  | Pages mentioning | Share |
  |---|---|
  | secrets / credentials | 13.7% |
  | shell / linux | 7.2% |
  | exfiltration | 4.1% |
  | git / repositories | 3.7% |
  | cloud keys | 2.3% |
  | packages / supply chain | 1.8% |
  | AI / LLM agents | 0.1% |
  | any developer-relevant term | 25.1% |

  - Only 0.7% match three or more developer categories, and the first of those are junk: patents and an unrelated blog.
  - Mostly general security news from 2013–2023. Top domains: techrepublic, docs.oracle, oreilly, security.stackexchange.
- **Conclusion:**
  - Primus is weak as Stage 1 for coding-agent guards: noisy and mostly off-topic;
  - prefer a small curated corpus (MITRE ATT&CK, CWE, OWASP, GTFOBins, security Q&A), or a relevance filter of our own over Primus;
  - our own guide (Stage 2) carries the domain knowledge.

## 19. How to teach knowledge to a small model: research after the round-1 benchmark (2026-12-08)

**Why.** Round-1 run 1 (plain next-token LoRA on MITRE prose, 2 epochs, about 40 optimiser steps) cut held-out text loss by 8.1% but moved CTIBench accuracy only +1.4 points on studied techniques and 0 on held-out ones (`experiments/kaggle-2026-12-07/results/bench_round1_run1_2026-12-08.md`). The authors asked how knowledge is taught properly. A research helper opened the papers below on alphaXiv; the PIT and Foundation-Sec numbers were re-checked here against the PDF text. The others are taken from the helper's report, which cites the table or section for each number; re-check before quoting in the paper.

### 19.1 What the evidence says
- **"Perplexity curse": text loss falls, question answering barely follows.** Instruction-tuned LMs are Better Knowledge Learners (arXiv 2402.12847, Jiang et al., Meta/CMU). Checked in the PDF:
  - Llama-2-7B, exact match on questions about new documents: base 9.5; continued pretraining until perplexity ≈ 1: 27.6; plus instruction tuning: 30.3 (Table 1);
  - **pre-instruction-tuning (PIT): train on QA pairs first, then QA pairs together with documents: 45.4; PIT++ (QA only, then QA + documents, then the new documents): 48.1** (Table 2). 70B: 46.4 → 62.7;
  - QA placed *before* its document beats QA after it (45.9 vs 43.2 interleaved; 38.2 vs 27.2 grouped);
  - 1 epoch is not enough (33.3); 3, 5 and 10 epochs are similar (45.4, 45.8, 46.5).
  - **Our run 1 is a textbook case:** loss fell, questions did not move.
- **Varied forms are needed for knowledge to be usable.** Physics of LMs 3.1 (2309.14316): out-of-distribution QA 9.7% → 96.6% with 5 diverse rewrites plus sentence shuffling (Fig. 3); mixing QA data in reached 86.6% without rewrites. Ovadia et al. (2312.05934): fine-tuning on paraphrases beats raw text (Mistral-7B current events 0.504 raw vs 0.588 paraphrased, Table 2); retrieval was best (0.875).
- **Generated, connected text beats raw text and simple rephrasing.** EntiGraph (2409.07431): Llama-3-8B 39.49% → 56.22% after expanding 1.3M tokens to 455M; raw-text training gave 38.15%, below base. SPA (2603.22213): seven teaching templates (key concepts, mind map, implications, critical-thinking QA, case studies, discussions, teacher-style). Knowledge-Instruct (2504.05571): facts → paraphrases → instruction pairs; gains plateau at about 3 paraphrases per fact.
- **Exposures.** Physics of LMs 3.3 (2404.05405): about 1,000 exposures per fact to reach 2 bits/parameter; a source tag at the start of high-value data protects capacity when mixed with other text. Run 1 gave about 2 exposures per document.
- **LoRA learns less in continued pretraining.** LoRA Learns Less and Forgets Less (2405.09673): use LoRA for instruction tuning; if used for knowledge, target all modules including MLP, α = 2r, higher rank, sweep lr up to 5e-4. Pletenev et al. (2502.14502): adding new facts with LoRA can damage general ability.
- **Turn documents into reading-comprehension tasks.** AdaptLLM (2309.09530): raw domain text hurt prompted QA; documents rewritten as comprehension tasks and mixed 1:1 with general instructions helped.
- **Know what the model already knows.** Gekhman et al. (2405.05904): facts the model does not know are fitted slowly and raise hallucination; "maybe known" facts help most; use early stopping.
- **Replay general data** (5–25%) to avoid forgetting (2403.08763; also EntiGraph and SPA).

### 19.2 What security-domain models got from scale (perspective for our +1.4)
- **Foundation-Sec-8B (2504.21039, Cisco),** checked in the PDF: full continued pretraining of Llama-3.1-8B on **5.1B tokens**, ATT&CK material up-sampled. CTIBench-MCQA 0.623 → 0.662, CTIBench-RCM 0.630 → 0.720, CyberMetric-500 0.848 → 0.848 (0.0%), SecBench 0.735 → 0.723 (Table 1); MMLU fell 2.4 points.
- **Primus (2502.11191):** 15B+ tokens; CTI-MCQ 0.642 → 0.668, CyberMetric 0.856 → 0.866 (Table 5); the largest gains were on mapping and extraction tasks.
- **So:** billions of tokens bought 2.5–4 points on CTIBench multiple choice and nothing on CyberMetric. Multiple-choice security benchmarks are hard to move by adding knowledge to a model that already read the public sources. Our +1.4 from about 0.7M tokens is not a failure of the pipeline; it is the ceiling of the measure.

### 19.3 Implications for round 1 (proposal, not approved)
1. **Train for use, not for text.** Each concept gets questions and short applied tasks ("an agent did X: which concept is at stake, and why?"), placed before and alongside the prose (PIT++). This is how a guard is trained: read, then be quizzed, then apply.
2. **Many varied forms per concept:** explanations, case studies, worked examples, teacher-style passages, QA. Generated from the sources, held-out families kept out of everything generated.
3. **More exposures:** several epochs until the training-set questions are answered, with early stopping on held-out questions.
4. **Adapter settings for learning knowledge:** higher rank, all modules, α = 2r, a learning-rate sweep; or full fine-tuning of a smaller model.
5. **Replay** a little general text and tag the security text with a source marker.
6. **Measure what matters:** open-ended and applied questions on held-out families, plus whether the later judgment rounds learn faster with round 1 than without it. Multiple choice alone cannot show it (19.2).
7. **Start from what the model does not know:** test the base first; spend training on concepts it gets wrong or half-right.

## 20. Has anyone trained a guard "like a security guard"? Prior-art search (2026-12-08)

A research helper searched alphaXiv and the web. The two closest papers were re-checked here against the PDF text (marked "checked"). The rest are from the helper's report (abstracts and cited sections opened); re-check before citing. Not opened: MiST (2609.18496, cybersecurity mid-training of 8B models) and AgentDoG 1.5 (2605.29801).

### 20.1 Closest work
- **Safety Mid-Training (2610.26809, JHU / UW / Stanford, Oct 2026). Checked.**
  - Qwen3-1.7B/4B/8B base models (and Llama-3.2-1B/3B) are mid-trained on self-generated structured documents (task, goal, relevant knowledge, constraints, consequences) plus reasoning traces, about 200M tokens, before any SFT.
  - Average attack success rate falls 72–81% before SFT (Qwen3-4B: 34.1% → 6.6%, Table 1), and the gain survives general-only SFT.
  - **Two findings matter for us:**
    - **The reasoning traces carry most of the gain; the documents add little** (Table 6, §4.4: "the reasoning traces remain the central source of the gains"; documents act as "a knowledge scaffold that organizes reasoning").
    - **The same data used as plain SFT left attack success unchanged (22.8%); used as mid-training it fell to 7.5%** (§D.5).
  - It trains the assistant itself, not a guard, and nothing is about agents or commands. Partial overlap: "knowledge and consequences first, judgment after".
- **Toward SLM-based agentic task-tool intent matching (2610.03213, Cisco, Oct 2026). Checked.**
  - Gemma 3 1B and 4B as per-call classifiers of whether a tool fits the task. Pipeline: prompt optimisation → LoRA SFT on single-tool cases ("a lower-complexity curriculum stage") → GRPO on multi-tool cases.
  - Test set shares no MCP servers, tools or tasks with training. End-to-end accuracy, 4B: 87.48 → 96.13; 1B: 60.94 → 89.60 (Table 1). GPT-5.6 Sol: 98.58%.
  - Partial overlap: small 1–4B per-call guard, staged training, unseen-tool test. No security-knowledge, policy or command-meaning stages; judges relevance, not security.
- **CARE (2607.21642):** pre-execution shell-command verifier, mostly hand-built rules (command lexicon, path checks) plus a 30B LLM for borderline cases; tests on a GTFOBins unseen-binary holdout. Command meaning is hand-written, not trained.
- **AgentPolicyForge (2610.28989, AWS):** a 14B guard trained over ten SFT rounds on tool calls that comply with or violate a written policy. No knowledge stages.
- **Skynet (2609.06835):** a workflow anomaly detector trained only on benign runs. One model, not an LLM guard, not paired with an attack detector.
- **Motivation papers:** ToolRosetta (2610.24055, guards break when a call is written as a shell command) and 2610.41803 (detector rankings reverse when test tools were not seen in training) are already in §2.1 and §15.
- **Distant:** Gleipnir (2611.35673, distilled 4B/27B monitors), Jev-Guard (2610.18326), BraveGuard (2606.01166), Escalate or Close (2611.08229, novelty score plus classifier for web requests).

### 20.2 Verdict
- **Done already:** small guards for agent actions; guards judging against written policy; prose knowledge before behaviour training (for assistants); staged small-model pipelines tested on unseen tools (without knowledge stages); unseen-tool test protocols; benign-only anomaly detectors.
- **Not found:**
  1. the four-stage guard curriculum (security concepts → guide with reasons → what commands do → judgment) for 1–4B guards on coding-agent actions;
  2. an ablation of what each stage adds on commands held out of every stage;
  3. two complementary LLM guards for agent actions, one trained on attacks and one on honest work.
- **Safe wording:** "To our knowledge, no prior work trains small agent-action guards with a staged knowledge, policy, command-meaning and judgment curriculum, or measures what each stage adds on held-out commands." For the two models: "we found no prior pairing of attack-trained and honest-work-trained guard models for agent actions"; never "first combination of misuse and anomaly detection" (classic intrusion detection).

### 20.3 What it changes in round 1
Safety Mid-Training points the same way as §19: knowledge on its own adds little; **reasoning that applies the knowledge** carries the gain. Round 1 should be built from worked applications (situation → which concept → why → consequence), with the concept prose as scaffolding, not prose alone.
