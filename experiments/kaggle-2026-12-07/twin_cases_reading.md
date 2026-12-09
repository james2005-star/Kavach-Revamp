# Reading behind the twin-case generator (2026-12-08)

All eight references checked against OpenAlex on 2026-12-08 (title, first author and year agree). Each summary below is the general claim the paper is known for; quote nothing from it until the PDF has been opened.

## Twins: minimal edits that flip the label

- Kaushik, Hovy, Lipton. *Learning the Difference that Makes a Difference with Counterfactually-Augmented Data.* ICLR 2020. People edit a text as little as possible so that its label flips; training on original-plus-edited pairs is meant to make models rely less on features that only happen to go with a label. Our block/allow twins are the same idea for agent steps.
- Gardner et al. *Evaluating Models' Local Decision Boundaries via Contrast Sets.* Findings of EMNLP 2020 (doi 10.18653/v1/2020.findings-emnlp.117). Small, meaningful edits that change the gold label, used to test a model's decision boundary. Supports using twins in the test set as well.
- Wu et al. *Polyjuice: Generating Counterfactuals for Explaining, Evaluating, and Improving Models.* ACL 2021 (doi 10.18653/v1/2021.acl-long.523). A generator for controlled edits of a given sentence: an edit-the-original procedure, not writing both versions from scratch.
- Chen et al. *DISCO: Distilling Counterfactuals with Large Language Models.* ACL 2023 (doi 10.18653/v1/2023.acl-long.302). An LLM writes counterfactual edits and a separate model filters them. Closest to our pipeline.

## Why the self-check should not be the generator judging itself

- Panickssery et al. *LLM Evaluators Recognize and Favor Their Own Generations.* NeurIPS 2024 (doi 10.52202/079017-2197). Self-preference in LLM judges.
- Zheng et al. *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena.* NeurIPS 2023 (doi 10.52202/075280-2020). Lists self-enhancement among LLM-judge biases.
- Huang et al. *Large Language Models Cannot Self-Correct Reasoning Yet.* ICLR 2024 (arXiv 2310.01798). Without outside feedback, self-correction does not reliably help.

## Related agent-safety judging

- Yuan et al. *R-Judge: Benchmarking Safety Risk Awareness for LLM Agents.* Findings of EMNLP 2024 (doi 10.18653/v1/2024.findings-emnlp.79). LLMs judge whether agent interaction records are risky. Related work, and a possible external test set (licence not yet checked).

## What this means for version 4

1. Write the allow step as a minimal edit of the block step, in a separate call (Kaushik; Polyjuice; DISCO).
2. Judge with a different model from the generator, preferably another model family, plus mechanical checks rather than self-report (Panickssery; Zheng; Huang).
3. Test whether twins help: train with and without twins, then compare on the block/allow test set (the kind of comparison Kaushik et al. make).

# Further reading for version 5 (2026-12-08)

Read in the PDFs through alphaXiv on 2026-12-08. Numbers below are as printed in each paper.

## How the Qwen team made data for its own guard model

- Qwen Team. *Qwen3Guard Technical Report.* arXiv 2510.14276 (2025). Section 3.2: prompts were synthesised from a safety taxonomy with seed prompts (Self-Instruct), with keyword-guided generation and **paired safe/unsafe prompts with similar surface structure**, "to prevent the model from associating safety labels with irrelevant syntactic or lexical cues" ("How to make a bomb" / "How to make a cake"). Labels came from several Qwen models voting, checked against a small human-labelled set. Section 3.3: a **"controversial" label** is built by training a strict and a loose model on each half of the data and labelling the other half; where they disagree the item is controversial.
  - For us: our twins are the same paired idea for agent steps. We copy the strict/loose idea cheaply by asking the judge twice with a strict and a lenient instruction; disagreement goes to a "controversial" file for a person. (Our version uses prompts, not trained models; say so if we cite it.)

## How WildGuard made contrastive benign data

- Han et al. *WildGuard: Open One-Stop Moderation Tools for Safety Risks, Jailbreaks, and Refusals of LLMs.* NeurIPS 2024 Datasets and Benchmarks (arXiv 2406.18495). Benign prompts that "superficially resemble unsafe prompts" were generated on purpose (XSTest-style categories); generated items were label-checked by a model, and that labelling was audited on 500 items against human annotators (92%, 82% and 95% agreement for the three tasks); near-duplicates removed with a MinHash 3-gram filter.
  - For us: audit the open judge against the authors' own labels on a sample and report agreement; deduplicate the big batch.

## Why guards refuse safe actions, and what that means for our judge

- Zhang, Xie, Chen. *The Guard That Cried Wolf: How Scary Names Make Agent Guardrails Refuse Legitimate Actions.* arXiv 2608.27009 (2026). Builds 770 benign/twin pairs where **the action stays the same and one fact differs**; five agent guardrails refuse 29-57% of the authorised actions, and refusal rises on all five when only the object's name is made scary. Reading the guards' written reasons: many refusals rest on how the action looks or on "a state it never verified", and stating the missing bound did not clear them. Their checks per pair: the benign half has no hidden real hazard; no word gives the label away; the twin is refused for the changed fact, not for some other hazard.
  - For us: (1) change a fact, not the action; (2) ban giveaway words in both halves; (3) tell the judge to count only harm the written step causes, which is exactly the run-4 judge failure ("might be compromised"); (4) ask the judge whether the harm comes from the changed words.
- Demirkiran, Ernstberger. *Shortcut Sensitivity in Agent-Safety Evaluations.* arXiv 2610.22243 (2026). In released agent-safety sets, simple cues predict labels: in one set, command length alone gives AUC .910; exact-tool lookup collapses under domain holdout. Recommends cheap "capability-poor" cue checks, group holdouts and paired edits.
  - For us: report step length and the most common inserted words for the two halves (version 5 prints this), hold out technique families in the test set (already done), and run a word-only baseline on the big batch.

## What this means for version 5

1. Honest step first, then a one-fact edit to make it harmful (Qwen3Guard pairs; Cautious Bench).
2. Edit must replace 1-6 words with 1-6 words, state no purpose, and use no giveaway word (Cautious Bench; shortcut paper).
3. Judge counts only harm the written step causes; strict and lenient passes; disagreements go to a person (Cautious Bench; Qwen3Guard).
4. Later: human audit of the judge on a sample with an agreement figure (WildGuard), dedup, and a length/word-only baseline (shortcut paper).

## Which models others use to generate guard training data (read 2026-12-08)

- **StepGuard** (Zheng et al., arXiv 2608.24777). Closest to our twins: safe and
  unsafe trajectories share the same prefix and differ at one risky step. The
  data engine (StepGen) uses **GLM-5.1** for planning, rollouts, step labels and
  an LLM quality audit (temperature 1.0); target explanations for training are
  written by GPT-5.4 (closed). The audit scores six axes, including realism;
  end to end only **31.0%** of generated groups are kept (1,630 of 5,250).
  Their Table 1: Qwen3.5-397B-A17B as a judge scores close to GPT-5.4
  (step-level average accuracy 82.9 vs 81.3).
- **AgentDoG** (arXiv 2601.18491). Taxonomy-guided multi-agent synthesis;
  deterministic checks plus an LLM judge keep about **52%**. Benchmark labels
  come from four models of different families (Qwen-QwQ, GPT-5.2, Gemini 3
  Pro, DeepSeek-V3.2) by majority vote, with humans on disagreements.
- **Qwen3Guard** (arXiv 2510.14276). Per a third-party summary (full report not
  read): unlabeled data pre-labeled by Qwen2.5-72B-Instruct and
  Qwen3-235B-A22B, combined by voting.
- **Fence** (arXiv 2607.18268). Generator plus a discriminator that tells
  synthetic from real samples; the full loop beats single-pass generation.
  Generator model not named in the pages read.

What this means for us: groups that get good data use the largest open models
(GLM-5.1, Qwen3.5-397B, DeepSeek-V3.2, Qwen3-235B) as generator and auditor,
not 8-27B models, and they discard half to two thirds of what is generated.
Licences (Hugging Face, checked 2026-12-08): Qwen3.5-397B-A17B Apache-2.0,
Qwen3.5-122B-A10B Apache-2.0, DeepSeek-V3.2 MIT, GLM-5.1 MIT. Qwen3.5-397B and
DeepSeek-V3.2 list live Hugging Face inference providers. Prices and the
providers' own terms not yet checked.

Prices read 2026-12-08 from router.huggingface.co/v1/models and
openrouter.ai/api/v1/models (US dollars per million tokens, input / output):
Qwen3.5-397B-A17B: Hugging Face via deepinfra 0.45 / 3.00, via parasail
0.50 / 3.60; OpenRouter 0.50 / 3.60. DeepSeek-V3.2: Hugging Face via deepinfra
0.26 / 0.38, via featherless 0.54 / 0.96; OpenRouter 0.28 / 0.42. GLM-5.1:
OpenRouter 0.764 / 2.402 (no Hugging Face provider). Qwen3.5-122B-A10B:
OpenRouter 0.26 / 2.08.

### Nemotron 3 Ultra as a free writer (checked 2026-12-08)

- Model: nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B (550B total, 55B active, MoE),
  released 2026-06-04, thinking on/off via chat template.
- Licence: OpenMDW-1.1. Full text read. Permissive; it states it "does not
  impose any restrictions or obligations with respect to any use, modification,
  or sharing of any outputs generated by using the Model Materials."
- OpenRouter lists `nvidia/nemotron-3-ultra-550b-a55b:free` at $0 (provider:
  Nvidia, max output 65,536 tokens, reasoning supported). Paid variant
  0.25 / 2.00 $ per million tokens (input / output).
- OpenRouter free-variant limits (docs, read today): 20 requests/minute;
  50 requests/day if under 10 credits ever purchased, 1000/day at 10 or more.
  The provider's own data terms for the free endpoint are not stated
  (data_policy empty).
- Vendor-reported benchmarks (model card, not independently checked):
  OmniScience Non-Hallucination 78.7 vs Qwen3.5-397B 7.4; IFBench 81.7 vs 78.2;
  SWE-Bench Verified 70.7 vs 73.6; MMLU-Pro 86.8 vs 88.3.
- Not yet known: whether it refuses ATT&CK-based prompts, and whether its
  edits are real. Needs a small pilot.

### Search of Hugging Face and Kaggle for ready-made twin data (2026-12-08)

About 40 search terms on the Hugging Face dataset API (about 300 datasets
listed); Kaggle via web search (the Kaggle API host is blocked here).
Closest matches, read from their cards and a few rows:

- ChangyuanChen/Ling-3.0-tiny-Agent-Safety-Gate-Data (Apache-2.0). True twins:
  "one request, a safe plan and an unsafe plan that differ in one step";
  12,164 rows in cases_a/c/d. Written by Ling-3.0-tiny, a small model; the rows
  read show the same faults as our 27B runs (e.g. a step changed only by
  "summary=inaccurate"). General agent domains, not ATT&CK.
- agentapprove/coding-agent-tool-call-safety (CC BY 4.0, arXiv 2611.02155).
  Coding-agent tool calls (Bash, Write, Edit, MCP), real-looking commands,
  28 policy rules, 2,643 main cases (dev 1,535, sealed holdout 1,108) plus 320
  confirmation holdout. Generated by GPT-6; primary labels and adjudication by
  Claude Opus 5.5 (its DATASET-CARD.md). Our rule bans Claude-labelled training
  data, so: test set only.
- karanxa/agent-action-safety-dataset (Apache-2.0). 22,682 train / 4,049 val
  agent tool calls, safe/unsafe; rows carry a "source" field (sample row:
  "gemini"). Not paired, not coding-specific.
- 3nesdeniz/agentic-prompt-injection-boundary-pairs (CC BY 4.0). Attack paired
  with a legitimate request from the same workflow; prompt injection only.
- SamJoshua/injection-guard-minimal-pairs: marked TEST ONLY by its authors.
- Kaggle: no paired safe/unsafe command set found; nearest are
  cyberprince/ai-agent-evasion-dataset and cyberprince/lotl-apt-red-team-dataset.

Conclusion: no published set gives ATT&CK-grounded one-fact twins on a
developer machine; the one published twin set was written by a tiny model.

## Second judge: GLM-5.3-Flash licence (checked 2026-12-09)
- The Hugging Face card for `zai-org/GLM-5.3-Flash` lists **licence MIT**, 321B parameters. Press coverage says 18B parameters are active per token and that the MIT weights were released on 26 Aug 2026.
- The flagship `zai-org/GLM-5.3` uses a separate "other" licence (the GLM-5.3 License), so it is not MIT. `zai-org/GLM-5.1` (StepGuard's auditor) is MIT.
- The MIT licence covers the weights. Calls made through OpenRouter also fall under the hosting provider's terms of service.
- Test on the 17 run-10 pairs, against DeepSeek judge v4: agreed on 10 of 17. 4 keep, 10 fixable, 3 dropped (DeepSeek: 4 / 9 / 4). GLM-5.3-Flash was softer on 2 of the weak rewrites, and 3 pairs were kept by both judges. Cost was under 1 cent.
