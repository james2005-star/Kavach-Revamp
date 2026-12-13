# Alternatives to generative LoRA fine-tuning for a small ALLOW/BLOCK guard, and what published guard models actually used

Scope: a guard built on Qwen3.5-4B-Base, trained on a few thousand synthetic agent-step examples, on one A100. The current recipe is LoRA with causal-LM loss on a one-word answer. These notes compare that recipe with (a) a classification head, (b) linear probes on frozen hidden states, (c) embedding-model classifiers and (d) prompting with no training. They also list the training recipes of published guards.

Source access log (what was opened, by section or table):
- Llama Guard 1, arXiv 2312.06674: §3.3 Data, §3.4 Model & Training, Tables 2, 4, 5 and 6, §4.5.2 with Fig. 3.
- ShieldGemma, arXiv 2407.21772: Data Sub-Sampling, Model Fine-Tuning with Eq. 1, Table 1.
- WildGuard, arXiv 2406.18495: §3.1, §3.3, App. B Training Details, Tables 3 and 4, App. F.1 Table 17.
- Granite Guardian, arXiv 2412.07724: §3.1, §4.2 SFT, §4.3 with Eq. 1.
- Qwen3Guard, arXiv 2510.14276: §3.2, §3.3, §4.1 Architecture with Eq. 3, §4.3, Tables 2, 3 and 12.
- Llama Guard 3-1B-INT4, arXiv 2411.17713: §2.1, §3.1 to §3.4, Table 1.
- Model cards: Llama Guard 2 (GitHub MODEL_CARD.md), Llama Guard 3-8B (GitHub MODEL_CARD.md), Llama Guard 4-12B (Hugging Face).
- StepGuard, arXiv 2608.24777: abstract page, plus HTML §5 and App. C.1. I read only the first ~100k characters, so App. F (Implementation Details) was not read.
- Gleipnir, arXiv 2611.35673: abstract, plus HTML §3.1 to §3.3, §4, §5, App. C.3, C.4 Table 9, App. D Table 14 and App. G.3 Table 24. App. H (probes) was not reached.
- ToolSafe / TS-Guard, arXiv 2601.10156: HTML §4.1, §6.1, Table 2, App. F.
- AgentDoG, arXiv 2601.18491: HTML §3.2.3 and §3.3. The appendix was not read.
- Anthropic "Cost-Effective Constitutional Classifiers via Representation Re-use" (alignment.anthropic.com/2025/cheap-monitors): Methods, Table 1, Results, Figs. 1, 3 and 4, Limitations.
- Constitutional Classifiers++, arXiv 2601.04603: §4, §5.1 to §5.3, §6, Figs. 2 and 3, Table 1.
- McKenzie et al., "Detecting High-Stakes Interactions with Activation Probes", arXiv 2506.10805: HTML §2 and §3, Figs. 1 and 3 to 6 (first 100k characters).
- Goldowsky-Dill et al., "Detecting Strategic Deception Using Linear Probes", arXiv 2502.03407: HTML §3.1, §3.2.1, §4.1, §5.
- Head versus generative: arXiv 2512.12677 (HTML Tables 1 to 5) and arXiv 2610.33813 (abstract only).
- NOT OPENED: the gpt-oss-safeguard technical report. cdn.openai.com is blocked by this session's network allowlist, so every gpt-oss-safeguard claim is unverified and none appears below. The original Constitutional Classifiers paper (Sharma et al. 2025) was also not opened directly; its 23% overhead and 0.38% refusal figures are quoted only as CC++ restates them.

---

## Q1. Does a classification head beat generating a token for binary tasks at small data? Any head-to-head numbers?

### Takeaway
No guard model paper I opened reports a head-to-head on the same data between a sequence-classification head and generative SFT on a verdict token. Almost every published guard reads the verdict from the first generated token's probability. One general text-classification study on about 1.5k training examples found a LoRA classification head on the final-token embedding roughly ties instruction tuning, with fewer trainable parameters and faster training. The evidence does not show a head clearly beating the token approach at small data. Expect a small difference either way. The learning rate and the training target probably matter more than the choice of head.

### Cited Findings
- **Embedding head vs instruction tuning, small data (closest head-to-head).** The study used 1,731 training examples on WIPO (14 labels) and 1,481 on CLV (5 labels), on one L4 GPU with 4-bit NF4 and LoRA. — [arXiv 2512.12677, Table 5, §2](https://arxiv.org/html/2512.12677v1)
  - Head setup: LoRA r=8 or 16, α=16, lr 2e-4.
  - Instruction-tuning setup: LoRA r=64, α=16, lr 2e-4, 5 epochs. — [Table 1](https://arxiv.org/html/2512.12677v1)
  - Best CLV F1: head (Llama-3.2-3B, r=8) 0.860 vs instruction-tuned (Mistral-7B-v0.3) 0.853. — [Table 2](https://arxiv.org/html/2512.12677v1)
  - Best WIPO F1: head (Gemma-2-2B, r=16) 0.797 vs instruction-tuned Mistral-7B-v0.3 0.819, and Mistral-7B-Instruct-v0.2 0.846, the paper's best WIPO score. — [Tables 2 and 4](https://arxiv.org/html/2512.12677v1)
  - Trainable parameters: head runs used about 5.6M to 42M, instruction runs about 45M to 168M. — [Table 2](https://arxiv.org/html/2512.12677v1)
  - Training throughput on CLV: about 1.3 to 12 samples/s for the head vs about 0.45 to 2.5 samples/s for instruction tuning. — [Table 3](https://arxiv.org/html/2512.12677v1)
  - The authors recommend the embedding-head approach for single-GPU domain classification. This is patent classification, not safety, and the comparison is not matched for model size. — [§6](https://arxiv.org/html/2512.12677v1)
- **Safety classification, LoRA vs full FT and the effect of task format.** This study used matched 400M Ettin encoder and decoder models, with up to 15 seeds per cell. — [arXiv 2610.33813, abstract](https://arxiv.org/abs/2610.33813)
  - At pre-specified learning rates, full fine-tuning beat LoRA by 2 to 3 pp in every architecture and format trained on the label alone.
  - On the encoder, the gap closed when both learning rates came from the same search.
  - Training LoRA to write a reason after its verdict added 4.0 pp and closed the gap. A content-free sentence of the same length did not help.
  - Conclusion: "the adaptation regime matters less than the learning rate and training target."
  - Only the abstract was read, so the per-format numbers and the generative-vs-head breakdown are unverified.
- **Same study, robustness.** The trained small models beat a prompted 8B model in-domain but fell behind it on 2 of 3 out-of-distribution corpora. They trailed by 8 to 23 pp on adversarial jailbreaks and flagged 27 to 66% of benign but harmful-looking prompts as unsafe, against 2 to 3% for the prompted 8B. — [arXiv 2610.33813, abstract](https://arxiv.org/abs/2610.33813)
- **Published guards use the token readout as their classifier score.**
  - Llama Guard: "the classifier score can be read off from the probability of the first token." — [Llama Guard 1, §3.1](https://arxiv.org/abs/2312.06674)
  - ShieldGemma: P(violation) is computed from LL(Yes) and LL(No) with temperature T and smoothing α. — [ShieldGemma, Model Fine-Tuning, Eq. 1](https://arxiv.org/abs/2407.21772)
  - Granite Guardian sums the probability mass of top-20 tokens containing "yes" or "no", then applies a softmax. — [Granite Guardian, §4.3, Eq. 1](https://arxiv.org/abs/2412.07724)
  - Gleipnir uses σ(z₁−z₀) over the logits of tokens "1" and "0" after "Prediction:", and the paper describes no separate head. — [Gleipnir, §3.1, Eq. 1](https://arxiv.org/html/2611.35673)
- **The one guard family that ships a head.** Qwen3Guard-Stream attaches heads to the final-layer hidden state: LayerNorm(W_pre·h) followed by softmax heads for risk and category, separately for query and response. It is trained with cross-entropy, and the query loss is taken at the `<|im_end|>` token. — [Qwen3Guard, §4.1, Eq. 3; §4.3](https://arxiv.org/abs/2510.14276)
  - On English response benchmarks, the Stream (head) variant averages slightly below the Generative variant at every size: 4B-Stream 81.8 vs 4B-Gen 83.7 F1; 0.6B 79.2 vs 82.0; 8B 81.1 vs 83.9. — [Qwen3Guard, Table 12](https://arxiv.org/abs/2510.14276)
  - This is a confounded comparison. The Stream head is trained on per-token labels for streaming use, and the training data and objective differ, so it is not a clean head-vs-token test.
- **Output format matters on an untrained model.** On unadapted Qwen3.5-9B, a binary-logit readout scored 0.698 Mean-OOD pAUROC@20 against 0.486 for a 0 to 10 integer score. — [Gleipnir, App. C.3](https://arxiv.org/html/2611.35673)
- **Pruning the output vocabulary keeps the token approach and drops most of the head's cost.** Llama Guard 3-1B-INT4 cut its unembedding from 128k outputs to 20 tokens, from 262.6M to 40.96k parameters, "without impacting the model." — [Llama Guard 3-1B-INT4, §3.3](https://arxiv.org/abs/2411.17713)

### Inferences
- A token readout constrained to two answers (softmax over the logits of "ALLOW" and "BLOCK") is mathematically a 2-way linear head initialised from the unembedding rows. The practical gap to `AutoModelForSequenceClassification` is likely to be small. Two differences remain:
  - A fresh head can learn its own projection, whereas generative LoRA must move the hidden state toward fixed unembedding rows.
  - The head does not depend on tokenisation details such as a leading space or multi-token words.
- For a base model (not instruct), the token approach relies on the base model following a format, so a head may be slightly easier. No source tests this on a base model.
- Run a cheap A/B on the same LoRA config and data, comparing generative two-token readout with a sequence-classification head. On a few thousand examples this costs minutes on an A100. Use AUROC and recall at a fixed low false-positive rate, not accuracy at a 0.5 threshold.
- 2610.33813 suggests adding a short rationale after the verdict may help a small model more than switching heads. The verdict should still come first, so the score stays a single-token readout.

### Gaps
- No same-data head-vs-generative comparison exists for a safety or agent-step guard at 4B scale in any source I opened.
- The per-format numbers in 2610.33813 were not read (abstract only).

---

## Q2. How well do linear probes on a frozen model's activations do versus fine-tuned guards, and at what cost?

### Takeaway
Across Anthropic and academic work, well-designed probes match small or medium fine-tuned classifiers at a tiny fraction of the cost. This holds best when the probe reads all layers, uses a softmax- or attention-style token aggregation, or is ensembled with a classifier. They usually do somewhat worse at very low false-positive rates, and simple mean-pooled probes do worse than even the smallest classifier. The cost advantage is "nearly free" only when the probe reuses activations of a model that is already running. For a standalone guard, a probe on frozen Qwen3.5-4B still needs a full 4B forward pass, so the saving is only in training.

### Cited Findings
**Anthropic, "Cost-Effective Constitutional Classifiers via Representation Re-use" (prompt classifiers, biological-weapons domain, one epoch)**
- Methods compared:
  - Mean-token, EMA (α=0.5) and suffix linear probes on the policy model's activations.
  - Retraining only the last 1, 2, 4 or 8 layers of the policy model.
  - Dedicated Claude 3 Sonnet-family classifiers of sizes XS, S, M and L.
  - A prompted XL baseline.
  - — [cheap-monitors, Methods](https://alignment.anthropic.com/2025/cheap-monitors)
- FLOP overhead relative to the policy model (described as illustrative): XS 0.6%, S 2%, M 9%, L 25%, EMA probe 0.1%, mean probe 0.1%, suffix probe 3%, XL with 1 retrained layer about 4.25%. — [Table 1](https://alignment.anthropic.com/2025/cheap-monitors)
- Retraining a single layer was "second in performance only to retraining the full model" and matched the quarter-size L model. — [Intro/Results](https://alignment.anthropic.com/2025/cheap-monitors)
- The EMA probe outperformed the 2%-cost S classifier, performing like an interpolated 3%-overhead classifier. — [Fig. 1](https://alignment.anthropic.com/2025/cheap-monitors)
- The mean-token probe was worse than the smallest classifier. — [Results](https://alignment.anthropic.com/2025/cheap-monitors)
- Two-stage pipelines with the EMA probe or the single-layer model as the first stage cut cost by over 10x "without significantly reducing the performance." — [Fig. 4](https://alignment.anthropic.com/2025/cheap-monitors)
- Caveats stated by the authors: no adaptive adversarial testing, and probes sit inside the attacked model. — [Limitations](https://alignment.anthropic.com/2025/cheap-monitors)

**Anthropic, Constitutional Classifiers++ (arXiv 2601.04603)**
- Probe setup: linear probes on concatenated all-layer activations of Claude Sonnet 4, trained with softmax-weighted per-token loss and logit smoothing (window M=16) on soft labels from a fine-tuned classifier. They used about 25% of the exchange dataset: "training on more examples did not improve probe performance." — [§5.2](https://arxiv.org/abs/2601.04603)
- The probe beat the XS fine-tuned classifier and "almost matches" the Claude Haiku 4.5 fine-tuned classifier on attack success rate, with all systems calibrated to 0.1% refusals on WildChat. The probe's flag rate on benign scientific requests was higher. — [§5.2, Fig. 2a](https://arxiv.org/abs/2601.04603)
- Using all layers gave about 1.4% attack success rate. Every-second-layer and every-fourth-layer probes were worse. — [Fig. 2c](https://arxiv.org/abs/2601.04603)
- Removing both softmax weighting and smoothing gave the highest attack success rate. — [Fig. 2b](https://arxiv.org/abs/2601.04603)
- Cost: an all-layer probe on Gemma 3 27B costs about 377K FLOPs per token, against about 8B FLOPs per token for a Gemma 3 4B forward pass. — [§5.1](https://arxiv.org/abs/2601.04603)
- The probe plus S classifier ensemble beat either one alone and beat the XS+S classifier ensemble. Probe and classifier errors are less correlated than errors of two classifiers. — [§5.3, Fig. 3a and 3b](https://arxiv.org/abs/2601.04603)
- A probe-to-classifier cascade exceeded the S classifier's robustness at 100x lower compute. — [Fig. 3c](https://arxiv.org/abs/2601.04603)
- Production system (probe first stage, then a 0.55·probe + 0.45·classifier ensemble): 3.5% relative compute overhead vs 100% for the last-generation system, a 0.05% production refusal rate, and 5.5% of traffic escalated. — [§6, Table 1](https://arxiv.org/abs/2601.04603)

**McKenzie et al., "Detecting High-Stakes Interactions with Activation Probes" (arXiv 2506.10805)**
- Probes read layer 31 of 80 in Llama-3.3-70B. Of six aggregation types (Mean, Max, Last token, Rolling-max, Softmax, Attention), attention was best "though the improvement over Softmax and Mean is small." — [§2.1, Fig. 2](https://arxiv.org/html/2506.10805)
- Probes were "comparable to the medium (8B-12B) finetuned baselines." They beat 1B models, finetuned Gemma-3-12B, and prompted Gemma-3-12B and Llama-3.1-8B. Prompted Gemma-3-27B and Llama-3.3-70B and finetuned Llama-3.1-8B scored best. — [§2.2, Fig. 3](https://arxiv.org/html/2506.10805)
- At 1% FPR the best probe caught 43% of high-stakes cases vs about 55% for the best LLM baseline. — [§3](https://arxiv.org/html/2506.10805)
- The authors claim about 10⁶x compute savings, assuming the activations are already computed. — [Fig. 1](https://arxiv.org/html/2506.10805)
- Adding 32 real dev samples already improved the probe trained on synthetic data. — [Fig. 5](https://arxiv.org/html/2506.10805)
- A cascade of probe then LLM beat either component alone across compute budgets. — [Fig. 6](https://arxiv.org/html/2506.10805)

**Goldowsky-Dill et al., deception probes (arXiv 2502.03407)**
- The probe is L2-regularised logistic regression (λ=10) on layer 22 of 80 of Llama-3.3-70B-Instruct, mean-pooled over response tokens, trained on "Instructed-Pairs" contrastive data. — [§3.1, §3.2.1](https://arxiv.org/html/2502.03407)
- AUROC: Roleplaying 0.964, Insider Trading Report 0.999, Insider Trading Confirmation 0.974, Sandbagging 0.983. Recall at 1% FPR on Alpaca controls was above 96%. — [§4.1.1, §5.1](https://arxiv.org/html/2502.03407)
- Fragility:
  - Probing two layers later dropped recall to near 0 on both Insider Trading sets. — [§4.1.1, App. D.2](https://arxiv.org/html/2502.03407)
  - The probe partly tracks morality, so honest confessions can score as deceptive. — [§4.1.2](https://arxiv.org/html/2502.03407)

**Probe evidence on Qwen3.5-4B in an agent-monitor setting (Gleipnir)**
- On held-out programs under accusations, a linear probe on the LoRA-adapted Gleipnir 4B scored AUROC 0.950 to 0.957, while the model's own output scored 0.581 to 0.589. — [Gleipnir, App. G.3, Table 24](https://arxiv.org/html/2611.35673)
- A probe on unadapted Qwen3.5-4B fell to 0.658 under a specific accusation. — [App. G.3, Table 24](https://arxiv.org/html/2611.35673)
- On Gleipnir 27B the probe ranked accused programs in reverse (AUROC 0.025 and 0.044), and the authors have no explanation. — [App. G.3, Table 24](https://arxiv.org/html/2611.35673)
- App. H, the main probe comparison, was not read.

**Embedding-model classifiers and prompting with no training**
- Prompting only:
  - Llama2-7b base produced only malformed outputs zero-shot (AUPRC set to 0). Llama Guard zero-shot on ToxicChat reached 0.626. — [Llama Guard 1, §4.5.2](https://arxiv.org/abs/2312.06674)
  - Few-shot prompting of Llama Guard raised OpenAI-Mod AUPRC from 0.847 to 0.872. — [Table 4](https://arxiv.org/abs/2312.06674)
  - Zero-shot GPT-4 trailed trained guards in-domain: English response F1 0.805 vs 0.939 for Llama Guard 3-8B. — [Llama Guard 3-8B model card, Table 1](https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Guard3/8B/MODEL_CARD.md)
  - WildGuard-7B matched GPT-4 on its benchmarks, with prompt-harm average F1 86.1 vs 84.6. — [WildGuard, Table 3](https://arxiv.org/abs/2406.18495)
- Prompted 8B vs small fine-tuned models: the prompted 8B was more robust out-of-distribution and against jailbreaks, and over-flagged far less. — [arXiv 2610.33813, abstract](https://arxiv.org/abs/2610.33813)
- Unadapted Qwen3.5-4B read out with binary logits scored 0.618 Mean-OOD pAUROC@20, against 0.770 after LoRA distillation (Gleipnir 4B). — [Gleipnir, §5](https://arxiv.org/html/2611.35673)
- Small encoder models: Granite Guardian's authors point to Granite-Guardian-HAP-38M for "stricter cost and latency constraints." — [Granite Guardian, §7.1](https://arxiv.org/abs/2412.07724)
- ShieldGemma used BERT embeddings only for data subsampling (clustering), not as the classifier. — [ShieldGemma, Data Sub-Sampling](https://arxiv.org/abs/2407.21772)

### Inferences
- For this project the probe's big cost advantage does not apply. The guard is a separate model, so a probe on frozen Qwen3.5-4B still pays the full 4B forward pass. A probe saves training cost and time, not inference cost.
- A probe is still a cheap, strong baseline to run first. Extract all-layer (or several-layer) hidden states once for a few thousand examples, then fit logistic regression in seconds.
  - Mean pooling is the weakest option. Softmax- or attention-weighted pooling, or the last token of a prompt that ends in a question, is better. — [cheap-monitors, Results](https://alignment.anthropic.com/2025/cheap-monitors); [2506.10805, §2.1](https://arxiv.org/html/2506.10805)
  - If a probe roughly matches the LoRA model, that suggests the LoRA model is bottlenecked by data, not method.
- The probe-plus-classifier ensemble result (CC++ Fig. 3a) suggests averaging the LoRA guard's logit with a probe logit may give a free robustness gain.
- Probes are fragile to layer choice and can learn spurious features (2502.03407). Report recall at a low false-positive rate and check out-of-distribution data.

### Gaps
- No source compares probes vs LoRA vs head at about 4B scale on a few thousand agent-step examples.
- Gleipnir App. H (probe results) was not read.
- Embedding-model classifiers (sentence-embedding plus logistic regression, or a ModernBERT-style fine-tune) for agent-step safety: no direct primary evidence was found.
- The full gpt-oss-safeguard report (policy-in-prompt reasoning guard) could not be opened (network block), so the prompted-reasoning-guard comparison is unverified.

---

## Q3. Which training method did each guard model use (full FT vs LoRA, rank, learning rate, epochs, data size)?

### Takeaway
Most first-party guards report full SFT with low learning rates (1e-6 to 2e-6) and about 1 to 2 epochs, or a fixed step count, on about 10k to 90k examples. Newer guards often omit the method. Several newer agent guards add GRPO-style RL on top of SFT, or use RL alone, on a few thousand examples. The single closest recipe to this project is Gleipnir 4B: LoRA on Qwen3.5-4B, about 7.8k trajectories, one epoch, rank 128, with a token-logit readout. It shows LoRA plus a token readout at this data scale is a published, working recipe.

### Cited Findings (table)

| Guard | Base model, size | Method | Hyperparameters | Train data | Output / score | Source |
|---|---|---|---|---|---|---|
| Llama Guard 1 | Llama2-7b | Full SFT (no LoRA mentioned; 8xA100 80GB, model parallelism 1) | lr 2e-6, batch size 2, seq 4096, 500 steps ≈ 1 epoch | 13,997 prompts+responses, split 3:1 train/eval (≈10.5k train) | "safe"/"unsafe" first token, categories after | [§3.3, §3.4, Table 1](https://arxiv.org/abs/2312.06674) |
| Llama Guard 2 | Llama 3 8B | Fine-tune on relabelled LG1 data plus "hard samples" with flipped policies; method not stated | not stated | size not stated | first-token unsafe probability, 0.5 threshold | [LG2 model card](https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Guard2/MODEL_CARD.md) |
| Llama Guard 3-8B | Llama-3.1-8B pretrained | "fine-tuned"; full vs PEFT not stated | not stated | LG1 English data plus multilingual, tool-use and code-interpreter data; size not stated | first-token probability | [LG3-8B model card](https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Guard3/8B/MODEL_CARD.md) |
| Llama Guard 3-1B / 1B-INT4 | Llama 3.2 1B pretrained | Next-token CE fine-tuning. INT4 adds pruning (16→12 layers, MLP 8192→6400), QAT, unembedding pruning to 20 tokens, and distillation from Llama Guard 3-8B (+1.3 pp F1 vs standard fine-tuning) | not stated | LG English data plus multilingual human and synthetic | safe/unsafe tokens | [2411.17713, §2.1, §3](https://arxiv.org/abs/2411.17713) |
| Llama Guard 4 | 12B dense, pruned from Llama 4 Scout (shared expert kept; "no additional pre-training") | post-trained; method not stated | not stated | LG3-8B and LG3-11B-vision data plus multi-image and multilingual; text:multimodal ≈ 3:1; size not stated | "unsafe\nS9" text | [HF model card](https://huggingface.co/meta-llama/Llama-Guard-4-12B) |
| ShieldGemma | Gemma2 IT 2B / 9B / 27B | SFT (full implied; PEFT not mentioned) | TPUv5 lite, batch size 16, max seq 8k, lr 1e-6, 4k steps, best checkpoint on validation | 10,500 training examples (15k subsampled from about 134k raw via cluster-margin active learning) plus fairness expansion | Yes/No token, Eq. 1 | [Model Fine-Tuning; Data Sub-Sampling](https://arxiv.org/abs/2407.21772) |
| WildGuard | Mistral-7B-v0.3 | Full instruction-tuning with open-instruct | 4xA100 80GB, total batch 128, seq 4096, lr 2e-6 (swept 2e-5 to 1e-6), linear schedule, warmup 0.03, no weight decay, 2 epochs, about 5 h | WildGuardTrain 86,759 items | 3-line text verdicts | [App. B; §3.1](https://arxiv.org/abs/2406.18495) |
| Granite Guardian 3.0 | Granite 3.0 2B / 8B instruct | SFT (full implied) | Adam, lr 1e-6, grad accumulation 5, up to 7 epochs, best validation CE checkpoint. Instruct init beat base init | human-annotated HH-RLHF pairs (7,000 in phase 1 plus 1,000 uncertainty-selected) plus synthetic; total not stated | Yes/No, top-20 token aggregation | [§3.1, §4.2, §4.3](https://arxiv.org/abs/2412.07724) |
| Qwen3Guard-Gen | Qwen3 instruct 0.6B / 4B / 8B | "vanilla SFT", plus controversial-label building via strict/loose models and label distillation with Qwen3-32B teacher | not stated | over 1.19M samples | "Safety: Safe/Unsafe/Controversial" text | [§3.2, §3.3](https://arxiv.org/abs/2510.14276) |
| Qwen3Guard-Stream | Qwen3 0.6B / 4B / 8B | Classification heads on last hidden state, CE loss; whether the backbone is tuned is not stated in what I read | not stated | token-level labels from rollouts plus LLM judge | softmax heads | [§4.1, §4.3](https://arxiv.org/abs/2510.14276) |
| StepGuard (agent step) | Qwen3-4B-Instruct (4B) | Cold-start SFT, then Balance-GRPO; full vs LoRA not stated in the part read | not read (App. F) | 3K SFT plus 4K RL = 7K | label, risk category, unsafe step, rationale | [§5; App. C.1](https://arxiv.org/html/2608.24777) |
| Gleipnir (agent monitor) | 4B: Qwen3.5-4B; 27B: Qwen3.8-27B | LoRA, frozen BF16 base, BCE on teacher (Kimi K3) soft probabilities. 4B averages 3 adapters, then QAT distillation | rank 128, α 256, dropout 0, attention+MLP projections, AdamW lr 5e-5, 3% warmup, batch size 32, 245 updates (1 epoch), 1x B200, about 1 h (4B) / 4.5 h (27B) | 7,836 trajectories (8,688 before filter) | σ(z₁−z₀) over tokens "1"/"0" | [§3.1 to §3.3; App. D Table 14](https://arxiv.org/html/2611.35673) |
| ToolSafe TS-Guard (agent step) | Qwen2.5-7B-Instruct | GRPO RL only (SFT and SFT+RL were ablations; RL-only generalised best); full vs LoRA not stated | lr 1e-6, KL 0.001, 10 epochs, batch 256, 16 rollouts, 8x H20 96GB, verl | TS-Bench-train 2,193 | reasoning plus verdict | [§4.1, §6.1, Table 2, App. F](https://arxiv.org/html/2601.10156) |
| AgentDoG (agent trajectory) | Qwen3-4B-Instruct-2507, Qwen2.5-7B-Instruct, Llama3.1-8B-Instruct | standard SFT (NLL); full vs LoRA not stated | lr 1e-5; epochs and batch not stated | over 100k synthesized trajectories, about 52% kept after QC; training count not stated | binary safe/unsafe plus fine-grained taxonomy lines | [§3.2.3, §3.3](https://arxiv.org/html/2601.18491) |
| gpt-oss-safeguard | UNVERIFIED (report blocked) | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | not opened |

Other relevant findings:
- **Base model choice matters little compared with data.** WildGuardTrain on six different 7 to 8B bases varied little: prompt-harm public average F1 85.9 to 87.0. — [WildGuard, App. F.1, Table 17](https://arxiv.org/abs/2406.18495)
- **Data scaling at roughly this project's size.** Gleipnir trained Qwen3.5-9B on nested subsets of 204, 504, 996, 2,004, 4,008 and 8,688 trajectories, scoring Mean-OOD 0.699, 0.708, 0.811, 0.791, 0.837 and 0.823. Gains were not monotonic, with one run per size. — [Gleipnir, App. C.4, Table 9](https://arxiv.org/html/2611.35673)
- **Soft teacher labels beat hard labels for the 4B monitor:** Mean-OOD 0.716 to 0.792. — [Gleipnir, §3.3](https://arxiv.org/html/2611.35673)
- **Starting from a safety-tuned checkpoint helps further fine-tuning.** Llama Guard reached the performance of Llama2-7b trained on 100% of ToxicChat using only 20% of it. — [Llama Guard 1, §4.5.2, Fig. 3](https://arxiv.org/abs/2312.06674)
- **Instruct beats base as the starting point.** Granite Guardian's instruct initialisation beat base, which the authors attribute to prior safety training. — [Granite Guardian, §4.2](https://arxiv.org/abs/2412.07724)

### Inferences
- Answer to "Is LoRA the best way?": LoRA is a defensible, published choice at this data scale and budget. The closest analogue, Gleipnir 4B on the same Qwen3.5-4B, uses exactly LoRA plus a token-logit readout on about 7.8k examples, in about 1 GPU-hour. Full fine-tuning is what most large first-party guards report, but they had 10k to 1.19M examples and multi-GPU hardware.
- Bigger levers than LoRA vs other methods, from the evidence above:
  1. Learning rate, and a matched learning-rate search if comparing to full FT (2610.33813).
  2. The training target: soft labels from a stronger teacher (Gleipnir §3.3), or a short rationale after the verdict (2610.33813).
  3. Data quality and coverage: WildGuard ablations and base-model invariance.
  4. Starting from an instruct or safety-tuned checkpoint rather than a base model. Granite and StepGuard both started from instruct models, and AgentDoG started from Qwen3-4B-Instruct-2507.
- A cheap evaluation matrix fits the A100 budget:
  - Prompted Qwen3.5-4B (no training) as a floor.
  - A logistic probe on frozen hidden states.
  - LoRA plus a sequence-classification head.
  - The current generative LoRA with a two-token readout.
  - Optionally, the probe and LoRA logits averaged.
- GRPO-based recipes (StepGuard, TS-Guard) cost far more compute (8x H20 for TS-Guard). On one A100 they are probably a stretch goal, not the main path.

### Gaps
- Full FT vs LoRA, and exact epochs, are not stated for Llama Guard 2, 3 and 4, Qwen3Guard, StepGuard (App. F not read), ToolSafe and AgentDoG.
- Training data sizes for Llama Guard 2, 3 and 4 and for Granite Guardian (total) are not published in the sources opened.
- gpt-oss-safeguard was not verified: cdn.openai.com is blocked in this session's network settings and must be allowed to open the technical report.
- The Hugging Face model cards for ShieldGemma, Granite Guardian 3.x and Qwen3Guard were not opened separately; their papers were used instead.
