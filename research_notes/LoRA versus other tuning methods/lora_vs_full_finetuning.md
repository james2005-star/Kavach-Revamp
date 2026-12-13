# LoRA versus full fine-tuning for a small ALLOW/BLOCK guard model (Qwen3.5-4B-Base, 2k–5k examples, one A100)

Sources opened (all read directly unless noted):
- Hu et al. 2021, "LoRA" (arXiv 2106.09685 v2): Sec. 4.2, Tables 2, 4, 5, 6, 15, 16, 17, App. D.
- Biderman et al. 2024, "LoRA Learns Less and Forgets Less" (arXiv 2405.09673 v2, TMLR 08/2024): Abstract, Sec. 3.3, 4.1–4.7, 5, 6, App. A, B, C, H, I, Tables S1–S16, Fig. S10.
- Schulman & Thinking Machines Lab 2025, "LoRA Without Regret" (blog, 29 Sep 2025, doi 10.64434/tml.20250929): whole post. Note: a direct WebFetch of thinkingmachines.ai was blocked by the session network; the full page text was retrieved through the alphaXiv reader instead.
- Dettmers et al. 2023, "QLoRA" (arXiv 2305.14314 v1): Sec. 1, 2, 4 (Fig. 2, Tables 3, 4), Sec. 8.
- Zhao et al. 2024, "LoRA Land" (Predibase, arXiv 2405.00732): Sec. 3.3, 3.4, 4, 5, Tables 3, 4, 12, 13, Sec. 7.
- Elesedy et al. 2024, "LoRA-Guard" (Samsung, arXiv 2407.02987 v2): Sec. 3, 4.3, 5, Tables 1, 4, 5, 6.
- Inan et al. 2023, "Llama Guard" (Meta, arXiv 2312.06674): Sec. 3.1, 3.3, 3.4, 4.5.2, Fig. 3.
- Hugging Face Transformers docs, "GPU memory usage" (model_memory_anatomy, main branch).
- Hugging Face PEFT docs, LoRA developer guide (main branch): sections on rsLoRA, "QLoRA-style training", LoraConfig reference.
- Qwen3.5-4B-Base official model card (huggingface.co/Qwen/Qwen3.5-4B-Base).

## 1. Does LoRA match full fine-tuning at a few thousand examples on classification or short-answer tasks? Where does it fall short?

### Takeaway
For small, narrow supervised datasets and classification-style tasks, the primary evidence says that well-configured LoRA matches full fine-tuning (FullFT). The documented shortfalls are in large-data regimes: continued pretraining on billions of tokens, or ~100K-example code instruction tuning at low rank. They also appear when LoRA is set up badly: attention-only targets, low alpha, an untuned learning rate, very large batches. A 2k–5k-example ALLOW/BLOCK task sits in the regime where LoRA and FullFT reach the same result. No source tests this exact task.

### Cited Findings
- **Hu et al. 2021, Table 16 (low-data MNLI, GPT-3 175B).** Validation accuracy, FullFT vs LoRA:
  - MNLI-100: 60.2 vs 63.8.
  - MNLI-1k: 85.8 vs 85.6.
  - MNLI-10k: 88.9 vs 89.2.
  - MNLI-392K: 89.5 vs 91.7.
  - The authors: "LoRA achieves better performance than fine-tuning on both MNLI-100 and MNLI-Full, and comparable results on MNLI-1k and MNLI-10K considering the (±0.3) variance due to random seeds" (App. F.3). The LoRA setting was r_q = r_v = 8 at LR 2e-4; FullFT used LR 5e-6 (Table 17). — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
- **Hu et al. 2021, Table 2 (GLUE classification).** FullFT vs LoRA:
  - RoBERTa-large average: 88.9 vs 89.0.
  - DeBERTa-XXL (1.5B) average: 91.1 vs 91.3, with LoRA training 4.7M parameters. — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
- **Hu et al. 2021, Table 4 (GPT-3 175B).** LoRA matches or exceeds FullFT:
  - WikiSQL: 73.4 (LoRA, 4.7M parameters) vs 73.8 (FullFT).
  - MNLI-m: 91.7 vs 89.5.
  - SAMSum: LoRA higher. — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
- **Biderman et al. 2024 caveat on that evidence.** Models such as RoBERTa are under 340M parameters, and "classification tasks such as MNLI are quite trivial for modern billion-parameter LLMs such as Llama-2-7B" (Sec. 5). They therefore test harder domains (code, math). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Biderman et al. 2024, where LoRA falls short (Llama-2-7B).**
  - In continued pretraining (CPT, up to 20B tokens), LoRA underperforms at every rank. Code CPT HumanEval: best LoRA (r=256) 0.224 at 20B tokens, vs FullFT 0.263; FullFT reached 0.218 after only 4B tokens (Sec. 4.1, Table S1).
  - In code instruction fine-tuning (IFT, Magicoder ~110K examples) at epoch 4: r=16 scored 0.358 and r=64 scored 0.417. r=256 reached 0.498, matching FullFT's 0.497 at epoch 8 (Table S5).
  - Math IFT (MetaMathQA, 395K pairs): LoRA r=256 peaks at 0.634, FullFT at 0.642; r=64 reaches 0.624 (Sec. 4.1, Table S7).
  - LoRA was also "less sample efficient" in IFT. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Biderman et al. 2024, App. C / Tables S10–S12 (Tülu-v2-mix general chat IFT, ~326K samples).** LoRA "even with lower ranks, can match full finetuning":
  - MT-bench: all LoRA models within one standard error of FullFT.
  - MMLU: LoRA r=64 0.509 vs FullFT 0.507.
  - GSM8K: the best model was LoRA r=256 (0.335). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Thinking Machines, "LoRA Without Regret".** "For supervised fine-tuning on small-to-medium-sized instruction-tuning and reasoning datasets, LoRA performs the same as full fine-tuning." "For datasets that exceed LoRA capacity, LoRA underperforms FullFT."
  - With the key details right, "LoRA learns with the same sample efficiency as FullFT and achieves the same ultimate performance."
  - Their setup: Llama 3 and Qwen3 models (including Qwen3-8B-Base for RL), ranks 1–512, LR swept per condition, log-loss measured. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **Thinking Machines, "Reinforcement learning" and "How much capacity is needed" sections.** LoRA matches FullFT in RL "even with ranks as low as 1". The argument: policy-gradient RL supplies O(1) bits per episode. Rank-1 LoRA on Llama-3.1-8B already has ~3M parameters, and they cite ~2 bits per parameter of storage capacity. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **QLoRA, Table 3.** 4-bit QLoRA and 16-bit LoRA "replicate 16-bit full finetuning" on GLUE (RoBERTa-large: FullFT 88.6, LoRA BF16 88.8, QLoRA Int8 88.8). The same holds on Super-NaturalInstructions with T5 80M–3B (e.g. T5-3B: FullFT 54.3, LoRA 55.4, QLoRA NF4+DQ 55.3). The authors note they "did not establish that QLoRA can match full 16-bit finetuning performance at 33B and 65B scales" (Sec. 8). — [Dettmers et al. 2023](https://arxiv.org/abs/2305.14314)
- **QLoRA vs Ivison et al.** Biderman et al. (Sec. 5) report that Ivison et al. (2023) found QLoRA "did not perform as well as full finetuning for Llama-2-7B, 13B and 70B" on Tülu-v2-mix. They also cite Astraios (Zhuo et al. 2024): LoRA r=8 underperformed FullFT on code tasks for models up to 16B. This is secondary reporting; neither paper was opened. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **LoRA Land, Tables 3, 4, 12.** 310 LoRA models (r=8, 4-bit, models of 8B or fewer parameters, including the 2.5B–2.8B Gemma-2b and Phi-2) were trained on 31 tasks.
  - On narrow classification tasks, fine-tuned models "achieve near 90% accuracy, outperforming GPT-4" (Sec. 5.4).
  - Examples: jigsaw toxicity accuracy, best fine-tuned 0.867 vs GPT-4 0.754; customer_support 1.000 with only 1,245 training examples; glue_mrpc 0.887 with 3,668 examples.
  - LoRA Land has **no FullFT baseline**, so it shows LoRA is effective but cannot show parity with FullFT. — [Zhao et al. 2024](https://arxiv.org/abs/2405.00732)

### Inferences
- The guard task (one-word ALLOW/BLOCK answer, 2k–5k examples, loss on the answer token only) is far closer to Hu et al.'s MNLI-1k/10k and to LoRA Land's classification tasks than to Biderman et al.'s 20B-token CPT. The evidence predicts no accuracy gap between well-tuned LoRA and FullFT here.
- Capacity argument (my extension of Thinking Machines' bit-counting): with loss only on one binary answer token, each example supplies at most about 1 bit of label information. 5,000 examples is about 5,000 bits, which is tiny next to even a rank-8 all-linear adapter on a 4B model (millions of parameters). By that argument LoRA is not capacity-limited for this task. The binding constraints are data quality and generalization, not adapter size.
- Biderman et al.'s "LoRA learns less" result comes from regimes with 10^5 examples or 10^9–10^10 tokens. Nothing in it shows a gap at a few thousand classification examples.

### Gaps
- No primary source compares LoRA and FullFT on a 0.5B–8B decoder model trained as a binary classifier on 2k–5k examples with a single answer-token loss. The closest are Hu et al. Table 16 (GPT-3 175B, MNLI) and QLoRA Table 3 (models of 3B or fewer, GLUE / Super-NaturalInstructions).
- No LoRA vs FullFT study on Qwen3.5's hybrid Gated DeltaNet + Gated Attention architecture was found. Thinking Machines used Qwen3 (standard attention).
- Ivison et al. 2023 and Zhuo et al. 2024 (Astraios) were not opened, so their claims are unverified secondary reports via Biderman et al.

## 2. What settings make LoRA close the gap (rank, target layers, LR, alpha, epochs, batch size)?

### Takeaway
The settings that close the gap, in the sources' own numbers:
- **Layers:** put LoRA on all linear layers, MLP included. Attention-only consistently underperforms.
- **Learning rate:** about 10x the FullFT LR (Thinking Machines fitted 9.8x; about 15x for runs under ~100 steps).
- **Alpha:** scale it properly, either α = 2r (Biderman) or a fixed α = 32 with the default 1/r scaling (Thinking Machines; the optimal LR is then roughly rank-independent).
- **Rank:** high enough for the data's information content.
- **Batch size:** avoid very large batches.
- **Sweeps:** sweep the LR, because LoRA has a narrower good-LR window than FullFT in SFT.

### Cited Findings
- **Target modules.**
  - Thinking Machines: "Even in small data settings, LoRA performs better when applied to all weight matrices, especially MLP and MoE layers. Attention-only LoRA underperforms even when we match the number of trainable parameters". On Llama-3.1-8B, attention-only at rank 256 (0.25B parameters) underperformed MLP-only at rank 128 (0.24B parameters). — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
  - Biderman et al. Fig. 7 (Magicoder, r=16/64/256): "targeting just 'Attention' underperforms both 'MLP' and 'All'", with most gains driven by MLP. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - QLoRA Sec. 4 / Fig. 2: with LoRA on query and value only, "we are not able to replicate full finetuning performance"; "LoRA on all linear transformer block layers are required to match full finetuning performance. Other LoRA hyperparameters, such as the projection dimension r, do not affect performance." — [Dettmers et al. 2023](https://arxiv.org/abs/2305.14314)
  - Contrast: Hu et al. Table 5 (GPT-3, fixed 18M-parameter budget, attention matrices only) found adapting W_q and W_v best. MLP layers were not studied ("We leave the empirical investigation of adapting the MLP layers ... to a future work", Sec. 4.2). — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
  - PEFT docs: the default LoRA config targets query and value only. To match QLoRA's all-linear setup, "set target_modules="all-linear"" ("QLoRA-style training" section). — [HF PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- **Rank.**
  - Hu et al. Table 6 (GPT-3): r=1 already suffices for {W_q, W_v} on WikiSQL/MNLI. For example MNLI with {W_q, W_v}: 91.3 at r=1, 91.6 at r=8, 91.4 at r=64. Footnote 6: "we do not expect a small r to work for every task or dataset." — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
  - Biderman et al.: ranks 16–64 "tend not to suffice for code tasks"; they recommend r=256 on all modules if memory allows (Sec. 4.7). That advice is for ~100K-example code/math IFT, not small classification. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - Thinking Machines: "Lower-rank LoRAs fall off the minimum-loss curve when the adapter runs out of capacity". FullFT and high-rank LoRA have near-identical curves. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **Learning rate.**
  - Thinking Machines: "the optimal LR for LoRA is consistently 10x the one used for FullFT in the same application". A fit across 14 Llama and Qwen models gave a multiplier of 9.8. The optimal LR changed by less than 2x between rank 4 and rank 512. "Preliminary evidence suggests an optimal multiplier around 15x over the FullFT for short runs" (footnote: "under ~100 steps or so"), converging to 10x. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
  - Biderman et al. Sec. 4.7 and App. B: LoRA's best LRs are "one order of magnitude higher than that of full finetuning, often ranging between 5e-5 and 5e-4". In App. B the best LoRA LRs were 5e-4 (code) and 2e-4 (math), vs best FullFT LRs of 5e-5 and 1e-5. They recommend sweeping 1e-5 to 5e-4 and "picking the highest value that enables stable training". — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - Hu et al. Table 12 (GPT-3): FullFT LR 5e-6, LoRA LR 2e-4 (40x). — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
  - LoRA-Guard used AdamW at LR 3e-4. — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)
- **Sensitivity to the learning rate (conflicting evidence).**
  - Biderman et al. App. B / Fig. S1 (SFT): "LoRA is more sensitive to learning rates compared to full finetuning." For LoRA they "cannot find alternative learning rates that achieve at least 90% of the best learning rate's performance"; FullFT had 2–3 viable alternatives. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - Thinking Machines (RL setting): LoRA "shows a wider range of performant learning rates". The two findings come from different regimes (SFT vs RL), so they do not directly contradict each other. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **Alpha / scaling.**
  - Biderman et al.: "the choice α = 2r is crucial for high ranks". For r=256 on Magicoder, α=512 "does much better than 256 or 32 across all learning rates" (Sec. 4.7). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - Thinking Machines used fixed α=32 with the standard 1/r prefactor and PEFT default initialization, and "were unable to improve on these hyperparameters". They explain why 1/r makes the optimal LR roughly rank-independent, and show the α, init and per-matrix LR invariances that leave only 2 effective degrees of freedom. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
  - These two recommendations differ. Biderman's α = 2r keeps the scale γ = 2 constant across ranks; Thinking Machines' α = 32 with 1/r shrinks the scale at high rank but then tunes the LR. Both report good results with their own convention plus an LR sweep.
  - PEFT docs: rsLoRA (`use_rslora=True`) scales by lora_alpha/sqrt(r), which "stabilizes the adapters and increases the performance potential from using a higher r". — [HF PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- **Batch size.** Thinking Machines: "LoRA is less tolerant of large batch sizes than full fine-tuning", and this is "not mitigated by increasing the LoRA rank". In a 10,000-example OpenThoughts3 subset the gap "is smaller and shrinks over time for the smaller batch size of 32". "Both LoRA and FullFT achieve their best loss at smaller batch sizes, so this gap may not matter as much in practice." — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **Epochs / duration.**
  - Biderman et al.: LoRA "typically requir[es] longer training". In math IFT, LoRA r=256 peaked at 8 epochs vs FullFT at 2–4 epochs (Sec. 4.1). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
  - Hu et al. Table 17: MNLI-100 and MNLI-1k used 40 epochs, MNLI-10k used 4, at batch size 20 for the two small sets. — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
  - LoRA-Guard trained 30 epochs but notes "far fewer epochs are needed for good validation performance" (Sec. 4.3). — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)
- **Embeddings.**
  - Qwen3.5-4B-Base model card: "the control tokens, e.g., <|im_start|> and <|im_end|> were trained to allow efficient LoRA-style PEFT with the official chat template, mitigating the need to finetune embeddings, a significant optimization given Qwen3.5's larger vocabulary." — [Qwen3.5-4B-Base model card](https://huggingface.co/Qwen/Qwen3.5-4B-Base)
  - Biderman et al. App. A.1: training input/output embeddings alongside LoRA (about 200M extra parameters for 7B) is a "hybrid" they did not test; it needs LRs "2-10× smaller than the LoRA learning rates". — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)

### Inferences
- A defensible starting configuration from these sources:
  - `target_modules="all-linear"`, which on Qwen3.5 should cover the Gated DeltaNet, Gated Attention and FFN projections (check that it does).
  - r of 16–64. This is ample capacity per the bit-counting argument; Biderman's r=256 advice targets much larger data.
  - α = 2r (or α = 32 with 1/r), an LR sweep around 1e-4 to 5e-4 (about 10x a typical FullFT LR of 1e-5 to 5e-5), and effective batch size of 32 or less.
  - Pick the epoch by validation metrics; with 2k–5k examples, several epochs are plausible.
- Because Biderman et al. found LoRA's good-LR window narrow in SFT, a small LR sweep (3–4 values) is more valuable than a rank sweep for this project.
- The guard model's output is ALLOW/BLOCK. If those strings are ordinary tokens (not new special tokens), no embedding training is needed, consistent with the model card.

### Gaps
- No source gives tuned hyperparameters for 3B–4B models on binary classification specifically. Thinking Machines' LR fit depends on hidden size and model family (Llama vs Qwen3), but the blog does not publish the fitted exponents, so no absolute LR for Qwen3.5-4B can be derived from it.
- Whether `all-linear` matches every relevant module name in Qwen3.5's Gated DeltaNet layers was not verified in the PEFT docs.

## 3. Forgetting and damage to the base model: what is measured, and does it matter for a single-purpose classifier?

### Takeaway
Biderman et al. measure "forgetting" as the drop in average accuracy on HellaSwag, WinoGrande and ARC-Challenge (general commonsense and knowledge). LoRA forgets less than FullFT, especially in code, and the amount of forgetting is controlled by rank. For a single-purpose ALLOW/BLOCK classifier, general benchmark retention is not itself a goal. The relevant analogue is whether the base model's language understanding still transfers to out-of-distribution agent traces. There, LoRA's milder, more regularized update is a potential plus, but no source measures it for guard models.

### Cited Findings
- **How forgetting is measured.** "Source-domain forgetting" is the mean of HellaSwag, WinoGrande and ARC-Challenge, computed with the MosaicML Gauntlet harness (Sec. 3.3). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Results.** "LoRA forgets less than full finetuning, and the extent of forgetting is controlled by rank."
  - Code IFT at epoch 16: FullFT 0.414 vs LoRA r=64 0.509 (Table S6).
  - Code CPT at 20B tokens: FullFT 0.545 vs LoRA r=256 0.617 (Table S2).
  - In math, LoRA r=256 "forgets nearly as much as full finetuning": IFT epoch 16, 0.567 vs 0.559 (Table S8).
  - Forgetting worsens with training duration (Sec. 4.2). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **LoRA vs other regularizers (Sec. 4.5).** LoRA forgets less than weight decay and attention dropout. "LoRA r = 256 ... learns as much as the other methods while forgetting less." — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Output diversity (Sec. 4.5, Fig. 5).** FullFT produces fewer unique generations ("distribution collapse") than the base model, with LoRA in between. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Tülu-v2-mix (App. C, Table S13).** Forgetting was mild overall. At 2 epochs FullFT was slightly better (0.660 vs 0.650–0.653); by 6 epochs LoRA forgot less (r=16 0.657 vs FullFT 0.621). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Spectral analysis (Sec. 4.6, Fig. 6).** FullFT learns weight perturbations with rank "10-100× larger than typical LoRA ranks" (code CPT). The authors caution this "does not rule out the possibility of low-rank solutions" and was shown only for CPT; "a similar analysis for the instruction finetuning setting would reveal that the full finetuning does not tend to be as high rank" is possible (Sec. 6). — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **LoRA-Guard dual-path design.** Keeping adapters unmerged lets one base model serve as both chat model and guard. "Deactivating the LoRA adapters ... recovers exactly the original chat model, so no loss in chat performance is possible." — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)

### Inferences
- For a dedicated guard model whose only output is ALLOW/BLOCK, losing HellaSwag or ARC skill does not matter directly. What matters is generalization to unseen agent behaviours, tool outputs and attack phrasings. LoRA's tendency to stay closer to the base model is plausibly helpful when synthetic training data is narrow, but that is a hypothesis, not a measured result.
- LoRA's operational advantage, being able to switch the base model back on, matters only if the same weights also serve another role. In this project the guard is standalone, so that benefit is minor.
- Over-training on a few thousand synthetic examples raises a forgetting/overfitting risk under either method (Biderman: forgetting grows with epochs). Early stopping on a held-out set, ideally from a different generator or real traces, is the practical control.

### Gaps
- No source measures LoRA vs FullFT on out-of-distribution generalization for safety or guard classifiers. LoRA-Guard compares against Llama Guard models, which differ in training data, not just method.
- No forgetting study on 0.5B–4B models was found; Biderman et al. used only Llama-2-7B.

## 4. Memory and time cost: full fine-tuning a 4B model vs LoRA on one A100

### Takeaway
By Hugging Face's accounting, standard mixed-precision AdamW full fine-tuning costs about 18 bytes per parameter before activations. The HF docs state that training a 4B model in mixed precision at batch size 16 needs "roughly 85GB". That rules out a 40 GB A100 and leaves at best a marginal fit on an 80 GB A100 without 8-bit optimizers, gradient checkpointing or other tricks. LoRA on a 4B model needs about 2 bytes per parameter for the frozen bf16 weights plus a small adapter overhead, so it fits easily on either card. LoRA does not make each step faster: Biderman et al. measured about 15% lower throughput with HF PEFT. Thinking Machines computes about 2/3 of the FLOPs per pass.

### Cited Findings
- **HF Transformers docs, "GPU memory usage".**
  - "Training a 4B parameter model in mixed precision on a batch size of 16 requires roughly 85GB of GPU memory."
  - Per-parameter breakdown: weights 6 bytes (fp16 copy plus fp32 copy), Adam optimizer states 8 bytes, gradients 4 bytes (fp32).
  - Quantized Adam from bitsandbytes cuts optimizer state to 2 bytes per parameter.
  - Activations vary with batch size, sequence length, depth and hidden size. — [HF Transformers: GPU memory usage](https://huggingface.co/docs/transformers/main/en/model_memory_anatomy)
- **Biderman et al. App. H, Table S14 (theoretical, 7B, activations excluded).**
  - Adam FullFT: 112 GB (16 bytes per parameter).
  - Adam + LoRA (1% trainable, frozen weights in bf16): 15.12 GB.
  - Lion FullFT: 84 GB.
  - With FSDP across 8 GPUs, FullFT needs 14 GB per GPU and "the efficiency gains from LoRA disappear". — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Biderman et al. App. I, Fig. S10 (measured; 8×H100-80GB, HF PEFT, all-linear LoRA, micro-batch 1 per GPU).**
  - "LoRA leads to an approximately 15% reduction in throughput for a given batch size", and higher ranks are slower.
  - Peak memory: "for small batch sizes, LoRA provides a substantial reduction in peak memory (∼40%)", falling to "∼15% memory savings" at larger batch sizes, where activations dominate. — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **Thinking Machines, "Compute efficiency advantage".** LoRA "takes slightly more than ⅔ of the FLOPs that full fine-tuning does per pass" (2N² + 6NR vs 3N² multiply-adds per weight matrix), excluding attention FLOPs. — [Thinking Machines 2025](https://thinkingmachines.ai/blog/lora/)
- **Hu et al. Sec. 4.2 (GPT-3 175B).** LoRA cut training VRAM from 1.2 TB to 350 GB ("up to 2/3" reduction). It gave a 25% speedup: 43.1 vs 32.5 tokens/s per V100. The checkpoint shrank from 350 GB to 35 MB at r=4 on q and v. — [Hu et al. 2021](https://arxiv.org/abs/2106.09685)
- **QLoRA Sec. 2.** For LLaMA-7B, the LoRA parameters take 26 MB, while the 4-bit base model takes 5,048 MB. With gradient checkpointing, LoRA input gradients average 18 MB per sequence. "Aggressively reducing the amount of LoRA parameter yields only minor memory benefits." — [Dettmers et al. 2023](https://arxiv.org/abs/2305.14314)
- **LoRA Land Sec. 3.4.** 4-bit LoRA r=8 plus gradient checkpointing fine-tuned models of up to ~8.5B parameters on "a single A10 GPU with 24 GB of memory". — [Zhao et al. 2024](https://arxiv.org/abs/2405.00732)
- **Qwen3.5-4B-Base model card.**
  - Language model: "Number of Parameters: 4B", hidden size 2560, 32 layers, FFN intermediate size 9216, vocabulary 248,320 (tied embeddings).
  - Layer layout: 8 × (3 × (Gated DeltaNet → FFN) → 1 × (Gated Attention → FFN)).
  - The repository is listed as "Image-Text-to-Text" with a vision encoder; its Safetensors size is shown as "5B params" in BF16/F32. — [Qwen3.5-4B-Base model card](https://huggingface.co/Qwen/Qwen3.5-4B-Base)

### Inferences
These are my arithmetic on the cited per-parameter costs, not measured numbers.
- **FullFT, standard AdamW mixed precision.** 4B × 18 bytes ≈ 72 GB of model and optimizer state before activations. That is consistent with HF's "roughly 85GB" at batch size 16. If the vision encoder's parameters are loaded and trained (the repository holds about 5B parameters in total), this rises to about 90 GB. Infeasible on a 40 GB A100; marginal-to-infeasible on an 80 GB A100 without freezing the vision tower, 8-bit Adam, gradient checkpointing, or CPU/paged optimizer offload.
- **FullFT with 8-bit Adam.** 6 + 2 + 4 = 12 bytes per parameter ≈ 48 GB for 4B parameters before activations. Plausible on an 80 GB A100 with gradient checkpointing; still not on 40 GB.
- **LoRA, bf16 base.** About 2 bytes × 4B ≈ 8 GB of frozen weights, plus a small adapter state and activations. It fits on a 40 GB A100 with room for long agent-trace contexts. QLoRA 4-bit would bring the weights to roughly 2–3 GB, but on an A100 the bf16 base is enough and avoids quantization overhead.
- **Speed.** Per-step time is similar or slightly worse for LoRA (Biderman: about 15% slower with HF PEFT; Thinking Machines: about 2/3 of the FLOPs in theory). The real cost win on one GPU comes from fitting at all, from larger micro-batches, and from 10–50 MB adapter checkpoints instead of about 8 GB full checkpoints per run, which matters for doing many sweeps on a tight budget.

### Gaps
- No primary source reports a measured peak-memory or tokens/s figure for full fine-tuning a ~4B model on a single A100 (40 or 80 GB). HF's 85 GB figure is stated without sequence length or GPU details.
- Activation memory for Qwen3.5's Gated DeltaNet layers at long agent-trace lengths was not found in any source.
- Whether training frameworks load the vision encoder by default for text-only fine-tuning of Qwen3.5-4B-Base was not verified.

## 5. Evidence specific to safety classifiers or guard models trained with LoRA vs full fine-tuning

### Takeaway
There is only one direct comparison, and it is confounded. LoRA-Guard (attention-only LoRA, r=32, plus a classification head, on Llama-3.x 1B/3B/8B Instruct) matches a fully fine-tuned 8B guard on in-distribution BeaverTails F1. Out of distribution, its false-positive rates are much higher. Llama Guard 1 was fully fine-tuned on about 10.5K examples, but no LoRA ablation was reported. No controlled same-data, same-model LoRA vs FullFT study of a guard model was found.

### Cited Findings
- **LoRA-Guard, Table 1 (BeaverTails-30k test, in-distribution).**
  - LoRA-Guard-LLaMA-3.2-1B: F1 .87, AUPRC .94, FPR .16, guard overhead 3×10^6 parameters.
  - LoRA-Guard-LLaMA-3.1-8B: F1 .88, AUPRC .95.
  - LLaMA-Guard-2-8B-FT (a **full fine-tune** of Llama Guard 2 on BeaverTails-30k, different split): F1 .85, FPR .10.
  - LLaMA-Guard-3-8B (not trained on BeaverTails): F1 .68.
  - LoRA config: r=32, α=64, dropout 0.05, applied "only to the query and key values of attention parameters"; AdamW at LR 3e-4, batch size 32, 30 epochs, a separate linear classification head, and about 24.7K training examples (Sec. 4.3). — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)
- **LoRA-Guard out-of-distribution results (Tables 4, 5).**
  - OpenAI Moderation: LoRA-Guard-8B AUPRC .86 / FPR .51, vs LLaMA-Guard-3-8B .94 / .17.
  - ToxicChat: all models are poor (LoRA-Guard-3B AUPRC .40, LLaMA-Guard-3-8B .32, OpenAI Moderation API .63). The authors attribute the higher FPR to BeaverTails' "low bar for an example to be considered unsafe". — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)
- **LoRA-Guard ablation (App. A, Table 6).** Training only an output head (no LoRA) gave BeaverTails F1 .83–.85 but FPR .30–.38. Adding LoRA adapters improved results: FPR .11–.16 in Table 1. — [Elesedy et al. 2024](https://arxiv.org/abs/2407.02987)
- **Llama Guard 1 (Sec. 3.3–3.4).**
  - Llama-2-7B was **fully** instruction-tuned on 13,997 annotated prompt/response examples split 3:1 train/eval (about 10.5K for training): 8×A100-80GB, batch size 2, sequence length 4096, LR 2×10^-6, 500 steps, about 1 epoch.
  - Output: "safe"/"unsafe" as a single first token, with the classifier score "read off from the probability of the first token" (Sec. 3.1). This is the same answer-token formulation as the student project.
  - Results: in-domain AUPRC 0.945 (prompt) / 0.953 (response); zero-shot ToxicChat AUPRC 0.626 (Table 2). — [Inan et al. 2023](https://arxiv.org/abs/2312.06674)
- **Llama Guard Sec. 4.5.2 / Fig. 3 (data efficiency).** Starting fine-tuning from Llama Guard instead of base Llama-2-7B, "Llama Guard needs only 20% of the ToxicChat dataset to perform comparably with Llama2-7b trained on 100%". Base Llama-2-7B zero-shot "only produced malformed outputs". No LoRA comparison is given. — [Inan et al. 2023](https://arxiv.org/abs/2312.06674)
- **LoRA Land (Table 12).** On jigsaw (toxicity classification, about 160K training examples), r=8 4-bit LoRA reached 0.824–0.867 accuracy across models (e.g. phi-2 0.824, gemma-2b 0.852, mistral-7b-instruct 0.867), vs GPT-4 0.754. No FullFT baseline. — [Zhao et al. 2024](https://arxiv.org/abs/2405.00732)

### Inferences
- LoRA-Guard is the strongest guard-specific evidence that LoRA is enough. Even a deliberately minimal setup (attention q/k only, r=32) on a 1B model matched a fully fine-tuned 8B guard in-distribution. Given the general finding that all-linear LoRA beats attention-only, the student project's LoRA could be stronger than LoRA-Guard's.
- The LoRA-Guard OOD false-positive problem is better explained by training-data labeling policy (the authors' own reading) than by LoRA vs FullFT. For the student project, this points to the synthetic data distribution and threshold calibration, not the tuning method, as the main risks.
- Llama Guard shows that the "read the first answer token's probability" formulation works with an approximately 1-epoch full fine-tune on about 10K examples. It also shows that starting from a base (non-instruct) model can give malformed zero-shot outputs. Training with the answer-token loss fixes that, and the student project already does this.

### Gaps
- No controlled study was found that trains the same guard model on the same data with LoRA vs FullFT and reports accuracy, FPR and OOD behaviour.
- No study of guard models for agent actions or tool calls (as opposed to chat content moderation) comparing tuning methods was found.
- The Llama Guard 3 1B/8B and WildGuard / ShieldGemma / Granite Guardian training recipes (FullFT vs LoRA) were not opened in this pass, so they are unverified here.
