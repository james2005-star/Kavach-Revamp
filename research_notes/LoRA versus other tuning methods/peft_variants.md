# LoRA variants and other PEFT methods: does anything beat plain LoRA for a 4B ALLOW/BLOCK guard model?

Context: Qwen3.5-4B-Base, roughly 2,000–5,000 synthetic examples, one-word output (ALLOW or BLOCK), one rented A100, current method plain LoRA.

Sources opened in this session (all primary):
- Lee, Ko, Chen, Yeh, "Learning Rate Matters: Vanilla LoRA May Suffice for LLM Fine-tuning", arXiv:2602.04998v2 (May 2026; listed as an ICML 2026 / NeurIPS 2026 poster). Opened: abstract, Fig. 1, Fig. 2, Sec. 3.2, Table 1, Sec. 3.3.1–3.3.2, Fig. 3–4, Sec. 5 + Limitations, App. A.1 (Fig. 6–7), App. F tables 8–14.
- Lee & Lee, "Beware of the Batch Size: Hyperparameter Bias in Evaluating LoRA", arXiv:2602.09492v2 (POSTECH, Jun 2026). Opened: abstract, Sec. 1–5, App. B–E, G, I.
- Belanec et al., "PEFT-Bench", arXiv:2511.21285v3 (May 2026). Opened: Sec. 3.2, Sec. 4, Tables 1–3, Fig. 4, App. C, Table 11.
- Liu et al., "DoRA", arXiv:2402.09353v6 (ICML 2024). Opened: Sec. 1, 5.1 Table 1, Table 5, Fig. 4, Sec. 5.5 Fig. 5, Table 6, Sec. 6.1 (QDoRA), App. A.3 Table 8, App. A.8 Table 15.
- Meng et al., "PiSSA", arXiv:2404.02948v4 (NeurIPS 2024). Opened: abstract, Sec. 5 setup, Table 2, Table 3, Table 4, Sec. 5.3–5.5, App. K.2.
- Hayou et al., "LoRA+", arXiv:2402.12354v2 (ICML 2024). Opened: abstract, Sec. 4 Theorem 1, Sec. 5.1–5.3, Fig. 3–7, App. C.1.
- Kalajdzievski, "rsLoRA", arXiv:2312.03732v1. Opened: whole paper (Sec. 3–5, App. B).
- Kopiczko et al., "VeRA", arXiv:2310.11454v2 (ICLR 2024). Opened: Sec. 3–4, Tables 2–5, Fig. 2, App. A, App. C Table 12.
- Wu et al., "ReFT", arXiv:2404.03592v3. Opened: Sec. 2, 4.2–4.4, Tables 1–3, App. D.1–D.3, Tables 14–15, 17.
- Dettmers et al., "QLoRA", arXiv:2305.14314v1. Opened: Sec. 1, 3, 4 (Fig. 2, Tables 3–4), App. B.2.
- Hugging Face PEFT docs: LoRA developer guide (https://huggingface.co/docs/peft/main/en/developer_guides/lora, first 100k of 124k characters read) and methods overview (https://huggingface.co/docs/peft/main/en/methods/overview).

Could not open (network blocked in this session, so everything about them is UNVERIFIED): the PMC article "Parameter-efficient fine-tuning for low-resource text classification: a comparative study of LoRA, IA3, and ReFT" (pmc.ncbi.nlm.nih.gov, PMC12705377), and Thinking Machines "LoRA Without Regret" (thinkingmachines.ai/blog/lora). For these two hosts to be read, they must be added to the session's allowed network domains.

---

## Q1. For each method: what it changes, the headline result against LoRA, and whether the gain held up independently

### Takeaway
Every LoRA variant's headline gain came from the authors' own setup, usually with learning rate and batch size fixed or copied from earlier work. Two 2026 independent re-evaluations tuned the learning rate (and batch size) for each method separately. They found DoRA, PiSSA, MiLoRA, OLoRA, LoRA-GA, Init[AB], RandLoRA, GraLoRA and LoFT all within about 1–2% of plain LoRA. The largest remaining edge was about 1% for DoRA at low rank (r=8). QLoRA is a memory saver, not an accuracy method, and matches 16-bit LoRA. VeRA, (IA)^3 and prompt-based methods are at best equal to LoRA, and prompt-based methods are clearly worse and less stable.

### Cited Findings

**QLoRA** (4-bit NF4 frozen base model, with LoRA adapters trained in BF16)
- What changes: the base weights are stored in 4-bit NormalFloat with double quantisation, and paged optimisers are used. Gradients flow through the frozen 4-bit model into the LoRA adapters. Computation is in BF16 (Sec. 3). — [QLoRA, arXiv:2305.14314](https://arxiv.org/abs/2305.14314)
- Table 3, GLUE with RoBERTa-large: BF16 full fine-tuning 88.6, LoRA BF16 88.8, QLoRA Int8 88.8, QLoRA FP4 88.6. On Super-NaturalInstructions T5-3B: LoRA BF16 55.4, QLoRA NF4+DQ 55.3. — [QLoRA Table 3](https://arxiv.org/abs/2305.14314)
- Table 4, mean 5-shot MMLU over LLaMA 7B–65B: BFloat16 53.0, Float4 52.2, NF4+DQ 53.1. The authors' summary is that "4-bit QLoRA with NF4 data type matches 16-bit full finetuning and 16-bit LoRA". — [QLoRA Table 4, Sec. 4 Summary](https://arxiv.org/abs/2305.14314)
- Practical result: "LoRA on all linear transformer block layers are required to match full finetuning performance". Other hyperparameters such as rank r "do not affect performance" in their Alpaca setup (Fig. 2, Sec. 4). — [QLoRA Sec. 4](https://arxiv.org/abs/2305.14314)
- The authors used r=64, alpha=16, adapters on all linear layers, LoRA dropout 0.1 for models up to 13B, and a constant learning-rate schedule (App. B.2). — [QLoRA App. B.2](https://arxiv.org/abs/2305.14314)

**DoRA** (weight-decomposed LoRA: a learned per-column magnitude vector, with LoRA applied to the direction)
- What changes: the pretrained weight is decomposed into magnitude and direction. The magnitude is trained, and LoRA updates the direction. It adds about 0.01% parameters and can be merged after training (Sec. 4–5.1). — [DoRA, arXiv:2402.09353](https://arxiv.org/abs/2402.09353)
- Headline (Table 1, commonsense reasoning, 8 tasks, 170k training examples), average accuracy for LoRA vs DoRA: LLaMA-7B 74.7 vs 78.4; LLaMA-13B 80.5 vs 81.5; LLaMA2-7B 77.6 vs 79.7; LLaMA3-8B 80.8 vs 85.2. The LoRA baselines for LLaMA-7B/13B were taken from Hu et al. 2023. The LLaMA2/3 LoRA runs used Hu et al.'s hyperparameters, while "we initially fine-tuned models with DoRA following the LoRA configuration, maintaining the same rank while adjusting only the learning rate." — [DoRA Sec. 5.1, Table 1](https://arxiv.org/abs/2402.09353)
- Rank sweep (Table 15, LLaMA-7B commonsense), LoRA vs DoRA average: r=4 39.5 vs 61.9; r=8 40.7 vs 77.9; r=16 70.9 vs 77.5; r=32 74.7 vs 78.4; r=64 65.8 vs 72.1. The r=64 LoRA HellaSwag score is 17.6 and the DoRA one is 40.7. — [DoRA App. A.8 Table 15](https://arxiv.org/abs/2402.09353)
- Small data (Sec. 5.4, Fig. 4): MT-Bench on Llama-2-7B with 1,000 to 10,000 Alpaca samples. With 1,000 samples DoRA leads LoRA by 0.29 points. With 7,000 samples it leads by 0.3. — [DoRA Sec. 5.4](https://arxiv.org/abs/2402.09353)
- QDoRA (Sec. 6.1, citing an Answer.AI project) reports beating QLoRA by 0.19/0.23 exact-match on Orca-Math for LLaMA2-7B/LLaMA3-8B. This is a third-party result reported inside the DoRA paper, not a controlled study. — [DoRA Sec. 6.1](https://arxiv.org/abs/2402.09353)
- Independent check: with the learning rate tuned per method, DoRA's peak was close to LoRA's. On Llama-2-7B r=128, math was LoRA 35.66 vs DoRA 35.57 and code was LoRA 36.68 vs DoRA 38.12 (Fig. 3). On Llama-2-13B r=128 math, DoRA's gain was 0.53% (App. A.1). "DoRA ... gains against LoRA specifically in low-rank regimes, peaking at 1.1% on math and 0.95% on code at r = 8" (Gemma-3-1B, Sec. 3.3.2). — [Lee et al. 2026, arXiv:2602.04998](https://arxiv.org/abs/2602.04998)
- DoRA's optimal learning rate range is "slightly higher or comparable" to LoRA's (App. A.1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)

**rsLoRA** (rank-stabilised scaling)
- What changes: the adapter is scaled by alpha/sqrt(r) instead of alpha/r. This is a one-line change (Sec. 3, Eq. 4). — [rsLoRA, arXiv:2312.03732](https://arxiv.org/abs/2312.03732)
- Evidence: Llama-2 on 20k OpenOrca examples. Under standard LoRA, ranks 4 to 2048 "converge to a similar loss irrespective of the rank", while rsLoRA improves with higher rank. The gradient norm collapses with rank under LoRA but not under rsLoRA (Fig. 2–3). — [rsLoRA Sec. 4](https://arxiv.org/abs/2312.03732)
- The only numbers given: LoRA at rank 4 with the best swept learning rate reached 1.863 perplexity. rsLoRA at rank 2048 with the default learning rate reached 1.836 (App. B.4). The paper reports perplexity only, with no downstream accuracy. Its benefit is tied to using large ranks. — [rsLoRA App. B.4](https://arxiv.org/abs/2312.03732)
- Independent note: Lee et al. set alpha = r (scaling factor 1), which "factor[s] out the need to tune this hyperparameter" (Sec. 3.2). The scaling interacts with the learning rate, so it can largely be absorbed by tuning the learning rate at a fixed rank. — [Lee et al. 2026 Sec. 3.2](https://arxiv.org/abs/2602.04998)

**LoRA+** (a different learning rate for B than for A)
- What changes: set eta_B = lambda × eta_A with lambda > 1 fixed, and tune eta_A only. The authors argue that with Adam, "it is impossible to achieve efficiency with eta_A = eta_B" in the infinite-width limit (Theorem 1). — [LoRA+, arXiv:2402.12354](https://arxiv.org/abs/2402.12354)
- Headline: "LoRA+ improves performance (1% − 2% improvements) and finetuning speed (up to ∼ 2X SpeedUp)" (abstract). Fig. 7 shows about 2× faster convergence on RoBERTa-base MNLI with lambda = 2^4. — [LoRA+ abstract, Fig. 7](https://arxiv.org/abs/2402.12354)
- Llama-7B Flan-v2 → MMLU: "roughly 1.3% gain compared with the optimal eta_B = eta_A". Llama-7B MNLI, a classification task: "eta_B = eta_A is nearly optimal", described as "consistent with the intuition that efficient feature learning is not required for easy tasks" (Sec. 5.2). — [LoRA+ Sec. 5.2, Fig. 5](https://arxiv.org/abs/2402.12354)
- Ratio guidance: about 2^4 for RoBERTa with their init. "For LLama experiments, it seems that a ratio of order 2^1–2^2 is optimal". The optimal ratio "is model and task sensitive and shows significant variance" (Sec. 5.3). — [LoRA+ Sec. 5.3](https://arxiv.org/abs/2402.12354)
- Independent check: LoRA+ was not among the methods in Lee et al. 2026 or Lee & Lee 2026 as read here, so I found no independent replication.

**PiSSA** (and other initialisation variants: OLoRA, LoftQ, MiLoRA, LoRA-GA, EVA, CorDA)
- What changes: A and B are initialised from the top-r singular vectors and values of W, and the residual W_res stays frozen. The architecture is the same as LoRA (abstract). — [PiSSA, arXiv:2404.02948](https://arxiv.org/abs/2404.02948)
- Headline (Table 2, 100k-example subsets, 1 epoch, LR 2e-5, batch 128 for all methods), GSM8K for LoRA(kaiming) vs PiSSA: LLaMA-2-7B 43.23 vs 53.22; Mistral-7B 69.40 vs 73.31; Gemma-7B 74.53 vs 77.78. — [PiSSA Sec. 5 setup, Table 2](https://arxiv.org/abs/2404.02948)
- GLUE with DeBERTa-v3-base (Table 3), average: LoRA_K 88.62, DoRA 88.98, AdaLoRA 89.46, PiSSA 89.83. PiSSA wins 7 of 8 tasks, with an average improvement of 1.21%. — [PiSSA Table 3](https://arxiv.org/abs/2404.02948)
- QPiSSA vs QLoRA vs LoftQ: PiSSA reduces the 4-bit quantisation error by about 20%, more than LoftQ (Table 4: LLaMA-3-8B average reduction LoftQ 18.1% vs PiSSA 22.9%). QPiSSA on LLaMA-3-70B GSM8K scored 86.05 vs QLoRA 81.73 (abstract). — [PiSSA Sec. 5.3, Table 4](https://arxiv.org/abs/2404.02948)
- Independent check: "PiSSA requires a lower learning rate compared to vanilla LoRA across all model-task combinations". At tuned learning rates PiSSA reached similar peaks, for example Llama-2-7B r=128 math LoRA 35.66 vs PiSSA 35.31 and code 36.68 vs 36.77 (Fig. 3). On Gemma-3-1B math, "PiSSA exhibits performance deficits of up to 1.67% at low ranks (r ≤ 32)" and slight gains of 0.22% and 0.33% at r = 128 and 256 (Sec. 3.3.2). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- One stability point in PiSSA's favour from the independent study: "PiSSA tends to remain effective at larger learning rates where other methods diverge" (at eta = 1.1e-3, PiSSA scored 27.83% math and 26.90% code while others collapsed) (Sec. 3.3.1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- A second independent check on batch size: PiSSA wins at large batch and MiLoRA at small batch, which "aligns with the configurations used in their respective original papers". "When evaluated at its optimal batch size, vanilla LoRA beats both PiSSA and MiLoRA in math reasoning task" (Llama-2-7B, GSM8K, Fig. 1, Sec. 3.1). — [Lee & Lee 2026, arXiv:2602.09492](https://arxiv.org/abs/2602.09492)
- OLoRA, LoRA-GA, MiLoRA, Init[AB]: all reached about the same peak as LoRA once tuned (Gemma-3-1B commonsense peaks around 37.1–37.6%, Fig. 6). "LoRA-GA consistently requires substantially lower learning rate ranges than LoRA, by more than 10×" (App. A.1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- LoftQ: it exists only to reduce quantisation error when training on a quantised base. The PEFT docs describe it as "Initializes LoRA to minimize quantization error, for QLoRA training" (LoRA guide). The PiSSA paper reports LoftQ's loss "convergence speed is not faster than LoRA and QLoRA" (Sec. 5.3). — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora); [PiSSA Sec. 5.3](https://arxiv.org/abs/2404.02948)

**VeRA** (frozen shared random A and B matrices, trained per-layer scaling vectors)
- What changes: one pair of frozen random matrices is shared across layers, and only the vectors b and d are trained. This gives about 10–100× fewer trainable parameters (Sec. 3). — [VeRA, arXiv:2310.11454](https://arxiv.org/abs/2310.11454)
- GLUE (Table 2), average: RoBERTa-base LoRA 86.6 (0.3M params) vs VeRA 85.2 (0.043M); RoBERTa-large LoRA 87.8 vs VeRA 87.8. The LoRA numbers were copied from prior work. — [VeRA Table 2](https://arxiv.org/abs/2310.11454)
- Instruction tuning MT-Bench (Table 4): Llama-2-7B LoRA 5.19 vs VeRA 5.08; Llama-2-13B LoRA 5.77 vs VeRA 5.93. Training memory was 7.4% lower and training time 1.8% higher than LoRA (App. C Table 12). — [VeRA Table 4, Table 12](https://arxiv.org/abs/2310.11454)
- The DoRA paper's own runs (Table 5, MT-Bench) give LLaMA2-7B LoRA 5.7 vs VeRA 5.5, and LLaMA-7B LoRA 5.1 vs VeRA 4.3. — [DoRA Table 5](https://arxiv.org/abs/2402.09353)
- VeRA's pitch is adapter storage size and multi-tenant serving, not accuracy ("particularly well-suited for scenarios that require frequent swapping of numerous finetuned models", Sec. 5). — [VeRA Sec. 5](https://arxiv.org/abs/2310.11454)

**(IA)^3** (learned vectors that rescale keys, values and FFN activations)
- PEFT-Bench, LLaMA-3-8B-Instruct, 27 datasets: (IA)^3 average 74.7 vs LoRA 80.1, with 196,608 vs 14,680,064 trainable parameters (Table 3). Examples on binary/NLU tasks, (IA)^3 vs LoRA F1: QQP 86.3 vs 88.2; RTE 84.5 vs 85.7; BoolQ 89.7 vs 91.0; SST-2 96.4 vs 95.9; CB 68.9 vs 83.9 (Table 1). — [PEFT-Bench, arXiv:2511.21285](https://arxiv.org/abs/2511.21285)
- Stability: "the method that achieved the lowest standard deviations on average was IA3" (Sec. 5, Fig. 4, Table 11). — [PEFT-Bench](https://arxiv.org/abs/2511.21285)

**Prompt tuning / prefix tuning / P-tuning (v1 as implemented in PEFT)**
- PEFT-Bench averages (Table 3): Prompt Tuning 50.0, Prefix Tuning 45.9, P-Tuning 51.7, vs LoRA 80.1. The authors write that "in some cases, they achieve an F1 score of 0 ... because they collapse into predicting only a single class" and that "P-Tuning ... is highly unstable within our experiment setup" (Sec. 5). — [PEFT-Bench](https://arxiv.org/abs/2511.21285)
- DoRA Table 1 (baselines from Hu et al. 2023): Prefix tuning LLaMA-7B 64.6 vs LoRA 74.7. ReFT Table 2 arithmetic: PrefT LLaMA-7B 35.0 vs LoRA 46.9. — [DoRA Table 1](https://arxiv.org/abs/2402.09353); [ReFT Table 2](https://arxiv.org/abs/2404.03592)
- P-tuning v2 specifically was not tested in any source I opened. UNVERIFIED.

**Classic (Houlsby / series) adapters**
- DoRA Table 1 (from Hu et al. 2023), commonsense average: Series adapter LLaMA-7B 70.8 (0.99% params) vs LoRA 74.7; LLaMA-13B 79.5 vs LoRA 80.5. Parallel adapter LLaMA-13B 81.4 (2.89%) vs LoRA 80.5. — [DoRA Table 1](https://arxiv.org/abs/2402.09353)
- PiSSA Table 3 (DeBERTa-v3-base GLUE, from AdaLoRA): HAdapter 88.28 vs LoRA_K 88.62. — [PiSSA Table 3](https://arxiv.org/abs/2404.02948)
- Unlike LoRA, adapters add inference latency: they "result in increased inference latency compared to the baseline model" (DoRA Sec. 2). ReFT Sec. 2 says the same: they "impose an additional burden at inference time". — [DoRA Sec. 2](https://arxiv.org/abs/2402.09353); [ReFT Sec. 2](https://arxiv.org/abs/2404.03592)

**ReFT / LoReFT** (low-rank interventions on hidden representations at chosen token positions, base weights frozen)
- Commonsense (Table 1), averages: Llama-3-8B LoRA 80.8, DoRA 85.2, LoReFT 86.6; LLaMA-7B LoRA 74.7, DoRA 78.1, LoReFT 80.2. LoReFT trains about 0.03% of parameters. — [ReFT Table 1](https://arxiv.org/abs/2404.03592)
- Caveat stated in the paper itself: "Performance results of all baseline methods are taken from Liu et al." (the baselines were not re-run). — [ReFT Table 1 caption](https://arxiv.org/abs/2404.03592)
- Arithmetic (Table 2): LoReFT is worse than LoRA. LLaMA-7B 42.6 vs 46.9; LLaMA-13B 49.6 vs 51.1. — [ReFT Table 2](https://arxiv.org/abs/2404.03592)
- Instruction following (Table 3, Alpaca-Eval): Llama-2-7B LoReFT 85.60 vs LoRA 81.48. With 1k examples LoReFT scored 81.91. — [ReFT Table 3](https://arxiv.org/abs/2404.03592)
- Tuning burden: positions to intervene on, layers, and tying must all be chosen. "ReFT can be sensitive to hyperparameter settings" (App. D.2). — [ReFT App. D.2](https://arxiv.org/abs/2404.03592)
- I found no independent re-run of LoReFT against tuned LoRA. The PMC study (LoRA vs IA3 vs ReFT) would be one, but it could not be opened. Per search snippet only (UNVERIFIED), it reports that "LoRA consistently achieves the highest F1 scores".

**2025–2026 methods claiming to beat LoRA**
- Lee et al. 2026 re-evaluated GraLoRA (NeurIPS 2025), LoFT (ICLR 2026), Init[AB] (ICML 2025), MiLoRA (NAACL 2025), RandLoRA (ICLR 2025), OLoRA, LoRA-GA, PiSSA and DoRA. On Qwen3-0.6B math (r=128, B=64), each method's peak accuracy fell between 49.08 and 49.92 (Fig. 1). The paper states: "once learning rates are properly tuned, all methods achieve similar peak performance (within 1–2%)". — [Lee et al. 2026 abstract, Fig. 1](https://arxiv.org/abs/2602.04998)
- In their paper review, the original papers had claimed large gains: "PiSSA ... around a 10% accuracy improvement on GSM8K ... DoRA ... 37.2% on commonsense ... LoFT ... a further 40.0% improvement over DoRA" (Sec. 1). — [Lee et al. 2026 Sec. 1](https://arxiv.org/abs/2602.04998)
- Exception flagged by Lee et al. themselves: LoRA-One, which "initializes adapters via the SVD of the one-step full gradient", originally reported "≈ 2% performance improvement on Llama" under learning-rate sweeps. This was not independently verified (Sec. 5 Limitations). — [Lee et al. 2026 Sec. 5](https://arxiv.org/abs/2602.04998)
- Newer options listed in the PEFT docs, each with only the authors' claims: EVA (data-driven SVD init with adaptive rank), CorDA, ASTRA, MiCA, NoRA, KaSA, LoRA-GA, LoRA-FA, and Riemannian-preconditioned LoRA. — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)

### Inferences
- Most of the headline gains of DoRA and PiSSA are probably hyperparameter artefacts. For DoRA, the LoRA baseline collapses at r=8 (40.7) and r=64 (65.8, HellaSwag 17.6) in its own Table 15, which suggests a LoRA learning rate that was too high or unstable rather than a weakness of the method. PiSSA ran every method at LR 2e-5. Lee et al. show PiSSA's optimum is lower than LoRA's, so a low shared learning rate favours PiSSA.
- The only variant with a modest edge that survived independent testing is DoRA at low rank (about 1% at r=8). If the student uses r ≤ 16, DoRA is the most defensible "flag-away" experiment. Its costs are more training overhead and the need to merge for inference.
- rsLoRA only matters for large ranks. At typical r=8–32 with alpha tuned, it is roughly equivalent to changing the learning rate.
- LoRA+'s own Llama-7B MNLI result (a classification task) showed no benefit. That is the closest analogue to ALLOW/BLOCK in the LoRA+ paper.

### Gaps
- No independent replication of LoRA+, rsLoRA (on accuracy), VeRA or LoReFT against tuned LoRA was found among the sources opened.
- None of the opened papers tested Qwen3.5-4B-Base or any Qwen3.5 model. Lee et al. used Qwen3-0.6B, Gemma-3-1B and Llama-2-7B/13B.
- P-tuning v2 results were not found in the sources opened.

---

## Q2. Independent benchmark studies comparing many PEFT methods on the same 1B–8B models, especially classification

### Takeaway
Three independent studies (2025–2026) are relevant. PEFT-Bench (LLaMA-3-8B-Instruct, 27 datasets, mostly classification) found LoRA had the best average accuracy. LayerNorm tuning and BitFit came close at a fraction of the parameters, and (IA)^3 was the most stable. Prompt-based methods were far worse. Lee et al. and Lee & Lee, both 2026, found that tuned plain LoRA matches all the newer LoRA variants. All three studies point the same way: plain LoRA is a strong default, and tuning the learning rate and batch size matters more than which variant is used.

### Cited Findings
- PEFT-Bench setup: LLaMA-3-8B-Instruct. Methods: (IA)^3, Prompt Tuning, P-Tuning, Prefix Tuning, LoRA, LNTuning, BitFit (7 methods). 10 epochs, batch size 4, LR 5e-5 for all methods. LoRA r=16, alpha=16, dropout 0.05 on key, value and down-projection. GLUE/SuperGLUE labels were turned into text words (e.g. `not_duplicate` / `duplicate`) (Sec. 3.1.1, Sec. 4). — [PEFT-Bench](https://arxiv.org/abs/2511.21285)
- PEFT-Bench average performance (Table 3): LoRA 80.1, LNTuning 77.8, BitFit 75.3, (IA)^3 74.7, P-Tuning 51.7, Prompt Tuning 50.0, Prefix Tuning 45.9. — [PEFT-Bench Table 3](https://arxiv.org/abs/2511.21285)
- "LoRA achieves the highest performance on many tasks. However ... BitFit and LNTuning ... were able to achieve better or on par performance in MNLI, SST-2, RTE and MMLU datasets" (Sec. 5). — [PEFT-Bench Sec. 5](https://arxiv.org/abs/2511.21285)
- Stability across 5 seeds (Table 11): LoRA has high variance on some small datasets, e.g. CB 84.6 ± 13.0 and WSC 24.2 ± 25.8. (IA)^3 has CB 64.7 ± 3.3 and WSC 37.1 ± 3.2. On SST-2 LoRA is 97.3 ± 0.4, (IA)^3 96.8 ± 0.1, BitFit 96.6 ± 0.2. On CoLA LoRA is 93.3 ± 1.9 and (IA)^3 90.9 ± 0.2. — [PEFT-Bench Table 11](https://arxiv.org/abs/2511.21285)
- Lee et al. 2026: 10 LoRA methods on Qwen3-0.6B, Gemma-3-1B, Llama-2-7B and Llama-2-13B. Tasks were math, commonsense (multiple choice, short answer), code and instruction following. LR was swept over 1e-6 to 1e-3 (4 points per decade), batch over 16–512, and rank over 4–256. "The performance gaps across all methods remain small: 0.52% for Gemma-3-1B on math, 0.43% and 1.75% for Llama-2-7B on math and code, respectively, and 1.81% for Llama-2-13B on math" (Sec. 3.3.1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- In Lee et al.'s survey of 64 LoRA papers, "fewer than 30% tuning the learning rate" and "only one paper simultaneously considering three hyperparameters" (Fig. 2, Sec. 1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- Lee et al.'s commonsense result (Gemma-3-1B, r=4, multiple-choice short-answer format): all 10 methods peak at "≈ 37%" (App. A.1, Fig. 6). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- Lee & Lee 2026: "the selection of batch size alone can induce a substantial performance gap of over 10% in final accuracy". "Vanilla LoRA ... achieves the best overall result when its hyperparameters are optimally tuned" (Llama-2-7B, MetaMathQA→GSM8K, Sec. 3.1). — [Lee & Lee 2026](https://arxiv.org/abs/2602.09492)
- Lee & Lee: the optimal batch size is "robust to changes in LoRA rank and base model size, [but] highly sensitive to dataset scale", so batch size can be tuned on a smaller model as long as the full dataset is used (Sec. 4, 4.4). — [Lee & Lee 2026](https://arxiv.org/abs/2602.09492)
- Lee et al. ranked what matters most: "tuning the learning rate is significantly more critical than tuning the batch size" (Sec. 3.3.1). Lee & Lee disagree in part, saying the batch size "cannot be compensated for by learning rate adjustments alone" (App. I). The two studies conflict on this point. — [Lee et al. 2026](https://arxiv.org/abs/2602.04998); [Lee & Lee 2026 App. I](https://arxiv.org/abs/2602.09492)

### Inferences
- PEFT-Bench used one fixed LR (5e-5) for all methods. Given Lee et al.'s finding that methods have different optimal LR ranges, PEFT-Bench's ranking partly reflects which methods happen to suit 5e-5. Even so, its classification results (many of them binary) favour LoRA, and its biggest gap is against prompt-based methods.
- The closest benchmark to the student's task is PEFT-Bench's GLUE/SuperGLUE section: binary or few-class labels emitted as text by a decoder LLM. There LoRA was best or near-best, and LNTuning/BitFit were close.

### Gaps
- No opened benchmark used a 4B model, a base (non-instruct) Qwen3.5 model, or a safety/guard classification task.
- The PMC low-resource classification study (LoRA vs IA3 vs ReFT) could not be opened.
- The Hugging Face "PEFT method comparison suite" space is linked from the PEFT docs but was not opened.

---

## Q3. Which variants are a flag away in Hugging Face PEFT?

### Takeaway
DoRA, rsLoRA, PiSSA, OLoRA, LoftQ, EVA, CorDA and several newer initialisations are config options on `LoraConfig`. LoRA+ is a helper that builds the optimiser. QLoRA is a 4-bit-loaded base model with LoRA on all linear layers. (IA)^3, prompt/prefix/P-tuning, LN tuning, LoHa/LoKr, AdaLoRA, OFT/BOFT and MiSS are separate PEFT method classes. ReFT is a separate library (pyreft), and classic Houlsby adapters are not in the PEFT method overview.

### Cited Findings
- `LoraConfig(use_dora=True)`: "Claimed to help 'especially at low ranks.'" Caveats: linear and Conv2D only, "Bigger overhead than LoRA, so merging for inference is recommended", and it does not work with multi-adapter batching. — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- `LoraConfig(use_rslora=True)`: scales by `lora_alpha/sqrt(r)`. — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- `init_lora_weights` accepts `'gaussian', 'eva', 'olora', 'pissa', 'pissa_niter_[n]', 'corda', 'astra', 'loftq', 'orthogonal', 'mica', 'nora'`. Notes from the docs: `pissa_niter_16` initialises a 7B model "in seconds". `olora` "modifies base weights before training". `loftq` needs an unquantised model passed in. `mica` is "intended for continued pretraining on a base (not instruct) model". — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- LoRA+ is `create_loraplus_optimizer(..., loraplus_lr_ratio=16)`, which the docs say speeds fine-tuning "by up to 2x" with a 1–2% improvement (the authors' claims). LoRA-FA is `create_lorafa_optimizer`, and Riemannian-preconditioned LoRA is `create_riemannian_optimizer`. — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- QLoRA-style setup: `target_modules="all-linear"`. The docs say this can give "performance equal to a fully finetuned model". — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- `LoraGAConfig` needs a preprocessing pass, full-precision weights only. — [PEFT LoRA guide](https://huggingface.co/docs/peft/main/en/developer_guides/lora)
- The methods overview lists prompt-based methods ("p-tuning, prefix tuning, prompt tuning, ..."), layer tuning (LayerNorm Tuning, TrainableTokens), and adapter methods (LoRA, LoHa, LoKr, AdaLoRA, OFT, BOFT, MiSS, IA3). Its advice: try prompting first, then "layer tuning and adapter methods. These methods are generally more expressive than prompt-based methods and get closer to full-finetuning". It also says to measure retention of earlier knowledge. — [PEFT methods overview](https://huggingface.co/docs/peft/main/en/methods/overview)
- ReFT is shipped in its own library: "We release a generic ReFT training library publicly at https://github.com/stanfordnlp/pyreft" (abstract). — [ReFT](https://arxiv.org/abs/2404.03592)
- PEFT-Bench implemented all its methods "from the HuggingFace PEFT library", including IA3, prompt tuning, P-tuning, prefix tuning, LNTuning and BitFit (via its own wrapper for BitFit) (Sec. 3.3/App. C). — [PEFT-Bench](https://arxiv.org/abs/2511.21285)

### Inferences
- For the student, the cheap one-line experiments are `use_dora=True`, `use_rslora=True`, `init_lora_weights="pissa_niter_16"` (or `"olora"`), and the LoRA+ optimiser helper. Each needs its own learning-rate sweep. Per Lee et al., PiSSA and LoRA-GA want a lower LR than LoRA, and DoRA wants a similar or slightly higher one.

### Gaps
- VeRA's PEFT support (a `VeraConfig` class) was not confirmed on the pages read. The overview page did not name it, and the API section of the LoRA guide was truncated at 100k characters. Treat it as UNVERIFIED in this session.
- Houlsby-style bottleneck adapters are not listed in the PEFT overview read. Whether another library (e.g. AdapterHub) supports Qwen3.5 was not checked. UNVERIFIED.

---

## Q4. Does any variant help more with small data or binary classification?

### Takeaway
The evidence is thin and mostly from the authors themselves. DoRA's own small-data experiment (1k–10k instruction samples) showed a steady but small edge of about 0.3 MT-Bench points. On a classification task (Llama-7B MNLI), LoRA+ showed no benefit. PEFT-Bench suggests LoRA's run-to-run variance on very small classification datasets can be high, while (IA)^3, BitFit and LN tuning are steadier but less accurate. Lee & Lee show the best batch size depends on dataset size, so a small dataset needs its own batch size and LR sweep.

### Cited Findings
- DoRA vs LoRA by training-set size (Llama-2-7B, MT-Bench): "Even when the sample size is reduced to 1000, DoRA and DVoRA maintain their lead with advantages of 0.29 and 0.22 over LoRA and VeRA" (Sec. 5.4, Fig. 4). This is the authors' own run, with the same hyperparameters for both methods. — [DoRA Sec. 5.4](https://arxiv.org/abs/2402.09353)
- LoRA+ on Llama-7B MNLI (classification): "eta_B = eta_A is nearly optimal ... efficient feature learning is not required for easy tasks". The benefit was bigger on "harder" tasks (Sec. 5.2, 6). — [LoRA+ Sec. 5.2](https://arxiv.org/abs/2402.12354)
- PEFT-Bench low-resource stability (Table 11): LoRA CB 84.6 ± 13.0, WSC 24.2 ± 25.8, COPA 97.3 ± 3.4. (IA)^3 CB 64.7 ± 3.3, COPA 95.0 ± 0.4. BitFit COPA 95.4 ± 1.8. The authors note "most of the evaluated PEFT methods achieve relatively stable results on small data, except for LoRA on the CB and WSC dataset" (Sec. 5). — [PEFT-Bench](https://arxiv.org/abs/2511.21285)
- Soft-prompt methods "collapse into predicting only a single class" on some classification datasets (Sec. 5). For a binary guard model, this failure mode would output only ALLOW or only BLOCK. — [PEFT-Bench Sec. 5](https://arxiv.org/abs/2511.21285)
- Batch size vs data size: "LoRA training on larger datasets effectively accommodates larger batch sizes without performance degradation compared to smaller data regimes" (Sec. 4.2, tested on 25K–200K samples). — [Lee & Lee 2026](https://arxiv.org/abs/2602.09492)
- Lee et al.'s heuristic for limited compute: "prioritizing learning rate tuning while fixing the batch size to a small or medium value". They also found the optimal LR scales with batch size (Sec. 3.3.1). — [Lee et al. 2026](https://arxiv.org/abs/2602.04998)
- ReFT's low-data result: LoReFT with only 1K examples reached an 81.91 Alpaca-Eval win rate vs LoRA (full data) 81.48. This is instruction following, not classification, and the baselines were copied from other papers (Table 3). — [ReFT Table 3](https://arxiv.org/abs/2404.03592)
- PiSSA's authors claim its advantage holds "across various amounts of training data and epochs" (Sec. 5.1). Their tests used 100k and 395k examples, not thousands. — [PiSSA Sec. 5.1–5.2](https://arxiv.org/abs/2404.02948)

### Inferences
- With 2–5k examples and a binary label, the deciding factors are likely to be seed variance and LR/batch tuning, not the choice of variant. PEFT-Bench's large LoRA standard deviations on small datasets suggest running several seeds and reporting mean ± std. Judging a variant from a single run is unreliable.
- Overall recommendation, from the cited evidence: keep plain LoRA on all linear layers and spend the budget on an LR sweep (and a small batch-size sweep) with 2–3 seeds. If one extra experiment is affordable, the most defensible is `use_dora=True` at a low rank (r=8–16), tuned separately. That is the one variant with an independently observed edge, about 1% at r=8 in Lee et al. 2026. QLoRA is needed only if memory is tight. A 4B model in BF16 with LoRA should fit on one A100, but this was not measured in any source. Prompt/prefix/P-tuning should be avoided for this task. (IA)^3 or LN tuning are only worth trying if stability matters more than peak accuracy.

### Gaps
- No source tested a binary safety/guard classifier or an "agent action ALLOW/BLOCK" task.
- No source compared variants specifically at 2–5k training examples on a classification task. DoRA's small-data test was instruction tuning, and Lee & Lee's smallest data scale was 25K.
- The PMC low-resource classification study and Thinking Machines "LoRA Without Regret" could not be opened (network blocked), so their findings on small datasets, batch size and all-layer LoRA are not included.
