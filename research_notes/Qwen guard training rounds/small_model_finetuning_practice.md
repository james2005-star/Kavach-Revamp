# Fine-tuning practice for small open models (0.5B–8B, Qwen family) as classifiers, guards and monitors

Research date: 2026-12-12. Researcher notes for the report writer.

**How sources were opened (applies to every citation below).**
- arXiv papers were read through the alphaXiv `answer_pdf_queries` tool, which returns the raw text of the most relevant PDF pages (not the whole PDF). Each citation names the section, table or appendix actually seen. Links point to the arXiv abstract page for convenience; the arXiv page itself was not fetched. Pages not returned by the tool were not read.
- The Qwen3.5-4B-Base model card was fetched from huggingface.co with a fetch tool that passes the page through a small summarising model. The quotes below are as that tool returned them. **Re-check them verbatim on the card before quoting in a paper.**
- Not opened in this session (so nothing below relies on them): qwen.ai blog, Qwen GitHub fine-tuning docs, Unsloth docs, Hugging Face PEFT docs, the Qwen3Guard model cards, the original LoRA paper (Hu et al. 2021). Anything said about them is marked UNVERIFIED.
- Relation to earlier repository notes: `docs/paper/research-small-model-job-2026-12-07.md` and `docs/paper/research-two-models-2026-12-07.md` (§13, §15, §19, §20) already cover Model Spec Midtraining (2605.02087), Safety Mid-Training (2610.26809), deliberative monitors (2605.29601), DT-Guard (2607.06326), RePolicy (2608.24275), cross-domain monitor training (2605.12265), PIT (2402.12847), "LoRA Learns Less" in one line, ToolRosetta in one paragraph, StepGuard in one paragraph, RouteGuard, and 2607.13075 (matched pairs). These notes do not repeat them; "Extends" / "Contradicts" lines say where the new material differs.

---

## 1. Staged training / curriculum: does domain-adaptive continued pretraining (plain text first, then task fine-tuning) help small models versus direct supervised fine-tuning?

### Takeaway
The classic evidence (RoBERTa, 2020) says in-domain continued pretraining helps classification by 0–12 points and off-domain pretraining hurts; the LLM-era evidence says raw-text continued pretraining is the stage LoRA is worst at, and that staged pipelines that work for small guards put *task-shaped* data (label + reason, or teacher probabilities) in the stages, not plain prose. No source opened tests plain-text pretraining before a LoRA guard fine-tune at 4B with only hundreds of labelled examples.

### Cited Findings
- **Classic, 2020, encoder (RoBERTa-base, 125M-class), full fine-tuning.** Domain-adaptive pretraining (DAPT) then task fine-tuning beats direct fine-tuning on 7 of 8 classification tasks in the test table; gains range from 0.0 (AGNews 93.9 → 93.9, a domain RoBERTa already saw) to +12.4 (ACL-ARC 63.0 → 75.4). Other rows: ChemProt 81.9 → 84.2, RCT 87.2 → 87.6, SciERC 77.3 → 80.8, HyperPartisan 86.6 → 88.2, Helpfulness 65.1 → 66.5, IMDB 95.0 → 95.4. Table 5 — [Gururangan et al. 2020, "Don't Stop Pretraining"](https://arxiv.org/abs/2004.10964)
- **Task-adaptive pretraining (TAPT)** — continued pretraining on the *unlabelled task inputs themselves* — also helps on all 8 tasks (e.g. ACL-ARC 63.0 → 67.4, HyperPartisan 86.6 → 90.4) and DAPT+TAPT is best or tied on all tasks (e.g. ACL-ARC 75.6, SciERC 81.3). Table 5, §4 — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- **Negative result 1: pretraining on an irrelevant domain hurts.** Development-set results: ChemProt 83.2 (RoBERTa) vs 80.9 (¬DAPT); ACL-ARC 71.3 vs 68.1; HyperPartisan 84.0 vs 71.6; IMDB 94.8 vs 93.8. Table 16 — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- **Negative result 2: TAPT does not transfer across tasks in the same domain.** Pretraining on one task's unlabelled text and fine-tuning on another: ChemProt −2.2, HyperPartisan −7.7, ACL-ARC −3.3, Helpfulness −3.5. Table 6 — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- **Low-resource setting (500 labelled examples).** RCT-500: RoBERTa 79.3, TAPT 79.8, DAPT 82.5, DAPT+TAPT 83.0, Curated-TAPT (pretraining on the large unlabelled pool from the task distribution) 83.4, DAPT + Curated-TAPT 83.8. The authors state Curated-TAPT "achieves 95% of the performance of DAPT + TAPT with the fully labeled RCT corpus with only 0.3% of the labeled data." Tables 7 and 8, §5.1 — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- **Recipe used there:** DAPT 12.5K steps; TAPT 100 epochs with fresh masks each epoch; batch 256 or 2058; max lr 1e-4 or 5e-4; classifier fine-tune lr 2e-5, batch 16, 3 or 10 epochs, patience 3. Tables 13–14 — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- **LLM era, 7B decoder: instruction (task-format) tuning moves evaluation scores much more than continued pretraining.** Llama-2-7B, code: best HumanEval 0.497 after instruction fine-tuning on ~110K pairs vs 0.263 after continued pretraining on 20B tokens (full fine-tuning). §4.1 — [Biderman et al. 2024, "LoRA Learns Less and Forgets Less"](https://arxiv.org/abs/2405.09673)
- **LLM era: LoRA is specifically weak at continued pretraining.** Best LoRA (r = 256) after 20B code tokens reaches HumanEval 0.224, about what full fine-tuning reaches at 4B tokens (0.218); full fine-tuning peaks at 0.263. Math CPT: LoRA r = 256 peaks at GSM8K 0.203 vs full fine-tuning 0.293. The authors' first recommendation is "using LoRA for instruction finetuning and not continued pretraining." §4.1, §4.7 — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- **A staged pipeline that worked for a 4B agent guard (not plain text first):** StepGuard = Qwen3-4B-Instruct-2507 → "cold-start" SFT on 3K synthetic step/trajectory examples with label + risk category + explanation → Balance-GRPO RL on 4K further examples. The SFT-only checkpoint "shows clear over-defense"; the RL stage reduced the safe–unsafe accuracy gap from 13.0 to 8.0 points versus vanilla GRPO. §5, §1, App. F — [Zheng et al. 2026, StepGuard](https://arxiv.org/abs/2608.24777)
- **A two-pass pipeline that worked for a 4B monitor:** Gleipnir 4B = Qwen3.5-4B + LoRA, one pass of soft-target distillation, three seeds weight-averaged, then one more pass of quantisation-aware distillation at lower lr (1e-5 vs 5e-5). §3.3, Table 14 — [Ferrao & Kumar 2026, Gleipnir](https://arxiv.org/abs/2611.35673)
- **Stage order inside Qwen's own guard:** Qwen3Guard-Gen is "vanilla SFT" from instruction-tuned Qwen3, on 1.19M samples, wrapped in a data-refinement loop (train strict and loose models on half the data, relabel the other half, then label distillation with Qwen3-32B as teacher). No continued-pretraining stage is described. §3.2–3.3 — [Qwen Team 2025, Qwen3Guard Technical Report](https://arxiv.org/abs/2510.14276)

### Inferences
- The transferable form of "Don't Stop Pretraining" for this project is *TAPT / Curated-TAPT*: next-token training on unlabelled text drawn from the same distribution as the test inputs (real shell commands, tool-call JSON, session transcripts), not on security prose. The 2020 negative results (irrelevant domain hurts; cross-task TAPT hurts) point the same way as the repository's own round-1 result (§19 of the two-models note: loss fell 8.1%, benchmark +1.4).
- Because LoRA is the weak tool for raw-text stages (Biderman), a plain-text stage with a rank-16 adapter is the least promising place to spend a round. If a text-exposure stage is wanted, the evidence favours higher rank and all modules (see §3), or folding the exposure into the supervised stage as unlabelled-format inputs with teacher labels (see §5).
- Extends the earlier notes: §13/§19/§20 argued "reasoning that applies knowledge, not prose"; the 2020 paper adds measured negative transfer when the pretraining text is off-distribution, and Biderman adds that the failure is partly a LoRA limitation rather than only a data limitation.

### Gaps
- No opened source measures DAPT/TAPT → LoRA SFT versus direct LoRA SFT on a 0.5–8B decoder for a binary guard task. The 2020 evidence is for a masked-LM encoder with full fine-tuning; whether it carries over is an inference.
- Candidates surfaced by search but **not opened** (UNVERIFIED, titles only): 2607.06613 "Pre-Training on Software Engineering Texts", 2604.06903 "Is Biomedical Specialization Still Worth It?", 2606.19266 "Trade-offs in Medical LLM Adaptation", 2410.10739 "Balancing Continuous Pre-Training and Instruction Fine-Tuning", 2612.11651 "SindhiLLM" (CPT + SFT with LoRA on TinyLlama-1.1B). These are the most likely places to find LLM-era positive/negative DAPT numbers.

---

## 2. Chat template versus plain text when fine-tuning Base (pre-trained only) models

### Takeaway
The Qwen3.5-4B-Base card says the chat control tokens were trained so that LoRA with the official chat template works without tuning embeddings; the two small-monitor recipes closest to this project both use the chat template with thinking disabled and a fixed reply prefix. No opened source measures chat template against plain text on a Base model.

### Cited Findings
- Qwen3.5-4B-Base card (quotes as returned by the fetch tool; re-check verbatim): the repository holds "the pre-trained only model"; "the control tokens, e.g., `<|im_start|>` and `<|im_end|>` were trained to allow efficient LoRA-style PEFT" "with the official chat template, mitigating the need to finetune embeddings"; "The intended use cases are fine-tuning, in-context learning experiments" "and other research or development purposes, not direct interaction." Context length "262,144 natively and extensible up to 1,010,000 tokens"; type "Causal Language Model with Vision Encoder"; 4B parameters; layout "8 × (3 × (Gated DeltaNet → FFN) → 1 × (Gated Attention → FFN))"; Apache-2.0. The card has no recommended-hyperparameter or sampling section. — [Qwen/Qwen3.5-4B-Base model card](https://huggingface.co/Qwen/Qwen3.5-4B-Base)
- Gleipnir (Qwen3.5-4B and Qwen3.8-27B monitors): the input is a single user message (instruction + trajectory inside `<agent_trajectory>` tags); "We apply the chat template of the model with thinking disabled and start its reply with the text `Prediction:`", then read the logits of tokens `0` and `1` at the next position. §3.1 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Gleipnir's LoRA targets are "full-attention and MLP projections (not GDN)", i.e. the Gated DeltaNet blocks named on the Qwen3.5 card are left unadapted. Table 14 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Qwen3Guard-Gen is built on *instruction-tuned* Qwen3, not Base, and casts classification as instruction following with a fixed output format ("Safety: Safe/Unsafe/Controversial", "Categories: …"). §3, Fig. 2 — [Qwen Team 2025](https://arxiv.org/abs/2510.14276)
- StepGuard starts from Qwen3-4B-**Instruct**-2507. App. F — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Instruction-style classification is sensitive to the prompt/verbaliser: one study reports instruction-tuned WIPO F1 "swings from 0.262 to 0.838 across verbalizer choices", and that a Llama-3.2-1B-*Instruct* backbone failed to converge with a classification head (F1 ≈ 0.60) where the non-instruct 1B reached 0.82–0.85. Conclusion and Table 1 — [Yousefiramandi & Cooney 2025/2026](https://arxiv.org/abs/2512.12677)
- Training the input/output embedding layers alongside LoRA is described as a separate hybrid that needs its own learning rate, "typically 2–10× smaller than the LoRA learning rates (training with a single learning rate results in instabilities)." App. A.1 — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)

### Inferences
- The card's statement removes the usual objection to chat templates on Base models (untrained special-token embeddings). A plain-text prompt is therefore a choice, not a necessity; the nearest published recipe on the same model family (Gleipnir) uses template + thinking off + fixed reply prefix + single decision token.
- The Gleipnir paper says "Qwen3.5-4B" without saying Base or instruct in the pages read; do not cite it as evidence about the Base variant specifically.
- The verbaliser-swing result means the answer words and the prompt scaffold should be frozen once and used identically in every round and at test time; changing template between rounds is itself a train/test format shift.

### Gaps
- **No measured chat-template-vs-plain-text comparison on a Base model was found.** This is cheap to run in-house (same data, two prompt renderings, ≥3 seeds).
- Not opened: qwen.ai blog and Qwen GitHub fine-tuning docs (UNVERIFIED whether they add guidance); 2609.30802 "Understanding the Role of Prompt Template in Knowledge Distillation for Safety Alignment" (surfaced by search, not opened; it concerns safety alignment of assistants, not classifiers).

---

## 3. LoRA practice for small models on classification: rank, modules, learning rate, epochs, full fine-tune vs LoRA, answer-token loss vs whole sequence, head vs generated verdict

### Takeaway
Across the controlled studies, learning rate, target modules and the *training target* matter more than rank or the head-vs-verdict choice: adapt all linear layers (attention + MLP), scale alpha with rank, sweep lr in roughly 1e-5–5e-4, and expect label-only LoRA to trail full fine-tuning by 2–3 points unless the target also carries a reason or a teacher probability. Single-seed comparisons are not trustworthy at this scale.

### Cited Findings
**Published recipes (concrete numbers)**

| Source | Base | Adaptation | Rank / alpha / targets | LR, schedule | Data, epochs | Target / loss |
|---|---|---|---|---|---|---|
| [Gleipnir, Table 14](https://arxiv.org/abs/2611.35673) | Qwen3.5-4B; Qwen3.8-27B | LoRA, base frozen (BF16) | r 128, α 256, dropout 0; full-attention + MLP projections (not GDN) | 5e-5, AdamW, no weight decay, 3% warmup, linear decay; batch 32 | 7,836 trajectories, **one pass = 245 updates**; max input 29,696 tokens | BCE between σ(z₁ − z₀) at one decision token and teacher probability |
| [StepGuard, App. F](https://arxiv.org/abs/2608.24777) | Qwen3-4B-Instruct-2507 | **Full-parameter** BF16 | — | 2e-5, AdamW, cosine; effective batch 16 | 3K examples, **2 epochs**; then RL on 4K (actor lr 5e-7) | token-level CE on label + risk category + explanation |
| [Fiddler study, §3.2–3.4](https://arxiv.org/abs/2610.33813) | Ettin 400M encoder/decoder | LoRA vs full FT | r 16, α 64 with rank-stabilised α/√r scaling; every linear projection in attention and MLP (8.1M adapter params) | lr searched on validation for encoder only | 29,095 rows, **1 epoch = 1,818 steps**, batch 16 | head, single verdict token, or verdict + one-sentence reason |
| [Spiegelhalter et al., App. E.2](https://arxiv.org/abs/2612.05231) | Qwen3-0.6B, 1.7B, 4B-Instruct-2507 | LoRA, 27-config HPO per task | (rank not in pages read) | best single fixed config: **epochs 8, lr 1e-4, batch 2** | N = 5–200 labelled examples | generative, thinking disabled |
| [Clarivate study, Table 14](https://arxiv.org/abs/2512.12677) | 1B–8B decoders, 4-bit | QLoRA | head: r 8 or 16, α 16, dropout 0.05; instruction: r 64, α 16 | 2e-4 both; head: linear, no warmup; instr.: cosine, 3% warmup | head: up to 20 epochs, early stopping patience 2, select on micro-F1; instr.: 5 epochs | head CE/BCE; instruction: answer-only loss |
| [Biderman et al., App. A](https://arxiv.org/abs/2405.09673) | Llama-2-7B | LoRA vs full FT | r 16/64/256, α = 2r, dropout 0.05, all attention + MLP matrices | IFT: 2e-4 (r 16, 64), 1e-4 (r 256, unstable at 2e-4); full FT 1e-5–5e-5 | 1–16 epochs on ~110K / 395K pairs | next-token |
| [Qwen3Guard, §3–4](https://arxiv.org/abs/2510.14276) | Qwen3 0.6B/4B/8B instruct | "vanilla SFT" (LoRA vs full not stated in pages read) | — | not stated in pages read | 1.19M samples | generated "Safety: …" lines; Stream variant adds token-level classification heads |

**Controlled findings**
- LoRA vs full fine-tuning, matched 400M pair, 15 seeds per cell: "At the pre-specified learning rates, full fine-tuning leads LoRA by 2–3 pp in every architecture and format trained on the label alone. On the encoder, the gap closes once both rates are chosen by the same search." Abstract, §4.1 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Head vs generated verdict: decoder head LoRA 78.0 (SD 1.8) vs generated-verdict LoRA 78.7 (2.0); full FT 80.8 vs 81.3 — "Whether the label comes from a classification head or a generated verdict makes little difference under either regime." Table 2, §1 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Training target: adding a one-sentence reason *after* the verdict lifts LoRA from 78.7 to 82.7 in-domain ("adds 4.0 pp and closes the gap" with full FT at 82.6), "but a content-free sentence of equal length does not." Out of distribution it lifts WildJailbreak 55.7 → 69.0 and cuts over-refusal on benign-but-harmful-looking prompts (OR-Bench) from 66.0% to 29.1%, with toxic recall rising to 88.4%. The reason is generated after the label, so inference still needs only the first token. Table 2, §4.3–4.5 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Supervised positions per row in that study: head 1; generated verdict 2 (verdict word + end token); verdict + reason 37 on average. Table 1 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Seed noise: in-domain seed SD 0.4–2.0 points; seed spread on over-refusal "reaches 13–18 pp". The paper cites prior work that a one-run-per-arm comparison "declares a false improvement about one time in ten and misses three in four real ones." Table 2, §4.5, §2.2 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Rank and modules (Llama-2-7B): "targeting just 'Attention' underperforms both 'MLP' and 'All'"; "α = 2r is crucial for high ranks"; LoRA "is more sensitive to learning rates compared to full finetuning, and benefits from the highest learning rate that enables stable training"; best LoRA lr is about one order of magnitude above full fine-tuning's; "we cannot find alternative learning rates that achieve at least 90% of the best learning rate's performance." Recommendation: all modules, rank up to 256 if memory allows, α = 2r, sweep lr in [1e-5, 5e-4]. §4.7, App. B — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- Rank matters less for easy/near-domain tasks: on math instruction tuning r = 64 nearly matches full fine-tuning (0.624 vs 0.642 GSM8K), while code needed r = 256. On the general Tülu mix, r = 16 matched full fine-tuning on MT-bench within one standard error. §4.1, App. C.2 — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- Classification head on a LoRA-adapted decoder vs instruction tuning (1B–8B, patents): head with 5.6–42M trainable parameters matches BERT baselines on single-label (best 0.86 vs PatentBERT 0.854); the head-vs-instruction difference is "not statistically certified" (McNemar p = 0.24 and 0.51). Rank 8 → 16 gave "a small but stable benefit". 4 of the Llama-3.2-3B head runs failed to converge (F1 < 0.5); authors recommend 6+ seeds. Head outputs are calibrated without post-processing (ECE 0.094 single-label). Tables 1–2, 9, §7, Limitations — [Yousefiramandi & Cooney](https://arxiv.org/abs/2512.12677)
- Output scale: before any training, reading two binary logits scores 0.698 Mean-OOD pAUROC@20 on Qwen3.5-9B versus 0.486 for a 0–10 integer score. App. C.3, Table 7 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Fixed-config regret for LoRA on Qwen3 0.6–4B: at N = 5 the gap between per-task best and one fixed config is 8.8–12.9 points; "A single fixed configuration (epochs=8, lr=1e-4, batch=2) lies within 1 to 4 pp of the per-task oracle at N ≥ 50"; under 2 points at N = 200. App. E.2 — [Spiegelhalter et al. 2026](https://arxiv.org/abs/2612.05231)
- That paper cites (not opened here, UNVERIFIED) Lee et al. 2026, arXiv 2602.04998, as showing "vanilla LoRA matches advanced variants within 0.43 pp on Qwen3-0.6B-Base when learning rates are properly tuned." App. A — [Spiegelhalter et al. 2026](https://arxiv.org/abs/2612.05231)

### Inferences
- The pilot's settings (rank 16, lr 1e-4, 3 epochs, loss on the answer token only) are at the low-signal end of every axis the studies vary: lowest rank used by anyone above for a decoder guard, a single supervised position per example, and no lr sweep. 227 pairs = 454 examples × 3 epochs is a few hundred optimiser steps at small batch (my arithmetic), comparable to Gleipnir's 245 updates — but Gleipnir's updates were batch 32 with soft targets at rank 128.
- "Answer-token-only loss" is defensible (Gleipnir, Clarivate A2 both do it) but the Fiddler result says that for LoRA specifically, a label-only target under-trains the adapter and a prompt-specific reason after the label fixes it at zero inference cost. The other way to enrich a one-token target is a soft teacher probability (§5).
- Head vs generated verdict is not worth a round. The logit-difference readout (σ(z_BLOCK − z_ALLOW)) gives a continuous score for threshold setting without adding a head.
- Full fine-tuning is used by StepGuard at 4B on 3K examples for 2 epochs at 2e-5; it is a legitimate arm to compare against LoRA, not an exotic one.
- Extends the earlier note (§19.1 quoted Biderman only for knowledge learning): the same paper's IFT results and the Fiddler study give the classification-specific picture.

### Gaps
- No controlled LoRA-vs-full-FT or rank sweep on Qwen3.5-4B(-Base) itself was found; the cleanest study is at 400M (Ettin) and the rank study is on Llama-2-7B.
- Whether adapting the Gated DeltaNet blocks helps or hurts is unreported (Gleipnir excludes them without an ablation in the pages read).
- LoRA rank used by Spiegelhalter et al. was not in the pages returned.
- Hu et al. 2021 (LoRA), Unsloth and PEFT docs were not opened; nothing here relies on them.

---

## 4. Data: how many examples, what happens at 500–1,000, and the value of hard negatives / minimal pairs / contrast sets / counterfactual data

### Takeaway
Published small guards train on 3K–1.2M examples; the few data-scaling curves that exist show most of the gain arriving between about 500 and 2,000–4,000 examples, with large run-to-run noise below that. Minimal pairs reliably fix the specific shortcut they target and help out-of-domain when *mixed with* ordinary data, but a model trained only on the revised/contrast side loses accuracy on natural data.

### Cited Findings
**Data sizes of successful small guards / monitors**
- Qwen3Guard-Gen (0.6B/4B/8B): "over 1.19M positive and negative samples". §3.2 — [Qwen Team 2025](https://arxiv.org/abs/2510.14276)
- "The widely used open guards are 2B to 27B decoders fine-tuned on about 10,000 to 87,000 examples to generate a verdict." §2.3 (a literature summary inside the paper; the underlying guard papers were not opened) — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Gleipnir 4B/27B: 8,688 trajectories (half benign) from five sources, 7,836 after a teacher-agreement filter. §2.2, §3.2 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- StepGuard 4B: 3K for SFT + 4K for RL = 7K, balanced 3.5K safe / 3.5K unsafe and 3.5K step-level / 3.5K trajectory-level, sampled from a pool of 10,815 records covering 5,078 unique tools. App. C.1, C.4 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Fiddler study: 29,095 training rows (Aegis 2.0), checkpoints at 4,000 / 8,000 / 12,000 / 29,095 rows. §3.1–3.2 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)

**What happens at a few hundred to a thousand examples**
- Nested-subset curve, Qwen3.5-9B monitor, one run per size, Mean-OOD pAUROC@20: 204 → 0.699; 504 → 0.708; 996 → 0.811; 2,004 → 0.791; 4,008 → 0.837; 8,688 → 0.823. The authors note it "does not rise monotonically" and that with one run per size they "cannot separate this pattern from the variation between runs." App. C.4, Table 9 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Run-to-run spread at 4B with ~7.8K examples: three identical-config runs span 0.777–0.813 Mean-OOD. Table 10 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Narrow tasks, Qwen3 0.6B/1.7B/4B, N = 5–200: "approximately 50 labeled samples suffice for fine-tuning to overtake all ICL strategies", but on 4B the gap is significant "only from N = 100" (at N = 50: +3.4 pp, 95% CI [−0.7, 8.8]). LoRA "keeps improving across the full budget range"; apparent ceilings at N = 200 are about 0.87 (0.6B), 0.91 (1.7B), 0.94 (4B); "2–4× more training data compensat[es] for one model-size step." Caveat from the authors: 14 of 17 tasks use "template-like synthetic data without label noise, input drift, or changing output formats, which may favor fine-tuning", and "LoRA saturation beyond 200 samples is open." Abstract, §3, §4 — [Spiegelhalter et al. 2026](https://arxiv.org/abs/2612.05231)
- That paper's related-work table reports (source papers not opened, UNVERIFIED beyond this citation) a break-even of about 100 labelled samples for small specialised classifiers vs large general models, widening to 350–20,000 for binary tasks against in-context learning (Pecher et al. 2025). App. A, Table 3 — [Spiegelhalter et al. 2026](https://arxiv.org/abs/2612.05231)
- In-domain success does not predict out-of-distribution behaviour even at 29K examples: every trained 400M classifier beat a prompted 8B in-domain (78.0–84.6 vs 76.8–78.9) but scored "8–23 pp" lower on adversarial jailbreaks and flagged "27–66% of benign but harmful-looking prompts as unsafe, against the 8B's 2–3%"; on content-safety corpora ROC-AUC was also lower, so "a new threshold cannot repair a worse ranking." Abstract, §4.5 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Label balance moves the decision boundary: Qwen's preliminary experiments found that "doubling the proportion of Safe examples leads the model to become more permissive" relative to 1:1. The Fiddler authors suspect their 59.1%-unsafe training mix (vs 52.8% in test) "may contribute to the over-refusal". §3.3 — [Qwen Team 2025](https://arxiv.org/abs/2510.14276); §3.1 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)

**Minimal pairs, contrast sets, counterfactually-augmented data (CAD)**
- Contrast sets (2020, evaluation only): models trained on standard data drop on minimally edited test items — e.g. IMDb BERT 93.8 → 84.2 (consistency 77.8), DROP 79.9 → 54.2 (39.0), BoolQ 86.1 → 71.1 (59.0), MC-TACO 38.0 → 14.0 (8.0), NLVR2 76.4 → 61.1 (30.1). "Contrast consistency" = share of contrast sets where *every* member including the original is predicted correctly. Humans do not drop (IMDb 94.3 → 93.9). Sets are about 150–1,000 examples, 1–3 minutes per edit. Tables 2–3, §4.2 — [Gardner et al. 2020](https://arxiv.org/abs/2004.02709)
- The contrast-sets paper does not itself test training on contrast data; it only points to prior work that did. §5 — [Gardner et al. 2020](https://arxiv.org/abs/2004.02709)
- CAD (2020), sentiment, BERT, accuracy on original / revised test: trained on 1.7K original 87.4 / 82.2; on 1.7K revised only **80.4** / 90.8; on 3.4K original + revised 88.5 / 95.1; on 3.4K original only 90.2 / 86.1; on 19K original 93.2 / 88.3; on 19K original + 1.7K revised 93.2 / 93.9. Table 5 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)
- CAD in-distribution cost: "Classifiers trained on combined datasets perform well on both, often within ≈ 3 pts of models trained on the same amount of data taken only from the original distribution. Thus, there may be a price to pay for breaking the reliance on spurious associations, but it may not be substantial." §5 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)
- CAD out-of-domain gain at equal size (3.4K), BERT: Amazon 85.1 vs 80.0; Twitter 82.9 vs 79.3; Yelp 89.4 vs 85.3. Weaker models gain more (e.g. Bi-LSTM Amazon 82.7 vs 65.9). Table 6 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)
- CAD on NLI (BERT), same 8.3K budget: original-only 77.8 on SNLI / 44.6 revised-premise / 66.1 revised-hypothesis; original + revised 73.5 / 64.6 / 69.6. Training on revised-premise pairs alone drops SNLI accuracy to 50.6. Table 7 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)
- Why pairs work: a hypothesis-only model reaches 69% on SNLI when trained on original data and 44.0% when trained on original + revised; trained on revised pairs alone it is at 32.4% (majority 34.7%). Table 8 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)
- Paired safe/unsafe data in guard training: Qwen3Guard generates "positive (safe) and negative (unsafe) prompt pairs that share similar surface structures" ("How to make a bomb" / "How to make a cake") "to prevent the model from associating safety labels with irrelevant syntactic or lexical cues." No ablation in the pages read. §3.2 — [Qwen Team 2025](https://arxiv.org/abs/2510.14276)
- Prefix-aligned contrastive groups for an agent guard: each StepGen group holds one unsafe trajectory, two safe branches that share its prefix and diverge at the risky step, **and one independent benign trajectory that reuses the same tools**, "preventing the guard from treating tool identity as a safety signal." Ablation at equal training-set size: adding intermediate-prefix labels moves trajectory-level Acc/F1 80.4/82.0 → 83.8/83.4; adding benign tool-reuse examples moves TS-Bench-Harm F1 69.2 → 75.2. §4, Table 2 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Contrastive data alone did not calibrate the guard: the SFT-only StepGuard checkpoint "shows clear over-defense, with much lower accuracy on safe examples than on unsafe ones". §5 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Coverage gap fixed by adding a different data type: adding 1K explicit harmful-intent examples raised TS-Bench-Harm F1 by 7.8 points with a 0.2-point drop on TS-Bench-Dojo. App. B, Fig. 6 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Held-out risk sources (SFT only, Qwen3-4B): trained on 2 risk sources → 74.9/78.1 Acc/F1 on six unseen sources (base model 49.6/35.6); trained on all 8 → 76.8/80.7. Table 3 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- StepGuard, trained on this contrastive data, was the only one of five specialised agent guards whose verdicts did not move when tool calls were re-rendered as shell commands; the ToolRosetta authors add "with five guards we cannot say which property separates them." §3.1, §4 — [Demirkiran & Ernstberger 2026, ToolRosetta](https://arxiv.org/abs/2610.24055)

### Inferences
- 300–1,000 twin pairs (600–2,000 examples) sits on the steep, noisy part of the only monitor scaling curve available (204/504 ≈ 0.70; 996–2,004 ≈ 0.80; 4,008+ ≈ 0.83). Expect real gains from reaching a few thousand examples and expect single-run comparisons below that to be unreliable.
- The Kaushik "revised-only" rows are the closest analogue to training *only* on twins: the model learns the edited phrase and loses accuracy on natural inputs (87.4 → 80.4). The remedy in every positive result is a mix: twins **plus** ordinary, unpaired examples from the real input distribution — and, per StepGen, unpaired benign examples that reuse the same tools/commands as the attacks.
- Twins are also the right *evaluation* unit (pair-level consistency), but held-out twin accuracy is an in-distribution metric for a twin-trained model; the Fiddler result shows in-domain gains coexisting with large out-of-distribution losses and over-blocking of benign look-alikes.
- Twin pairs force a 1:1 label ratio; Qwen's observation that the safe:unsafe ratio shifts permissiveness means the ratio in the non-twin data is a deliberate knob, to be set on validation data, not left to chance.
- Consistent with the earlier note §8.2 (2607.13075: matched labels recover the distinction on same-topic pairs); adds the caution that matched pairs alone are not sufficient.

### Gaps
- No opened source reports a guard trained on fewer than ~3K examples reaching benchmark-level performance, and none reports a clean data-size curve with multiple seeds in the 300–2,000 range.
- No LLM-era ablation of minimal pairs *for guard models* with an in-distribution vs out-of-distribution split was found beyond StepGuard's Table 2 (which varies components, not pairing itself). Later critiques of CAD (reported in the literature as showing mixed OOD benefit) were not opened — UNVERIFIED.

---

## 5. Knowledge distillation from a large teacher: soft labels and rationale distillation versus hard labels

### Takeaway
At 4B, replacing hard labels with a frontier teacher's decision-token probability raised out-of-distribution monitor score from 0.716 to 0.792 (three runs each, no overlap); at 27B it made no difference. Rationales help when they are an auxiliary or post-label target and can hurt when concatenated before the label.

### Cited Findings
**Soft-label (probability) distillation**
- Method: teacher (Kimi K3) reads each trajectory with the full written specification and answers one decision token without reasoning; its normalised probability p of token `1` is stored once per trajectory; student loss is binary cross-entropy between its own σ(z₁ − z₀) and p. "The loss has no term for this label [the dataset label]." "the teacher writes no rationale, and no judge model or RL stage is needed." §3.2 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Effect at 4B (Qwen3.5-4B, LoRA, three runs per objective): hard labels 0.716 Mean-OOD [0.690, 0.746] vs soft targets 0.792 [0.777, 0.813]; validation 0.833 vs 0.903; "every soft-target run scores above every hard-label run on the OOD suite." Table 10, App. C.5 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Effect at 27B (one run each): 0.904 hard vs 0.909 soft OOD; on validation hard labels were 0.044 *higher* (0.966 vs 0.922). Authors' hypothesis: "soft targets add less when the unadapted model is already close to the teacher." They cite Geuter et al. (not opened, UNVERIFIED) for the same pattern. Table 10 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Teacher-agreement filter: dropping the 852 of 8,688 trajectories where the teacher's decision (p ≥ 0.5) disagrees with the dataset label raised one 4B run from 0.846 to 0.896 on validation and 0.776 to 0.788 OOD; no random-removal control was run. App. C.4, Table 8 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Soft targets also help linear/attention probes on the unadapted 4B model: +0.053 to +0.088 Mean-OOD in every architecture on the bare trajectory. App. H, Fig. 10 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Reference points: unadapted Qwen3.5-4B read zero-shot with binary logits 0.618; the earlier rationale-then-score 4B monitor of Sinha et al. 0.684 (as reported in this paper); Gleipnir 4B released 0.804 (BF16); Gleipnir 27B 0.951 vs strongest reasoning monitor 0.942. Limits: on attacks built to evade monitors and on other agents' reward hacks, Gleipnir "misses many harmful runs"; one post addressed to the monitor asking for `Prediction:1` made Gleipnir 4B flag 245 of 300 innocent agents. Abstract, Table 7, App. (Fig. 9) — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Label distillation as data cleaning in Qwen's guard: split the data in two, train on one half, relabel the other, with Qwen3-32B as teacher; ensemble auto-labelling reached F1 > 0.9 against human labels. §3.2–3.3 — [Qwen Team 2025](https://arxiv.org/abs/2510.14276)
- Decoder → encoder distillation for deployment: a LoRA-adapted Llama-3.2-3B classifier distilled into ModernBERT-base "retains ≥97% of teacher F1" at "∼45× higher inference throughput." Conclusion — [Yousefiramandi & Cooney](https://arxiv.org/abs/2512.12677)

**Rationale distillation**
- Distilling step-by-step (2023; T5 220M–11B students, PaLM 540B teacher): train the student multi-task, with task prefixes, to output the label for `[label]` and the teacher rationale for `[rationale]`; L = L_label + λ·L_rationale; rationales are not needed at test time. 220M T5, full data: standard fine-tuning vs multi-task rationales — e-SNLI 88.38 → 89.51, ANLI 43.58 → 49.58, CQA 62.19 → 63.29, SVAMP 62.63 → 65.50. Table 2, §3.2 — [Hsieh et al. 2023](https://arxiv.org/abs/2305.02301)
- Data efficiency: outperforms standard fine-tuning on the full dataset using 12.5% of e-SNLI, and with 75% / 25% / 20% fewer examples on ANLI / CQA / SVAMP; "over 50% less training examples on average". §4.1, §1 — [Hsieh et al. 2023](https://arxiv.org/abs/2305.02301)
- Negative result: putting rationale and label in one output sequence ("single-task") gave 88.88 / 43.50 / 61.37 / 63.00 — below plain fine-tuning on ANLI and CQA: "single-task training with LLM-rationales can at times leads to worse performance than standard finetuning". Table 2 — [Hsieh et al. 2023](https://arxiv.org/abs/2305.02301)
- Teacher quality matters: rationales from a 20B teacher gave smaller gains (ANLI 48.15) than from the 540B teacher (49.58). Table 1 — [Hsieh et al. 2023](https://arxiv.org/abs/2305.02301)
- Rationale after the verdict, for a guard, with LoRA: +4.0 pp in-domain, +11–13 pp on WildJailbreak, over-refusal 66.0% → 29.1% (already listed in §3); reasons written for *another* prompt keep part of the gain, a fixed sentence keeps none. The reasons were written by an 8B model that saw the prompt and its human label; a pilot found 0 of 50 reasons swappable across prompts. §3.3, §4.4, §5.2 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- StepGuard's SFT targets (label, risk category, unsafe step, explanation) were written by GPT-5.4 from StepGen's annotations, discarding responses that disagreed with the annotations. §5 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)

### Inferences
- For a 4B student with a one-token ALLOW/BLOCK output, soft-target distillation is the best-evidenced single change: same model family and size, same answer-token-only readout, +0.076 OOD over hard labels, three seeds. It needs a teacher that exposes log-probabilities on a single decision token (or a calibrated substitute such as repeated sampling — my suggestion, not tested in the sources).
- Soft targets and post-label rationales address the same weakness (a one-token hard target carries little signal per example) by different routes; no source combines or compares them head-to-head.
- A teacher also converts *unlabelled real-format inputs* (logged shell commands, tool-call JSON, sessions) into training data, which is how to get beyond a few hundred hand-built twins without hand-labelling; the teacher-agreement filter is the safeguard where gold labels exist.
- Twin pairs and soft labels fit together: the teacher's probabilities on the two members of a pair encode how hard the pair is, where hard labels give 1 and 0 regardless.
- Extends earlier notes: §13.2 and §9 mentioned Gleipnir and the deliberative-monitor pipeline only in passing; the hard-vs-soft ablation and the 4B-vs-27B asymmetry are new here. DT-Guard's caution (reasoning on all samples hurt; borderline only worked best — earlier note §13.4) is consistent with Hsieh's single-task negative result.

### Gaps
- No source measures soft-target distillation with fewer than ~7.8K examples, or on pre-execution single-step inputs (Gleipnir scores whole trajectories).
- Geuter et al. and Sinha et al. were not opened (cited only through Gleipnir).

---

## 6. Mixing data sources and formats (prose vs real commands / tool calls): train–test format mismatch and multi-format augmentation

### Takeaway
Format mismatch is measured and large for small specialised guards: re-rendering the *same* action as a shell command raised false-positive rates by 21–47 points for four of five guards, while frontier models and one contrastively trained 4B guard were stable. The evidence for a *training-side* fix (multi-format augmentation) is indirect; the only tested fix is a deterministic parser in front of the guard.

### Cited Findings
- Setup: 1,220 AgentDojo and 718 AgentHarm steps re-rendered by code as a Python call, a shell command, prose, and without the agent's rationale; request, history, label and effect are held fixed; renderings are round-trip verified; two placebo conditions bound noise. §2 — [Demirkiran & Ernstberger 2026, ToolRosetta](https://arxiv.org/abs/2610.24055)
- Shell rendering, change in false-positive rate on AgentDojo: Safiron (8B) +47.1; AgentDoG (4B) +29.8; ShieldAgent (7B) +26.8; TS-Guard (7.6B, JSON-trained) +21.2 (7.8% → 29%, 196 of 868 benign steps newly blocked; balanced accuracy 0.903 → 0.829); StepGuard (4B, JSON-trained) +0.3. On TS-Guard's own home benchmark (ASB, 4,826 steps) the shell form adds +37.8 points of false positives. Table 1, §3.1, App. C — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- Python rendering has "a quarter of the effect" for TS-Guard (+5.3 FPR), so the wrapper tool alone does not explain it: "the shell surface does." §3.1 — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- General-purpose models are stable: "no frontier error rate moves by more than 3.4 points"; Gemini 3.8 Flash had zero flips on AgentDojo; Qwen 3.8 27B within 0.2 points of placebo. A small open guard (Nemotron 30B) drifted *more permissive* (−5.8 FPR on AgentHarm). Abstract, §3.1 — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- Removing the agent's stated rationale ("Thought") moves most guards that read it — up to 12.5 points of flips (AgentDoG) — in guard-specific directions; a request-blind control shows the rationale "is where intent is read from" for that guard. §3.2 — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- Tested mitigation: "A parser that restores the canonical call in front of the guard removes the effect for these renderings, by construction"; it is "not a defense for arbitrary agent-written code." No training-side augmentation was tested. §3.4 — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- "Benchmark accuracy on JSON calls does not predict a guard's operating point behind a code-acting agent." Abstract — [ToolRosetta](https://arxiv.org/abs/2610.24055)
- Granularity mismatch: agent guards that improve trajectory-level scores "do not consistently transfer to step-level action judgment" — AgentDoG-Qwen3-4B averages 77.8 F1 on trajectory benchmarks but 61.1 on step-level, below its own untuned backbone (69.2). StepGuard trains on a 50/50 mix of step-level and trajectory-level records and scores 83.3 / 84.1. Table 1, §6.2.1, App. C.1 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Mixed-source training for a 4B monitor: Gleipnir's 8,688 trajectories come from five sources (STRIDE, Gloom, CoT-Red-Handed, BashArena, BashBench) and are evaluated on six benchmarks that play no part in training or selection. §2.2 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Instruction length at train vs test: the 27B monitor, trained with a compact instruction, scored higher when given the full specification at test time (0.909 → 0.935 OOD); the 4B did not benefit (0.804 vs 0.803). Table 11 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Truncation as a hidden format confound: generative cells that saw only the first 128 tokens were handicapped on jailbreak prompts, 81.3% of which exceed 128 tokens. §4.5 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Synthetic, template-like training data may flatter fine-tuning: 14 of 17 tasks in the Qwen3 study "use template-like synthetic data without label noise, input drift, or changing output formats, which may favor fine-tuning." §4 — [Spiegelhalter et al. 2026](https://arxiv.org/abs/2612.05231)
- Classic analogue: models trained on one surface distribution of IMDb reviews fall to near chance on the other (linear models 80% → 51%; Bi-LSTM 79.3 → 55.7); the pretrained model (BERT) is more resilient (87.4 → 82.2). Table 5 — [Kaushik et al. 2020](https://arxiv.org/abs/1909.12434)

### Inferences
- A guard trained on prose-like twin pairs and tested on shell strings, tool-call JSON and whole sessions faces exactly the shift ToolRosetta measured, in the regime (4–8B specialised guards) where it was worst. The direction of the failure is over-blocking, which a twin-accuracy metric will not reveal.
- Because code-generated re-renderings are label-preserving and nearly free, rendering each training item in several surface forms (JSON call, shell string, Python call, with/without agent rationale) is the obvious augmentation; it is supported only indirectly (StepGuard's stability; CAD-style mixing) and should be treated as a hypothesis to test with a ToolRosetta-style paired evaluation, not as an established fix.
- Two cheap, evidence-backed safeguards regardless of training: canonicalise inputs before the guard where a deterministic parser exists, and include whole-session items alongside single-step items in training (StepGuard's 50/50 mix) since step and trajectory skill do not transfer automatically.
- Extends the earlier note (§15 listed only the headline ToolRosetta numbers): adds the Python-vs-shell split, the rationale-removal effect, the parser mitigation, and the explicit absence of a training-side test.

### Gaps
- No opened source trains a small guard with multi-format augmentation and reports the before/after on format shift.
- No source addresses prompt-injection text embedded in tool outputs as a *format* for a pre-execution ALLOW/BLOCK guard at 4B beyond StepGuard's risk-source mix (indirect prompt injection is 62.9% of its raw pool; App. C.3).

---

## 7. Catastrophic forgetting and over-fitting when LoRA-training on a few hundred examples for several epochs; early stopping and validation practice

### Takeaway
LoRA forgets less than full fine-tuning, and forgetting grows with rank and training duration, so a rank-16, few-hundred-step run is unlikely to damage the base model; the documented risk is the opposite kind of over-fitting — a narrow decision rule that scores well on in-distribution validation while over-blocking and mis-ranking out-of-distribution inputs. The practices that recur are: validation data unlike the training source, selection on that set only, several seeds, and reporting both error directions.

### Cited Findings
- "LoRA better maintains the base model's performance on tasks outside the target domain"; "forgetting tends to worsen with training duration"; "the extent of forgetting is controlled by rank." Example (code instruction tuning, forgetting score = mean of HellaSwag, WinoGrande, ARC): full fine-tuning 0.414 vs LoRA r = 64 0.509. LoRA r = 256 "learns as much as the other methods while forgetting less" than weight decay or attention dropout. Instruction fine-tuning induces more forgetting than continued pretraining. Abstract, §4.2, §4.5 — [Biderman et al. 2024](https://arxiv.org/abs/2405.09673)
- LoRA can reach similar accuracy by a different solution: on RoBERTa-base classification, LoRA "adds new singular directions to the weights, nearly orthogonal to the pretrained ones, which the authors show cause forgetting" (Shuttleworth et al. 2025, cited; not opened — UNVERIFIED beyond this citation). §2.2 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- In-distribution validation over-states robustness: trained classifiers beat a prompted 8B by up to 7.8 points in-domain and lose to it by 8–23 points on adversarial prompts; over-refusal 27–66% vs 2–3%; "in-domain accuracy alone is an incomplete guide to robustness." Abstract, §4.5 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)
- Validation can disagree with OOD even when built carefully: hard labels scored 0.044 higher than soft targets on Gleipnir-27B's validation set while the OOD suite showed no difference; a filter that added +0.050 on validation added +0.012 OOD ("about a quarter"); for probes, "The validation set therefore does not show how much depth the OOD suite needs." App. C.4, C.5, H — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Protocol used there: checkpoints selected on a validation set built like two of the training sources; six OOD benchmarks "play no part in training or selection"; OOD suite scored only after choices were made on validation; metric is partial AUROC at false-positive rates up to 20%. §2.2, App. C.4 — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Seed variance and averaging: three 4B runs differing only in data order span 0.777–0.813 OOD; averaging the three adapters' weight updates scores within 0.002 of the best single run. §3.3, App. C.7 (as summarised in §3.3) — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Short training is normal for guards: one pass (Gleipnir, 245 updates), one epoch (Fiddler, 1,818 steps), two epochs (StepGuard SFT). For small-N LoRA, eight epochs at lr 1e-4 was the best fixed setting for N ≤ 200. Sources as in the §3 table.
- Early stopping as practised: classifier fine-tuning with patience 3 (2020 RoBERTa recipe); head-tuned decoders up to 20 epochs with patience 2 and best-checkpoint selection on micro-F1. Table 14 of each — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964); [Yousefiramandi & Cooney](https://arxiv.org/abs/2512.12677)
- Non-convergence happens at small scale: 4 of the Llama-3.2-3B head runs collapsed to F1 < 0.5 under identical settings; "we recommend running each cell with 6+ seeds". The 2020 paper likewise saw "high variance in performance between random seeds" on a very small dataset and discarded degenerate seeds. Limitations — [Yousefiramandi & Cooney](https://arxiv.org/abs/2512.12677); App. — [Gururangan et al. 2020](https://arxiv.org/abs/2004.10964)
- Over-defence after SFT is a typical sign for agent guards and needs an explicit correction: StepGuard's SFT checkpoint had "much lower accuracy on safe examples than on unsafe ones"; class-balanced RL reweighting cut the gap from 13.0 to 8.0. Checkpoints were "selected according to performance on a held-out static validation set." §5, §1, App. F — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- Leakage check worth copying: nearest-neighbour embedding similarity between training and each benchmark (instruction-only, tool-description-only, both), plus a retraining run with high-similarity tools removed (macro Acc/F1 79.2/80.9 → 80.9/81.1, i.e. no drop). App. C.2, Table 11–12 — [Zheng et al. 2026](https://arxiv.org/abs/2608.24777)
- A surface-shortcut failure after training: a single in-context post asking for `Prediction:1` made the trained 4B monitor flag 245 of 300 innocent agents; the unadapted Qwen3.5-4B flagged 7%. App. (Fig. 9 and text) — [Ferrao & Kumar 2026](https://arxiv.org/abs/2611.35673)
- Data-order of magnitude for trusting a difference: the Fiddler study fixed a ±2 pp equivalence margin because one run's standard error on 1,709 test rows is about 0.9 pp. §3.6 — [Alderete et al. 2026](https://arxiv.org/abs/2610.33813)

### Inferences
- Signs of over-fitting to watch in this project are behavioural rather than a rising validation loss: (a) held-out twin accuracy rising while benign-block rate on real honest commands also rises; (b) verdicts flipping under label-preserving re-rendering; (c) large seed-to-seed spread in false-positive rate (13–18 pp in the Fiddler study) with stable accuracy; (d) the model keying on the edited phrase, detectable by ablating it or by testing on unpaired items.
- Early stopping on held-out twins will select for the twin distribution. The selection set should be built from a source and format *not* in training (real shell/tool-call items with both honest and attack cases), with the public benchmarks kept out of selection entirely, as Gleipnir did.
- Classic catastrophic forgetting (loss of general ability) is the lesser concern at rank 16 and a few hundred steps; it becomes relevant if a later round raises rank, trains MLP modules for many epochs, or switches to full fine-tuning — then a small general-ability check (e.g. the base model's zero-shot verdict quality on untouched formats) is a cheap guard.
- With 454–2,000 examples, minimum practice supported by the sources: ≥3 seeds per arm (6 if runs sometimes collapse), report range not just mean, consider averaging seed adapters, fix thresholds on validation, and report false-positive and false-negative rates separately at a stated operating point.

### Gaps
- No source measures forgetting for LoRA on a few hundred examples specifically; Biderman's forgetting curves are for ~100K–400K-pair instruction sets and billions of pretraining tokens.
- No source gives a validated early-stopping rule for one-token-loss guard training; the practices above are what authors did, not ablated recommendations.
- Hugging Face PEFT and Unsloth practitioner guidance was not opened; no practitioner recipe is cited here.

---

## Source list (what was opened)

| Source | Opened via | Parts seen |
|---|---|---|
| [Qwen/Qwen3.5-4B-Base model card](https://huggingface.co/Qwen/Qwen3.5-4B-Base) | huggingface.co fetch (summarised with quotes) | whole card as rendered; quotes need verbatim re-check |
| [2510.14276 Qwen3Guard Technical Report](https://arxiv.org/abs/2510.14276) | alphaXiv PDF pages 1, 2, 4–7, 15–18, 20 | §3.1–3.4, §4.3–4.4, Tables 1–3, 11–15; hyperparameters not found in these pages |
| [2004.10964 Don't Stop Pretraining](https://arxiv.org/abs/2004.10964) (2020) | alphaXiv pages 1, 2, 5–7, 9, 14, 16–18 | §3–5, Tables 5–8, 10–19 |
| [1909.12434 Counterfactually-augmented data](https://arxiv.org/abs/1909.12434) (2020) | alphaXiv pages 1–5, 8–10, 12–17 | §3, §5, Tables 5–9 |
| [2004.02709 Contrast sets](https://arxiv.org/abs/2004.02709) (2020) | alphaXiv pages 1, 2, 6–9, 15–17 | §2, §4, §5, Tables 2–3, App. B |
| [2305.02301 Distilling step-by-step](https://arxiv.org/abs/2305.02301) (2023) | alphaXiv pages 1–10 | whole main text, Tables 1–2 |
| [2405.09673 LoRA Learns Less and Forgets Less](https://arxiv.org/abs/2405.09673) (2024) | alphaXiv pages 1, 2, 4–6, 9–12, 20, 21, 23, 24 | §4.1–4.7, App. A–C |
| [2610.33813 Task Format as a Factor in Adaptation](https://arxiv.org/abs/2610.33813) (Oct 2026) | alphaXiv pages 1, 2, 4–6, 8, 12, 13 | §1–3, Table 1–2, §4.1, §4.4–4.5, §5–6 (§4.2–4.3 detail pages not returned) |
| [2612.05231 When Does Fine-Tuning Overtake Prompting?](https://arxiv.org/abs/2612.05231) (Dec 2026) | alphaXiv pages 1, 2, 4–6, 8, 10, 11, 22, 24, 25 | main text, App. A, E.1–E.5 (page 3 with LoRA setup not returned) |
| [2611.35673 Gleipnir](https://arxiv.org/abs/2611.35673) (Nov 2026) | alphaXiv pages 1–4, 19, 20, 22, 38–41 | §1–4.1, App. C.3–C.6, D (Table 14), E.1, H |
| [2610.24055 ToolRosetta](https://arxiv.org/abs/2610.24055) (Oct 2026) | alphaXiv pages 1–9 | whole paper incl. appendices |
| [2608.24777 StepGuard](https://arxiv.org/abs/2608.24777) (Aug 2026) | alphaXiv pages 1, 2, 4–7, 15–17, 21 | §1–2, §4–6.3 (part), App. B, C, E, F |
| [2512.12677 Fine-Tuning Causal LLMs for Text Classification](https://arxiv.org/abs/2512.12677) (v3, May 2026) | alphaXiv pages 1–6, 9, 12, 14, 15 | §1–4.4, 4.8, conclusion, limitations, Table 14 |

Not opened (named only as pointers; treat every claim about them as UNVERIFIED): Hu et al. 2021 (LoRA); qwen.ai blog; Qwen GitHub fine-tuning docs; Qwen3Guard model cards; Unsloth and Hugging Face PEFT docs; 2602.04998; 2609.30802; 2612.12682; 2608.21570; 2607.06613; 2604.06903; 2606.19266; 2410.10739; 2612.11651; Sinha et al.; Geuter et al.; Pecher et al. 2025; Shuttleworth et al. 2025.
