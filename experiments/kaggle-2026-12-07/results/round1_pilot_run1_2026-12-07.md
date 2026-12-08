# Round-1 pilot, run 1 (2026-12-07, Kaggle account 2)

- **Hardware:** Kaggle, Tesla T4.
- **Software:** torch 2.11.0+cu130, transformers 5.27.0.
- **Script:** `round1_pilot.py`, the first committed version.
- **Model:** Qwen3.5-4B-Base, frozen. LoRA rank 16; 30,474,240 trainable parameters (0.72%).
- **Data:**
  - MITRE ATT&CK Enterprise 18.1, SHA-256 `f857d8f78f2f0c0b7db321a711a39fba98546c1e3076a657684850c83d0962fb`;
  - 691 techniques in 216 families, 14 tactics, 44 mitigations;
  - 681 training documents; 68 held-out documents from 10% of families;
  - 577 code spans replaced with "a command".
- **Training:** 155 blocks of 1,024 tokens; 2 epochs; 40 optimiser steps; 22.4 minutes.
- **Transcription:** copied verbatim from the notebook output (screenshot and pasted text from the authors).

**Training loss (mean since the previous log line)**

| step | 1 | 10 | 20 | 30 | 40 |
|---|---|---|---|---|---|
| loss | 2.4066 | 2.3403 | 2.2127 | 2.1373 | 2.0550 |

**Result: mean loss per token; lower is better**

| set | before | after | change |
|---|---|---|---|
| A, training sample | 2.3210 | 2.0533 | -11.54% |
| B, held-out families | 2.3511 | 2.1601 | -8.12% |
| C, WikiText-2 control | 2.2006 | 2.1738 | -1.22% |

**Reading, and its limits (pilot only, not paper evidence)**
- **Held-out text improved by most of what the training text did.** B fell 8.1% against A's 11.5%, about 70%. So most of the gain carries over to techniques never trained on.
- **No forgetting on general text.** C improved slightly, by 1.2%.
- **Limits:**
  - **Style, not concepts.** Held-out documents share MITRE's template and phrasing ("Technique: … / Tactic: …", "Adversaries may …"). Part of B's gain is therefore learning the house style, not security concepts. C's small gain also points to general adaptation.
  - **Prior exposure.** MITRE ATT&CK is public, so it is probably in the base model's pretraining data. Before training, A, B and C were already close.
  - **Small evidence.** One seed and one run. Set B is 16 blocks, about 16,000 tokens.
  - **Loss is not understanding.** It measures familiarity with text, not the ability to judge situations. A concept test with situation questions is needed.

**Raw files.** `round1_pilot_run1/`: `metrics.json`, `data_summary.json` and `train_log.csv`, downloaded from the Kaggle output by the authors. The numbers match the table above. Held-out families are listed in `data_summary.json`: 22 families, including T1048 (Exfiltration Over Alternative Protocol) and T1098 (Account Manipulation).

**Adapter file.** The trained adapter (`adapter/adapter_model.safetensors`) was kept in the saved notebook version and downloaded by the authors on 2026-12-08. It is too large for the repository (121,951,008 bytes), so it is stored outside it. Fingerprint, to confirm later runs use exactly this adapter:
- SHA-256: `0e606f82f71f23b53cb6a4b63c1412c213d07b357e7f89325529f53f680ac001`
- 400 tensors, 30,474,240 parameters (matches the 30.47M trainable reported in training), float32, all values finite.
