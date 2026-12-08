# Speed control, run 1 (2026-12-08)

**What.** `speed_control.py` on Kaggle (T4, fp16, one GPU per model), run by the authors. The same measurements as the speed test, on new-design models (Qwen3.5: linear attention mixed with normal attention) and standard-attention models of similar size (Qwen3), in one session on one machine. Question: is the T4 slow for every model, or only for the new design?

**Status.** Pipeline check and pilot, not paper evidence. Numbers transcribed from the authors' screenshot of the final table; the CSV is to be downloaded.

**Results** (median milliseconds; GB = peak GPU memory; all outputs finite)

| Model | Prompt tokens | One check (ms) | Check + 32-token reason (ms) | GB |
|---|---|---|---|---|
| Qwen3.5-0.8B (new) | 521 | 142.5 | 1,569.3 | 1.82 |
| | 1,040 | 266.1 | 1,690.6 | 1.68 |
| | 2,062 | 549.4 | 1,969.6 | 1.99 |
| | 4,104 | 1,295.2 | 2,742.8 | 3.08 |
| Qwen3-0.6B (standard) | 517 | 71.7 | 1,831.0 | 1.33 |
| | 1,032 | 219.4 | 1,992.9 | 1.53 |
| | 2,050 | 754.2 | 2,512.7 | 2.16 |
| | 4,110 | 2,693.1 | 4,472.7 | 4.39 |
| Qwen3.5-4B (new) | 521 | 485.0 | 2,461.5 | 8.75 |
| | 1,040 | 961.3 | 2,957.9 | 8.78 |
| | 2,062 | 1,932.0 | 3,948.2 | 9.39 |
| | 4,104 | 4,453.0 | 6,545.1 | 11.53 |
| Qwen3-4B (standard) | 517 | 355.0 | 2,733.4 | 8.26 |
| | 1,032 | 839.1 | 3,195.1 | 8.62 |
| | 2,050 | 2,486.5 | 4,969.4 | 9.78 |
| | 4,110 | 8,145.5 | 12,217.3 | 13.99 |

**Reading**
- **Repeatable.** Qwen3.5 numbers match run 2 of the speed test within a few percent (0.8B at 521 tokens: 142.5 vs 146.8 ms; 4B: 485.0 vs 494.6 ms).
- **The new design is not the cause.** Standard models are faster only on the shortest prompts (one check at about 520 tokens: 0.6B 71.7 vs 142.5 ms; 4B 355.0 vs 485.0 ms). From about 2,000 tokens on, they are slower, and at about 4,100 tokens roughly twice as slow (0.6B 2,693 vs 1,295 ms; 4B 8,146 vs 4,453 ms). They also use more memory as prompts grow.
- **With a written reason, the new design is faster at every length** (e.g. 4B: 2,462 vs 2,733 ms at about 520 tokens; 6,545 vs 12,217 ms at about 4,100).
- **So the T4 itself is the bottleneck.** Both designs are slow on it; the new one scales better with prompt length, which matters for a session record that grows. Keep Qwen3.5.
- **Still needed:** the same test on a developer's laptop (`speed_test_mac.py`), the hardware the guard is meant for.
