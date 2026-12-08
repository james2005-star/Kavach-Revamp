# Mac speed test, run 1 (2026-12-08)

**What.** `speed_test_mac.py` (the version that scores only the last position, like `logits_to_keep=1` on Kaggle), run by the authors on their own laptop. The same guard-shaped prompts, lengths, warm-up (3) and timed runs (10) as the Kaggle test. Question: how fast is the guard on the hardware it is meant for, a developer's laptop?

**Machine.** Apple M1 Max, 32 GB unified memory, macOS 27.2.1, MLX 0.32.5, mlx-lm 0.32.2, Python 3.12.15, GPU backend. Raw files: `speed_mac_run1/`.

**Status.** Pipeline check and pilot, not paper evidence. One run on one machine. Power and temperature were not controlled: all models ran back to back in one long session, and the 9B download (19.3 GB, about 15 minutes) happened mid-run.

**Earlier attempt discarded.** A first run scored every prompt position in "one check" (the T4 scored only the last), which made the Mac look slower. It was stopped, kept on the laptop as `speed_results_mac_v1_allpositions.csv`, and is not used here.

## Results (median ms; GB = peak memory; all outputs finite)

| Model | Prompt tokens | One check | (p90) | Check + 32-token reason | GB |
|---|---|---|---|---|---|
| Qwen3.5-0.8B, bf16 | 521 | 135.4 | 143.6 | 451.6 | 2.21 |
| | 1,040 | 263.5 | 271.2 | 627.6 | 2.53 |
| | 2,062 | 533.4 | 552.7 | 859.5 | 2.86 |
| | 4,104 | 1,227.6 | 1,277.8 | 1,525.9 | 3.39 |
| Qwen3.5-2B, bf16 | 521 | 477.0 | 494.3 | 959.8 | 4.29 |
| | 1,040 | 938.3 | 1,114.6 | 1,451.0 | 4.61 |
| | 2,062 | 1,642.7 | 1,797.4 | 2,113.6 | 4.95 |
| | 4,104 | 3,172.6 | 3,505.7 | 3,749.2 | 5.46 |
| Qwen3.5-4B, bf16 | 521 | 1,184.2 | 1,222.7 | 2,230.3 | 9.06 |
| | 1,040 | 2,287.7 | 2,357.3 | 3,368.7 | 9.49 |
| | 2,062 | 4,313.1 | 4,433.1 | 5,366.5 | 10.06 |
| | 4,104 | 8,669.7 | 12,501.6 | 9,975.6 | 11.00 |
| Qwen3.5-4B, 4-bit | 521 | 1,509.2 | 1,560.0 | 1,927.5 | 3.49 |
| | 1,040 | 2,982.2 | 3,054.3 | 3,508.5 | 3.74 |
| | 2,062 | 5,225.9 | 6,730.5 | 5,707.0 | 4.17 |
| | 4,104 | 14,918.5 | 15,231.8 | 16,258.5 | 5.07 |
| Qwen3.5-9B, 4-bit | 521 | 2,839.7 | 2,938.7 | 3,727.0 | 5.93 |
| | 1,040 | 5,348.6 | 5,828.8 | 5,992.4 | 6.25 |
| | 2,062 | 13,511.4 | 14,364.1 | 16,667.9 | 6.82 |
| | 4,104 | 28,316.2 | 31,155.1 | 32,227.9 | 7.78 |

## Mac against the Kaggle T4

T4 numbers: 0.8B and 4B from `speed_control_run1_2026-12-08.md`; 2B and 9B from `speed_run2_2026-12-07.md` (the T4 9B was 16-bit split over two GPUs, so that pair is not like for like).

| Model | Tokens | One check, Mac / T4 (ms) | Check + reason, Mac / T4 (ms) |
|---|---|---|---|
| 0.8B | 521 | 135 / 143 | **452** / 1,569 |
| 0.8B | 4,104 | 1,228 / 1,295 | **1,526** / 2,743 |
| 2B | 521 | 477 / **194** | **960** / 1,673 |
| 2B | 4,104 | 3,173 / **1,695** | 3,749 / **3,203** |
| 4B | 521 | 1,184 / **485** | **2,230** / 2,462 |
| 4B | 4,104 | 8,670 / **4,453** | 9,976 / **6,545** |
| 9B (Mac 4-bit) | 521 | 2,840 / **655** | 3,727 / **3,262** |
| 9B (Mac 4-bit) | 4,104 | 28,316 / **6,234** | 32,228 / **9,164** |

## Reading

- **The 0.8B is fast enough on a laptop.** One check matches the T4 (135 vs 143 ms at about 520 tokens), and with a written reason the Mac is 2–3.5 times faster.
- **Reading the prompt is the Mac's weak point.** From the 2B up, one check on the Mac takes about 2–2.5 times as long as on the T4. Writing the reason (word by word, limited by memory speed) is where the Mac does well, so its advantage shrinks as prompts get longer and the reading share grows.
- **The 4B costs seconds per check on the laptop:** about 1.2 s at 520 tokens, 2.3 s at 1,000 and 8.7 s at 4,100. That is usable only if the prompt the guard reads stays short, which is a design constraint on how much of the session record goes into each check.
- **4-bit compression saves memory, not time, here.** The 4B used 3.5–5 GB instead of 9–11 GB, but one check was slower at every length (1,509 vs 1,184 ms at 520 tokens; 14,919 vs 8,670 ms at 4,100). Only check + reason at the shortest prompt was faster (1,928 vs 2,230 ms).
- **The 9B is too slow on this laptop** (2.8 s at 520 tokens, 28 s at 4,100), though it fits easily in memory (under 8 GB at 4-bit).
- **Memory is never the limit** on a 32 GB machine; the largest peak was 11 GB.
- **Possible slowdown from heat or power.** Some long-prompt rows grow faster than prompt length (9B: 5.3 s at 1,040 tokens, 13.5 s at 2,062; 4B bf16 at 4,104: p90 12.5 s against a 8.7 s median). That fits a laptop throttling late in a long run. For any number used in the paper: re-run on mains power, with nothing else running, a cool-down between models, and the models fetched beforehand.
