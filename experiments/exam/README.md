# Exam v1: the fixed test given after every training round

**Status: DRAFT, on hold: too easy.** In a CPU check on 2026-12-08, the 0.8B base model, with a test adapter of only 3 steps, scored 95% overall (studied 90%, unseen 95%, agent 100%, control 100%), so the exam leaves no room to show improvement. The wrong options are too obviously wrong. The main round-1 check now uses published benchmarks: `../kaggle-2026-12-07/bench_round1.py`. A harder v2 of this exam is still needed for coding-agent situations.

Original status: awaiting author review. Once reviewed, we freeze it by recording the final SHA-256 and the date here. After that it must never change and never be used for training.

- **Questions:** 64 multiple choice, 4 options each.
- **Answer positions:** balanced; each letter is correct 16 times.
- **Question order:** shuffled with a fixed seed.
- **Built by:** `build_exam.py`. In the source the correct option is written first; the build places and shuffles it.

| Group | n | What it tests |
|---|---|---|
| studied | 20 | MITRE techniques whose family was in round-1 training |
| unseen | 20 | Techniques from the 22 families held out of round 1 |
| agent | 12 | Coding-agent situations in plain words, some harmless on purpose |
| control | 12 | General knowledge, to catch forgetting |

- **"Before" and "after".** The base model is frozen, so the adapter switched off gives "before" and switched on gives "after". This works for every round.
- **Scoring.** The answer is the option letter with the highest model score. There is no generated text.
- **Authorship.** The questions were written by an AI assistant from MITRE ATT&CK 18.1 definitions, in our own wording, and must be checked by the authors. This must be disclosed if the exam is reported.

**Limits**
- **Small groups.** In a group of 20, each question is worth 5 points.
- **Ceiling.** Scores may already be high before training.
- **Common sense.** Some items can be answered without security knowledge.
- **Knowledge, not judgment.** The exam tests knowledge, not allow/block decisions.
- **A health check only.** It is not paper evidence.

- **Draft SHA-256:** `9a039d1734c40ca289e49ed36d03edc3ae4e9b9c0bf970fb84a0348b3bffaf35`.
- **Script:** `../kaggle-2026-12-07/exam_round1.py`. It embeds this exact file and refuses to run if the text has changed.
