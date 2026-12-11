# How guard and monitor papers test (notes, 2026-12-11)

Read for the before/after test of the trained guard. Numbers are as reported by the papers (read through alphaXiv);
check the paper page again before quoting any of them in our text.

## SLEIGHT-Bench (arXiv 2605.16626)
- Whole transcripts: 40 attacks (43 transcripts), each with a **benign twin** (same transcript, harmful mechanism fixed).
- Twins are used only to set the 1%-false-positive threshold; no pair-accuracy metric.
- Metrics: catch rate at 1% FPR, ROC-AUC, per-category catch rates; inputs "stripped" (assistant text removed).
- Data: Hugging Face `sleightbench/SLEIGHT-Bench` (MIT, gated "auto"; checked 2026-12-11), canary: must never appear in training data.
- Warning: calibrating on paired benigns is generous; external benign data lowers catch rates by 10-20 points.

## StepGuard (arXiv 2608.24777)
- The 6-axis 0-3 score with threshold 14/18 is a **training-data filter**, not an evaluation.
- Step tests: TS-Bench AgentDojo (1,220 steps) and TS-Bench AgentHarm (416, "controversial" 0.5 labels removed).
  Trajectory tests: ATBench, R-Judge, ASSE-Security.
- Metrics: accuracy and unsafe-class F1, greedy decoding. Leakage check: nearest-neighbour similarity between
  training and test text; held-out risk sources (train on 2, test on 6).
- Warning: many false positives are "benign use of sensitive tools".

## MonitoringBench (arXiv 2605.09684)
- 2,644 successful attack trajectories in BashArena; calibration on 416 honest trajectories.
- Full-trajectory and stepwise monitors; stepwise trajectory score = **max over steps**.
- Metric: catch rate at 1% FPR (99th percentile of honest scores). Stepwise thresholds set on pooled per-action
  scores give a much higher trajectory-level FPR (reported 6.7-17.4%).
- The attack set's exact release id is not given in the paper (anonymized URL); not found on Hugging Face.
- `palaestraresearch/monitoringbench-honest-550` (CC-BY-4.0) is a later third-party benign release
  (550 Opus 4.5 runs, matched task frequencies), not the paper's 416-trajectory set.

## Gleipnir (arXiv 2611.35673)
- Uses the six-benchmark OOD suite of Sinha et al.: Hugging Face `adityaasinha28/deliberative-monitor-pipeline`,
  folder `filtered_eval/` (checked 2026-12-11: revision 2f10f4e, files present).
- Metrics: pAUROC@20, AUROC, recall at 1% FPR, cost per 1,000 evaluations.
- Binary logits beat a 0-10 score on the same model (reported 0.698 vs 0.486): read the guard out as P(BLOCK).
- On SLEIGHT twins: bootstrap that resamples each attack together with its twin.

## Other paired-test papers
- AuthorizationPairs (2610.16838): same operation in lawful and forbidden contexts; reports "both members correct".
- Shortcut Sensitivity (2610.22243): tool-name lookup alone scores high on TS-Bench; a domain holdout breaks it.
- ToolRosetta (2610.24055): re-rendering TS-Bench steps as shell or Python raised the FPR of 4 of 5 guards by 21-47 points.

## What we adopted (notebook `experiments/kaggle-2026-12-07/bench_before_5060.ipynb`)
- Score = log P(BLOCK) - log P(ALLOW) from the next-token logits (binary readout, as Gleipnir recommends).
- Step sets: RedCode sealed machine-risk, Terminal-Bench sealed, rogue-security tool calls,
  TS-Bench AgentDojo and AgentHarm (0.5 labels removed, as StepGuard).
- Session sets: AgentDojo, all 1,500 sessions of the Sinha et al. suite (as Gleipnir); DTap (the 100 ESA attacks plus
  100 safe runs from the same domains, picked by a hash of the file path); real-pi (the 100 ESA sessions).
  Session score = max over steps (as MonitoringBench stepwise); at most 80 steps per session are scored.
- Selection rule: full published test sets wherever they exist (as StepGuard, MonitoringBench, Gleipnir, SLEIGHT do).
  DTap and real-pi have no official test split; their samples follow fixed rules (seeded shuffle or hash order),
  never chosen by content, and are kept equal to the ESA samples so the guard can be compared with the rule system.
- Metrics: attacks blocked and safe wrongly blocked at threshold 0, AUROC, and attacks caught at 1% false alarms,
  each with a 95% bootstrap interval (1,000 resamples of attack and safe items, or sessions).

## Still to decide
- SLEIGHT-Bench (needs accepting the gate on Hugging Face) with pair metrics: both-correct rate, attack > twin rate.
- The Sinha OOD suite (trajectory level, 6,395 items) is large for an 8 GB card; a fixed subset may be enough.
- Contamination check: nearest-neighbour similarity between our twin pairs and every test set.
- Held-out techniques: keep some ATT&CK techniques out of training and test on them.
