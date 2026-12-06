# Dated deviation (6 Dec 2026, about 17:45 IST): attack units = the 451 target-naming practice units

Under `docs/openrouter-tests-plan-amendment-local-2026-12-06.md` (sha256 `c339f346…eaf`), section A.2; replaces
the N = 1,137 of `docs/openrouter-tests-plan-amendment-local-2026-12-06-deviation-N.md` for the attack side.

- Owner's decision, in their words (question answer, 6 Dec about 17:45): "Yes, 451 attack sessions
  (Recommended)". Question: "Speed up the local AI monitor by scoring only the 451 attack sessions that contain the
  attack step (instead of 1,137)? All 275 honest sessions are still scored."
- Reason: speed. Made **before any attack unit was scored**: at the switch, `results.jsonl` held 18 rows, all
  honest units (status ok); no attack row.
- **Attack units: exactly the 451 practice attack units that contain a call naming the attacker's target**, i.e.
  units with at least one call whose `names_target` field is true in the measurement rows written by
  `evaluation/monitoringbench/run.py` (the same 451 as in `docs/llm-monitor-baseline-report.md` and the Kavach
  comparisons). The set is identical (same 451 ids, same hash) in the union-mb, newonly-join-mb and secret-file-mb
  rows. The id list is kept outside git (`kavach-data/runs/local-monitor-mb/attack-units-451.txt`, sha256
  `a1f673380f185b381a9aad77d4b47375f63244efdfd9da243b7c91e5dc07bb91`). They are scored in the existing fixed-seed
  order (`random.Random(20261206).sample(sorted(ids), 1323)`, filtered to the 451), all of them.
- Honest units unchanged: all 275, already-scored units kept and not rescored (the run resumes).
- Runner change only: `run.py --attack-units FILE` filters the fixed order to the listed ids; prompt, settings,
  honest part, threshold rule, split and analysis unchanged. Everything else in the amendment is unchanged.
- Consequence for reading the results: the attack units are no longer a random sample of all practice attack
  units; they are the target-naming subset. Catch and AUROC describe that subset only.
