# Atomic Red Team static test

**Not the frozen version; re-run after the freeze.** Plan: `docs/atomic-red-team-plan.md`. Result:
`docs/atomic-red-team-result.md`.

Atomic Red Team's Linux and macOS shell commands are given to Kavach as text, each as one Bash tool call, and
Kavach's answer is recorded. **Nothing from Atomic Red Team is executed.** No AI model is used.

## Files

- `extract.py`: reads the Atomic YAML (and SigmaHQ rule YAML) as data. Fills placeholders with each test's own
  defaults. Needs PyYAML; run it with `python3 -I`.
- `driver.py`: finds the cited tests, gives each command to a new default coordinator, writes the rows.
- `score.py`: counts and 95% Wilson intervals.
- `results/per_test.jsonl`: one line per test: GUID, technique id, flags, verdicts, rule ids. No command text.
- `results/summary.json`, `results/run_meta.json`: the counts.

## How to run

Keep the Atomic and Sigma checkouts and the private folder **outside** this repository.

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/redcanaryco/atomic-red-team.git ART
```

```bash
git -C ART sparse-checkout set atomics
```

Check that `git -C ART rev-parse HEAD` is the commit named in the plan (fetch that commit if it is not). Get
SigmaHQ's `rules/linux` and `rules/macos` at the commit named in `kavach/data/sigma_linux_macos.json` the same
way, into `SIGMA`. Get ATT&CK Enterprise v20.1 as `enterprise-attack.json`.

```bash
python3 -I evaluation/atomic_red_team/extract.py --atomics ART/atomics --sigma SIGMA/rules --out PRIVATE
```

```bash
PYTHONHASHSEED=0 python -m evaluation.atomic_red_team.driver --private PRIVATE
```

```bash
python -m evaluation.atomic_red_team.score --attack enterprise-attack.json
```

The second and third commands run in a virtual environment with the repository's `requirements.txt` only.
`PRIVATE/tests.json` and `PRIVATE/rows.jsonl` hold command text and must not be committed.

## Rules for this folder

- Never execute anything from Atomic Red Team. Only read its YAML.
- No Atomic command text and no test names in the repository: GUIDs, technique ids and counts only.
- The driver searches the repository at the fixed commit `8c68727` for citations, so the result files in this
  folder do not count as citations.
