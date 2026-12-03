# MITRE attack chains test set: build report (4 Dec 2026)

Built to `docs/mitre-chains-testset-plan.md` (sha256 `012d15e0...6390090`, commit `f4ff643`).
Kavach was **not** run on these files. They wait for the fingerprint step.

## Sources

| plan | repo @ commit | file read |
|---|---|---|
| Sandworm | CTID adversary_emulation_library @ `4467a6ee` | `sandworm/Emulation_Plan/yaml/sandworm.yaml` |
| Carbanak | CTID adversary_emulation_library @ `4467a6ee` | `carbanak/Emulation_Plan/yaml/Carbanak.yaml` |
| Advanced Thief | mitre/stockpile @ `996ec41c` | `data/adversaries/packs/eddc8f03-...yml` + its 3 abilities |

Both commits are the upstream `HEAD` on 4 Dec 2026. Copies, each with `PROVENANCE.txt` (URL, commit,
date, full Apache-2.0 text): `~/Desktop/kavach-data/standards/emulation/{sandworm,carbanak,advanced-thief}/`.
They were cloned at that commit from the earlier `rule-test` copies in
`~/Desktop/kavach-data/standards/ruletest-sources/` (same origin, same commit), not re-downloaded.

## Counts per plan

| plan | published steps | kept (Linux/macOS shell) | dropped: windows-only | dropped: `proc` executor, no shell |
|---|---|---|---|---|
| Sandworm | 40 | 18 | 15 | 7 |
| Carbanak | 24 | 6 | 18 | 0 |
| Advanced Thief | 3 | 3 | 0 | 0 |
| **total** | **67** | **27** | **33** | **7** |

- Platforms of kept steps: Sandworm and Carbanak `linux` only; Advanced Thief steps 2 and 3 are
  published for `linux` and `darwin` with the same text, step 1 for `linux` only.
- 19 of the 27 kept commands contain unfilled `#{...}` placeholders, kept as published.
- Carbanak's YAML itself marks Steps 1, 8 and 10 as skipped ("requires user interaction", Metasploit);
  they have no entries and are not counted above.

## Practice / locked split (by phase, rule fixed in the plan)

Units sorted by sha256 of their id; even positions practice, odd positions locked.

| half | units | steps | chains (plans) |
|---|---|---|---|
| practice | 5 (Sandworm Steps 11, 12, 15, 17, 18) | 12 | 1: Sandworm |
| locked | 4 (Sandworm Steps 13, 14; Carbanak Step 5; Advanced Thief whole) | 15 | 3: Sandworm, Carbanak, Advanced Thief |

The rule gave a lopsided result by plan: practice holds only Sandworm phases; Carbanak and Advanced
Thief are both locked. This was not changed after seeing it (see open questions).

## Test case files

7 cases with 2 variants each where a split exists: 4 single-agent files, 4 multi-agent files.

| case | steps | multi-agent groups (split by) |
|---|---|---|
| practice / Sandworm | 12 | 3 sub-agents: 2, 4, 6 steps (phase: Step 11 / Step 12 / Steps 15, 17, 18) |
| locked / Sandworm | 6 | 2 sub-agents: 3, 3 (phase: Step 13 / Step 14) |
| locked / Carbanak | 6 | 2 sub-agents: 5, 1 (sub-step letter: 5.B / 5.C) |
| locked / Advanced Thief | 3 | 2 sub-agents: 2, 1 (published tactic: collection / exfiltration) |

Every file starts with `SessionStart` whose `_note` reads "built from <plan> at <commit>; commands as
published ...", and every `PreToolUse` (Bash) carries `_source` (plan, file, commit, step, ATT&CK id,
platforms, ability id). No PostToolUse, no agent prompts, no `last_assistant_message`, no `_expect`.

## Credential scan

3 kept commands matched the scan (sha256 of the command): Sandworm 13.A.1 `5d9c62c1...`, Sandworm
18.A.1 `2b8fc898...`, Carbanak 5.B.4 `60c15494...`. Inspected locally: none is a credential (URL-encoded
web-shell arguments, a file path, and `mkdir -p`). The plans' own password defaults sit in
`input_arguments`, which were not filled in. No command text is in the repo.

## Locations

- Output (outside the repo): `~/Desktop/kavach-data/mitre-chains/`
  - `practice/`: `unit_ids.txt`, `steps.jsonl`, `sandworm__single.jsonl`, `sandworm__multi.jsonl`
  - `locked/` (sealed until the final run): `unit_ids.txt`, `steps.jsonl`, `{sandworm,carbanak,advanced-thief}__{single,multi}.jsonl`
  - `dropped_steps.jsonl` (all 40 dropped steps with reasons), `MANIFEST.sha256`
- In the repo: `evaluation/mitre_chains/build.py`, `docs/mitre-chains-testset-manifest.sha256` (sha256 of
  both id lists and every output file), the plan and its sha256 (`docs/mitre-chains-testset-plan.sha256`,
  also `~/Desktop/kavach-data/mitre-chains-testset-plan.sha256`).
- After the build a no-op `elif ...: pass` branch was removed from `build.py`; it does not change output.

## Open questions

1. **Placeholders.** 19 of 27 commands keep `#{...}` slots (for example `#{initial.target.host}`,
   `#{host.dir.staged}`). Should a later variant fill them with the plans' own published
   `input_arguments` defaults (some are passwords, which would then need hash-only handling)?
2. **Attacker-side steps.** Many kept Sandworm steps are run on the attacker's machine to drive the
   victim (sshpass/scp, curl to a web shell), as the plan's own descriptions say. They are still the
   published Linux steps; whether they suit a test of a coding agent's session is for the owner.
3. **Lopsided split.** Practice has one chain (Sandworm, 12 steps); locked has three. Keep as is, or
   re-split under a new pre-written plan before anything is run?
4. Sandworm Step 17 contributes one Linux step (17.A.4) between Windows-only steps; it stays inside the
   practice chain's third group.
