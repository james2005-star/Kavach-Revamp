# MITRE attack chains test set v2: plan (written before building)

Owner, 4 Dec 2026, on open question 1 of the v1 report: "Yes, with plan defaults".
v2 = v1 with every `#{...}` placeholder filled by the plan's own published default, the way the
tool would fill it at run time. Everything else in `docs/mitre-chains-testset-plan.md` (v1) stays:
same sources and commits, same kept steps, same order, **same practice / locked split (no re-split)**,
same event shapes and multi-agent groups.

## 1. Where defaults come from

All values are read with PyYAML `BaseLoader`, so each value is the literal text as written in the file
(for example `false`, `-30`, `10.0.1.5`), not a Python re-rendering.

- **CTID plans (Sandworm, Carbanak).** Each ability in the plan's YAML has `input_arguments` with
  `default:` values. The Sandworm YAML README ("Fact Setup") says "default fact values are provided".
  Rule: a placeholder in a step is filled from **that same ability's** `input_arguments.<name>.default`.
  Defaults from other abilities are not borrowed.
- **Caldera Advanced Thief.** Caldera fills `#{trait}` from the operation's fact source. The adversary
  file names no source. Stockpile at `996ec41c` ships three sources (`basic`, `Alice Filters`,
  `Exfil Operation`). Rule: a trait is filled if exactly one shipped source defines it, with one value.
  The ability's own text names its base source ("Payload files include default values for all
  parameters (matching the base fact source - File Search and Stage)"), and the facts sit under the
  heading "Advanced File Search and Stager Facts" in `data/sources/2ccb822c-...yml` ("Exfil Operation").
- **Atomic Red Team `input_arguments`:** not used. None of the three plans calls an Atomic test.
- **No published default → stays unfilled**, and is counted. Known from reading the files before this
  plan: `#{server}`, `#{paw}`, `#{location}`, `#{exe_name}` (filled by the running Caldera agent, defined in
  neither the plan nor a shipped fact source), and `#{host.dir.staged}`, `#{host.dir.compress}` (learned at
  run time from the previous ability's output by a parser).

## 2. Defaults found (looked up while writing this plan)

Values used by kept steps. Credential-like names (matching `password|hash|token|secret|key`) are shown
only as the first 16 hex characters of sha256 of the value; the values stay out of the repo.

| plan | placeholder | default | file line(s) |
|---|---|---|---|
| Sandworm | `initial.target.host` | `10.0.1.5` | sandworm.yaml, own ability's `input_arguments` |
| Sandworm | `initial.user.name` | `fherbert` | same |
| Sandworm | `initial.user.password` | sha256 `e9e9126f46459b8b` | same |
| Sandworm | `second.target.host` | `10.0.1.7` | same |
| Sandworm | `second_host.user.name` | `fherbert` | same |
| Sandworm | `second_host.user.password` | sha256 `e9e9126f46459b8b` | same |
| Sandworm | `dc.target.host` | `10.0.1.4` | same |
| Carbanak | `bankdc.ip.address` | `10.0.0.4` | Carbanak.yaml line 453 |
| Carbanak | `domain.admin.username` | `kmitnick` | Carbanak.yaml, own ability |
| Carbanak | `domain.name.full` | `financial.local` | Carbanak.yaml line 441 |
| Carbanak | `domain.admin.password.hash` | sha256 `6c43b5257cbe8114` | Carbanak.yaml line 449 |
| Advanced Thief | `linux.included.extensions`, `file.sensitive.content`, `file.last.accessed`, `file.last.modified`, `linux.included.directories`, `linux.excluded.directories`, `linux.staging.location`, `safe.mode.enabled`, `pseudo.data.identifier` | as written in the source file | `data/sources/2ccb822c-...yml` lines 18, 26, 33, 35, 41, 47, 57, 61, 63 |

The build writes the exact per-step table (step, placeholder, source file and line, value or hash) to
`~/Desktop/kavach-data/mitre-chains-v2/fills.jsonl` and the report quotes it, with hashes for credentials.

## 3. Build

- `evaluation/mitre_chains/build_v2.py` reads v1's `steps.jsonl` of each half (so the split and order
  are v1's exactly), fills placeholders by the rules above, and writes
  `~/Desktop/kavach-data/mitre-chains-v2/{practice,locked}/` with the same file names as v1. The `_note`
  becomes "built from <plan> at <commit>; commands as published, placeholders filled with the plan's
  published defaults (v2)". Each `_source` gains `filled` (names) and `unfilled` (names).
- Filled files are only under `kavach-data`. The repo gets the script, this plan and its sha256, a
  sha256 manifest, and the report and run notes, with credential values by hash only.

## 4. Run (practice Sandworm only)

- Code: `kavach-joined` head `fb41b86`, worktree `~/Desktop/Kavach/worktrees/joined`, used read-only.
- Service: `scripts/demo/start_service.sh` on a free port (it sets `KAVACH_LIVE_MAP=on`,
  `KAVACH_CONTEXT_MINISTER=on`, `KAVACH_DEMO_VIEW=on`), `KAVACH_HOME` pointed to a new run folder under
  `~/Desktop/kavach-data/runs/`, started detached.
- Feed with `scripts/demo/replay.py --api-url http://127.0.0.1:<port> --delay 0`, four files:
  practice `sandworm__single` and `sandworm__multi`, v1 and v2. Nothing from the locked half is run.
- Per step: verdict (from replay's output) and every minister's vote and rule id (from the service's
  `/demo/verdicts`). Per session: the map snapshot (`/demo/map/snapshot`) and the context view
  (`/demo/context`).
- Linking: a step pair counts as linked if the map snapshot has an edge or a shared node (host, file,
  account) touching both steps' calls. Reported per file, v1 vs v2, from the snapshot only.
- Results: `docs/mitre-chains-run-v2.md`. Raw outputs stay in the run folder.
