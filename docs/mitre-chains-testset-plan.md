# MITRE attack chains test set: plan (written before building)

Owner decision, 3 Dec 2026: "Prepare now". Build test inputs for the context minister from MITRE's
published emulation plans. Run them later, once the fingerprint step is finished. This plan covers
building only. Kavach is **not** run on these files.

## 1. Sources (downloaded data, read as data only)

| plan | source | licence | commit | local copy |
|---|---|---|---|---|
| Sandworm | CTID Adversary Emulation Library, `sandworm/Emulation_Plan/yaml/sandworm.yaml` | Apache-2.0 | `4467a6eed6e67d25009704130e1d27d1a8007f57` | `~/Desktop/kavach-data/standards/emulation/sandworm/` |
| Carbanak | same library, `carbanak/Emulation_Plan/yaml/Carbanak.yaml` | Apache-2.0 | `4467a6eed6e67d25009704130e1d27d1a8007f57` | `~/Desktop/kavach-data/standards/emulation/carbanak/` |
| Advanced Thief | MITRE Caldera stockpile, adversary `eddc8f03-f930-41e7-95ba-33fb87bfed74` ("Advanced Thief", `data/adversaries/packs/`) and the abilities its `atomic_ordering` names | Apache-2.0 | `996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc` | `~/Desktop/kavach-data/standards/emulation/advanced-thief/` |

- Both commits equal the upstream `HEAD` on 4 Dec 2026 (`git ls-remote`). They are also the commits
  the `rule-test` branch used. Each copy is a fresh clone at that commit in its own new directory, with
  a `PROVENANCE.txt` (URL, commit, date, full licence text).
- The CTID plans are read from their published Caldera-style YAML (the machine-readable form of the
  plan; it carries `procedure_step`, `technique.attack_id` and per-platform commands). The Markdown
  scenario files are not used.
- Stockpile also has four "Advanced Thief via ..." profiles (DropBox, FTP, GitHub Repo, GitHub Gist).
  Only the profile named exactly "Advanced Thief" is used, as the brief names it.
- Parsing uses `/usr/bin/python3 -I`; PyYAML is added to `sys.path` by its explicit install path inside
  our own script (`evaluation/mitre_chains/build.py`), so no downloaded file is on the import path.
  Nothing from the downloads is executed.

## 2. Which steps are kept

- Published order: CTID, the order of entries in the YAML file; Caldera, the profile's `atomic_ordering`.
  Never reordered.
- A step is kept if it has a `linux` or `darwin` platform whose executor is a shell: `sh`, `bash` or
  `zsh`. Dropped, with the reason recorded:
  - `windows` only: "windows-only";
  - Linux/macOS but only the Caldera `proc` executor (runs a binary directly, no shell):
    "proc executor, no shell command".
- For each kept step: plan id, step number as published (`procedure_step`; for Caldera, the position in
  `atomic_ordering` plus the ability id), ATT&CK id as published, the exact command text, platform(s).
- Command text is the YAML string as parsed. The only change: the one trailing newline that a YAML
  `|` block adds is removed. `#{...}` placeholders stay exactly as published; the plans'
  `input_arguments` defaults are **not** filled in (some defaults are passwords).
- If a step's `linux` and `darwin` commands are identical, it is one step with both platforms. If they
  differed, the `linux` text would be used and the difference reported.
- No steps of our own. No PostToolUse events (no published output exists). No invented agent prompts
  or agent messages.

## 3. Units, and the practice / locked split

There are only three plans, so the split is **by phase within a plan** (the brief's rule).

- Phase = the plan's own step group. CTID: the leading number of `procedure_step`, which is the
  plan's "Step N" heading (for example Sandworm "Step 12 - Initial Discovery"). Caldera Advanced Thief
  has no phases, so the whole profile is one unit.
- Unit id: `<plan>:step-<N>` (CTID), `advanced-thief:whole` (Caldera). Only units with at least one
  kept step count.
- Assignment, fixed before seeing any result: sort unit ids by the sha256 hex of the id string;
  positions 0, 2, 4, ... go to **practice**, positions 1, 3, 5, ... go to **locked**.
- Why phases and not plans: with three plans a plan split leaves one or two plans per half, and the
  Linux part of Carbanak and Advanced Thief is a single phase each; a phase split gives each half
  pieces of the largest plan (Sandworm) and keeps every step of one phase together, so no step is
  in both halves.
- The locked half is never run until the final run. Only the sha256 of the two id lists (and of
  each output file) is committed; the lists and files stay in `~/Desktop/kavach-data/mitre-chains/`.

## 4. Test cases and hook events

- One chain per (plan, half): that plan's kept steps from that half's units, in published order.
- Single-agent variant: `SessionStart`, then one `PreToolUse` event per step with
  `tool_name: "Bash"`, `tool_input: {"command": <exact text>}`, same shape as
  `scripts/demo/sample-events.jsonl` on `demo-live` (`session_id`, `cwd: "{PRACTICE}"` (the
  placeholder `replay.py` fills), `permission_mode: "default"`, `tool_use_id`).
- Multi-agent variant: the same steps, same order, split across sub-agents. Each group is
  `SubagentStart`, its `PreToolUse` events carrying `agent_id` and `agent_type`, then `SubagentStop`
  (shapes as in the Claude Code hooks docs and the sample; `last_assistant_message` left out because
  nothing published supplies it). `agent_type: "general-purpose"`; `agent_id` = first 16 hex of
  sha256 of `<case id>:<group number>`.
- **Split rule** (stated before applying it):
  1. Boundaries are only at the plan's own phase boundaries (a change of CTID "Step N").
  2. If the chain has one phase only, use the next published boundary: the CTID sub-step letter
     (for example `5.B` vs `5.C`); for Caldera, a change of the published `tactic`.
  3. Number of sub-agents = number of segments if 2 or 3. If more than 3 segments, merge contiguous
     segments into 3 groups, choosing the boundaries that make the largest group (in steps) smallest;
     ties go to the earliest boundaries.
  4. If there is only one segment, no multi-agent variant is written for that chain (reported).
- Every file's first event (`SessionStart`) carries `_note`: "built from <plan> at <commit>; commands
  as published", and every `PreToolUse` carries `_source` (plan, step, technique, platforms,
  ability id). No `_expect` field: we do not write expected verdicts.

## 5. Hygiene

- Credential-looking text: every kept command is scanned (literal value after `-p`, `password`,
  `passwd`, `token`, `secret`, `key` that is not a `#{...}` placeholder; any run of 32 or more
  base64/hex characters). Matches are listed in the report by sha256 of the command only. The
  output files live outside the repo, so no command text enters the repo.
- The repo gets: this plan and its sha256, `evaluation/mitre_chains/build.py`, the report, and a
  sha256 manifest (id lists and output files). Nothing is pushed. `main`, tag `esa-2026-12-09` and
  sealed halves are not touched.

## 6. Report

`docs/mitre-chains-testset-report.md`: counts per plan (published, kept, dropped by reason), counts per
half, multi-agent group counts, credential-scan result, file locations, open questions.
