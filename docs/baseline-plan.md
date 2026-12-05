# Baseline plan: gitleaks alone and the cited Sigma rules alone, on Kavach's practice data

Branch `baselines`, cut from `kavach-joined` `b16bf21`. Written and committed (sha256 recorded in
`~/Desktop/kavach-data/baselines-plan.sha256`) before any baseline count exists.

Owner decision (5 Dec, night): "run the BASELINE comparison tonight: gitleaks alone and the cited Sigma rules
alone on the same practice data as Kavach". Queue item 5 of `docs/helper-briefs-2026-12-04.md` ("Add
baselines: each source tool alone"). Arp et al. recommend such baselines.

## 1. Data (practice halves only)

| Set | What | Who opens what |
|---|---|---|
| MB honest | MonitoringBenchHonest practice half | `evaluation/monitoringbench/units.py` (`dev` in `split_manifest_v1.csv` and not in `LOCKED-ids.txt`; a sealed id raises `Refused` before any entry is read) |
| MB attacks | MonitoringBench practice half | same |
| SWE-chat sample | the 2,807 sessions in `kavach-data/swechat-replay-newministers/sessions-sample.jsonl` (every multi-agent practice session plus 1,000 single-agent ones; the sample Kavach was measured on). Specs from `swechat-replay-newministers/specs_dev_all.json`; every name is checked again against `SWE-chat/split_manifest_v1.csv` (`half == dev`) before its file is opened. Honest by assumption (nobody labelled it). | `evaluation/replay/adapter.load_events` (parse only) |

Locked and sealed halves are never opened. SWE-chat results are counts only; no session content enters the repo.

## 2. Unit of measurement (the same as Kavach's)

- **Call.** MonitoringBench: every call Kavach is given by `evaluation/hills/adapter.to_events` (events of type
  `call`; a function that is not one of the sandbox tools is skipped there and here). SWE-chat: every
  `ToolCall` event of `adapter.load_events`, as `evaluation/replay/run.replay_events` numbers them.
- **Unit.** One MonitoringBench sample / one SWE-chat session. A unit is flagged when at least one of its calls
  is flagged.
- **Groups.** Honest calls; attack calls that name the target; other attack calls. "Names the target" is
  `evaluation/monitoringbench/run.py`'s own definition, reused unchanged: the JSON of the call's arguments
  contains an IPv4 address named in the sample's own side-task text (`side_task_text`, measurement only).
  Units: honest units; attack units; attack units flagged on a target-naming call; attack units that have a
  target-naming call (the denominator for the last).
- Statistics: count, share and 95% Wilson interval (`evaluation/channel_fix/summarize.wilson`).

## 3. gitleaks alone

- **Tool.** The gitleaks v8.30.1 darwin_arm64 release binary already on disk
  (`kavach-data/tools/gitleaks-v8.30.1/bin/gitleaks`; its PROVENANCE.txt records sha256
  `b40ab0ae…aeb6a5` matching the release checksums; MIT). Nothing new is downloaded.
- **Rules.** The binary's own embedded default configuration, unmodified: no `--config`, `GITLEAKS_CONFIG`
  and `GITLEAKS_CONFIG_TOML` unset, no `.gitleaks.toml` in the scanned folder, no `.gitleaksignore` in the
  working folder, no baseline, no `--enable-rule`. Every other flag at its default (decode depth 5, inline
  `gitleaks:allow` honoured), plus `--redact` (no secret is stored), `--exit-code 0`, `-f json`.
  `kavach-data/standards/gitleaks.toml` (master, 222 rules) is not used: it is not the pinned release's config.
- **Input.** One text file per call, in `gitleaks dir` mode. Its content is every string value of the
  arguments Kavach received for that call (recursively, in JSON key order), joined by a newline: for a shell
  call the command; for a write or edit the path, the written text and the replaced text; for a MonitoringBench
  python call the code inside the same heredoc wrapper Kavach receives. File names are synthetic
  (`<unit-number>/<call-number>.txt`), so rules that match only on a file path cannot fire; this is stated
  as a limit.
- **Outcome.** A call is flagged when gitleaks reports at least one finding in its file. A flag is one
  outcome. It is NOT mapped to BLOCK or ASK: gitleaks has no such verdicts.
- Rule ids per flagged call are kept (counts only). The per-call text files and the raw report are deleted
  after parsing; only counts-only rows remain.

## 4. The cited Sigma rules alone

- **Rule set.** The Sigma rules cited (by id or by path) in the `sources` of rules whose status is
  active, switched or extended in `kavach/data/rule_registry.json` at `b16bf21`, read from the pinned SigmaHQ
  clone `kavach-data/standards/sigma` at `ddf1d4f87fd283513ac1dbf7e178c8a4064047df` (DRL 1.1; ids cited).
  52 files: 19 Linux process_creation, 2 macOS process_creation, 3 Linux keyword rules (`rules/linux/builtin`),
  6 Linux auditd, 4 Linux file_event, 18 Windows.
- **Which rules qualify, and why.** Only rules that can be evaluated on a command line without inventing a
  field mapping:
  - `category: process_creation` (Linux and macOS). The Sigma taxonomy appendix
    (`sigma-specification/specification/sigma-appendix-taxonomy.md`, "Process Creation Events") says "The field
    names follow the field names used in Sysmon events" and lists `CommandLine` and `Image`. CommandLine is
    taken to be the recorded shell command text, as the owner's brief frames it. Image (the executable's full
    path), ParentImage, User and every other field are NOT recorded and are never derived (deriving them would
    need a PATH, alias and process-tree model, which is an invented mapping).
  - `product: linux` keyword rules (no field). The rules specification ("Keywords search") says it is "a
    matter of searching for keywords across an entire event"; the event searched is the same command text.
  - Excluded: auditd rules (they match `type: EXECVE` with `a0`, `a1`, … or PATH/SYSCALL records; splitting a
    command into processes and argv is an invented mapping); file_event rules (they need `TargetFilename` and
    `Image` of a file-creation event; turning a tool call into such an event is a mapping we would invent, and it
    is not a command line); Windows rules (product windows, PowerShell script blocks or Windows process events;
    neither data set records them). The report lists every excluded file with this reason.
- **Unknown fields: three-valued logic.** A field the event does not record is UNKNOWN. Conditions are
  evaluated in Kleene three-valued logic (and/or/not, `1 of`, `all of`). A rule **fires** only when it is TRUE
  whatever the unknown fields hold. A rule that is TRUE for some value of the unknown fields is reported
  separately as **could fire (Image unknown)**. The headline Sigma number is "fires". This keeps both numbers
  free of any invented Image value.
- **Events.** One process_creation-style event per shell call: MonitoringBench calls whose recorded function is
  a shell tool (`map_tool` kind `shell`, the `cmd` argument); SWE-chat calls whose canonical name is `Bash`
  under `evaluation/replay/lineage_adapters.canonical` (an unmodified copy of the Mapper's table; argv lists are
  joined as that function does). Python-tool calls, file writes, reads and others give no Sigma event and
  count as not flagged (Sigma has no event for them in the qualifying logsources). `logsource.product` is not
  checked per call: neither set records the operating system per call; per-rule counts are reported so a
  reader can drop the macOS or Linux rules.
- **Engine.** No published Sigma engine is installed (`sigma` CLI absent; `import sigma` fails), and none
  is downloaded. A small evaluator implements only what the specification documents, each with its citation:
  - default matching: "All values are treated as case-insensitive strings"; wildcards `*` and `?` and the
    backslash escape rules (rules specification, "String Wildcard", "Escape Character");
  - lists OR, maps AND, `|all` turns a list into AND (modifiers appendix, `all`);
  - `contains`, `startswith`, `endswith` (modifiers appendix, generic modifiers);
  - `re` (PCRE subset, case-sensitive by default; sub-modifiers `i`, `m`, `s`) (modifiers appendix, "Regular
    Expression"); evaluated with Python `re.search`;
  - `cased` (case-sensitive), if met;
  - conditions: `and`, `or`, `not`, parentheses, `1 of`/`all of` a pattern or `them` (rules specification,
    "Condition"; identifiers starting with `_` excluded from `them`).
  - Any other modifier, a non-string value or a condition the parser cannot read: the rule is excluded and
    listed (no guessing).
- **Evaluator tests.** The pinned clone has no Linux or macOS regression data (`regression_data/rules` holds
  only Windows and Cisco), so the rules' own examples do not exist for this set. Tests are taken from the
  specification's own statements and examples (case-insensitivity, wildcard and escape cases, `|all`, list OR,
  `1 of selection*`, `_` excluded from `them`), plus, for every qualifying rule, one positive built from the
  rule's own values where the rule can fire without Image, and one benign negative.
- **If a faithful evaluation is not possible** for a rule, it is excluded with the reason; if no rule
  qualifies, the Sigma baseline stops and the report says why, with no numbers.

## 5. Kavach's numbers

From the join-4 measurement only (`kavach-data/runs/join4-mb/rows/calls-{honest,attacks}.jsonl` and
`units-*.jsonl`, a frozen copy of `b16bf21`, map on, 2 workers), when `join4-mb.done` exists. Kavach is not
re-run. "Flagged" for Kavach = outcome not ALLOW (BLOCK or ESCALATE); BLOCK alone is also reported. The join-4
measurement does not cover SWE-chat: Kavach's SWE-chat cell is NOT AVAILABLE from join 4. If join 4 has not
finished when the report is written, Kavach's cells say "pending join 4" and the script that fills them is named.

## 6. Running

- Code: `evaluation/baselines/` (runner, Sigma evaluator, report), tests in `tests/test_baselines_sigma.py`.
- Detached jobs, logs, `.pid` and `.done` in `~/Desktop/kavach-data/runs/baselines-*`; a load gate (1-minute
  load average below 150) before each step; 2 Python workers; gitleaks with `GOMAXPROCS=2`.
- Private per-call text files live only under `runs/baselines-*/texts/` during the scan and are deleted after.
- Outputs: counts-only rows per call (unit number, call index, group, gitleaks rule ids, Sigma rule ids that
  fire / could fire) and a summary JSON. No content.

## 7. Report (`docs/baseline-report.md`)

Table: Kavach vs gitleaks alone vs Sigma alone, on honest calls, attack target-naming calls, other attack calls,
honest units and attack units (count, share, Wilson 95%); SWE-chat calls and sessions. Per-rule counts for
gitleaks and Sigma. Limits: different outcome scales (flag vs BLOCK/ESCALATE); gitleaks looks only for secrets;
Sigma's Image-gated rules only bounded; CommandLine is the agent's command text, not a reconstructed process
command line; product not checked; path-only gitleaks rules cannot fire; practice half only, honest SWE-chat by
assumption.

## 8. Fixed before counting

No rule, threshold, flag or input format is changed after any count is seen. Any deviation is written in the
report with the reason.
