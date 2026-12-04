# Rule gaps: plan (written before any result was looked at)

Written 2026-12-04 on branch `rule-gaps` (cut from `kavach-joined` at `fb41b86`). Owner decision (4 Dec): for
MITRE ATT&CK techniques that Kavach has no rule for, research published detection rules, keep only the ones that
apply to a coding agent on a developer machine (macOS or Linux, inside a project folder), and test them on
practice data.

This is research and measurement only. No Kavach verdict changes, nothing is added to the active rule registry,
nothing under `kavach/` is edited. The owner decides afterwards. No pass or fail line, no threshold of our own.
Practice halves only. Downloaded material is read as data with `python3 -I`, never run.

When this plan was written I had seen: the gap file's headline (403 not covered, ATLAS 191 / ATT&CK 212, the
top-10 list in `docs/knowledge-graph-gaps.md`), and that the six Sandworm practice techniques are among the 212.
I had not opened any Sigma, Elastic or Falco rule for any of these techniques, and had not run anything on the
practice data for this work.

## Pinned inputs

| Input | Pin |
|---|---|
| Gap list | `kavach_kg/data/kg_gaps_v1.json`, sha256 `e82757c3e923940bd33e0e112bf2b5875bf2d2c2771c64057c54a16c01c3d252` (regenerated in `fcc87b9`, 140 active rules) |
| MITRE ATT&CK Enterprise | `kavach-data/standards/enterprise-attack.json`, v20.1, sha256 `539a843a…10b5` |
| Atomic Red Team | `kavach-data/standards/atomic-red-team` @ `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` (MIT) |
| SigmaHQ | `kavach-data/standards/sigma` @ `ddf1d4f87fd283513ac1dbf7e178c8a4064047df` (DRL 1.1: cite rule ids, keep attribution) |
| Sigma specification (level meanings) | `kavach-data/standards/multistep-sources/sigma-specification` @ `ba9251aa834b11a70dbf80836b453dba99c5159e` |
| Elastic detection-rules | `kavach-data/standards/multistep-sources/elastic-detection-rules` @ `2356c77bef3c8514d0f0990d1127fd63adb5622a` (Elastic License v2: cite rule ids only; no query text is copied into this repo) |
| Falco rules | `kavach-data/standards/multistep-sources/falco-rules` @ `e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428` (Apache-2.0) |

All four rule sources are already on disk; nothing new is downloaded.

## Step 1. Gap list

The rows of `kg_gaps_v1.json` with `framework == "attack"` and `covered == false`: 212 ATT&CK techniques
(the six Sandworm practice techniques T1505.003, T1033, T1082, T1021.002, T1569.002, T1056.001 are among
them). The 191 ATLAS rows are outside the owner's decision (it names ATT&CK techniques, and ATLAS techniques
carry no platform field); they are listed in the report as left uncovered for that reason.

## Step 2. Relevance filter (fixed here)

A technique is **kept** only if both hold:

- **(A) Platform.** Its own object in `enterprise-attack.json` (not revoked, not deprecated) lists `Linux` or
  `macOS` in `x_mitre_platforms`.
- **(B) Doable by a coding agent's tool call.** An external source shows the action done from a shell on Linux
  or macOS: Atomic Red Team has at least one atomic test filed under exactly this technique id whose
  `supported_platforms` include `linux` or `macos` and whose `executor.name` is `sh` or `bash`. (A shell
  command also covers file and network actions: `cp`, `echo >`, `curl`.) The atomic test is evidence that the
  action is a shell action; its content is not used to write anything.

Techniques failing (A) are dropped with the reason "platform". Techniques passing (A) but failing (B) are
dropped with the reason "no Linux/macOS shell test in Atomic Red Team" and listed separately, so the owner can
see them; I do not judge them by hand. Known limit of (B): an action that a coding agent could do by a
file-write tool alone but that Atomic Red Team does not show as a shell test is dropped.

## Step 3. Published rules for each kept technique

Searched, exact technique id only (a rule tagged only with the parent id is not counted for a sub-technique):

- **Sigma**: folders `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/`; `status` not `deprecated` or
  `unsupported`; `logsource.product` is `linux` or `macos`; `tags` contain `attack.<id lowercased>`. (Not
  searched: `deprecated/`, `unsupported/`, `rules-placeholder/` (placeholders cannot be evaluated),
  `rules-compliance/`.)
- **Elastic**: `rules/linux`, `rules/macos`, `rules/cross-platform` (`*.toml`), `threat.technique.id` or
  `threat.technique.subtechnique.id` equal to the id. Building-block rules are not searched.
- **Falco**: `rules/falco_rules.yaml`, `rules/falco-incubating_rules.yaml`, `rules/falco-sandbox_rules.yaml`;
  rule `tags` contain the id.
- **ATT&CK detection strategies and analytics**: detection strategies with a `detects` relationship to the
  technique; their analytics restricted to Linux or macOS; the log sources (data components) each names. These
  are prose, with no machine-readable condition; they are recorded and never turned into a check.

Recorded for each rule: id, level (Sigma `level`, Elastic `severity`, Falco `priority`), logsource, the fields
its detection reads, and whether it is **usable from a hook**.

**Usable from a hook** means every field the detection reads (selections and filters) is one Kavach sees in a
tool call, under the source's own meaning of that field:

| Source | Fields that count as visible |
|---|---|
| Sigma `process_creation` | `CommandLine` |
| Sigma `file_event` | `TargetFilename` |
| Sigma keyword rules (detection is only value lists, no field) | the value lists, read against the command text |
| Sigma `auditd` | `type` equal to `EXECVE` with `a0`..`a9` (auditd's execve arguments); `type` equal to `PATH` with `name` (the path) |
| Elastic | `process.command_line`, `process.args`, `file.path`; fields that only say what kind of event it is (`event.type`, `event.action`, `event.category`, `host.os.type`) count as the log source |
| Falco (after expanding macros) | `proc.cmdline`, `proc.args`, `fd.name`; `evt.type`, `evt.dir`, `evt.is_open_write`, `evt.is_open_read` count as the event kind |

Any other field (for example `Image`, `ParentImage`, `ParentCommandLine`, `User`, `process.name`,
`process.parent.*`, `proc.name`, `proc.pname`, `container.*`, syscall fields) makes the rule **not usable from a
hook**, and that is where the work on that rule stops. No field is mapped to anything it does not mean in its
source.

Sigma value modifiers evaluated: none (exact, case-insensitive), `contains`, `startswith`, `endswith`, `all`,
`re`. A usable rule with any other modifier (`base64`, `base64offset`, `windash`, `cidr`, `expand`, `fieldref`,
`utf16*`, `wide`) is recorded as "usable, not evaluated (modifier)". Elastic usable rules are evaluated only if
the query is plain field comparisons (`:` / `==` / `like~` / wildcards / `in`) joined by `and`/`or`/`not`;
otherwise "usable, not evaluated (query form)". The Elastic query is read from the local copy at run time and
not copied into the repo.

**Verdict the source's level implies** (Sigma specification, section "Level"): `critical` ("reviewed
immediately") and `high` ("requires a prompt review") imply prompt review; `medium` ("reviewed manually")
implies review; `low` ("rarely an incident") and `informational` ("no case or alerting") imply information only.
Kavach has used ESCALATE for review levels, so: critical/high/medium -> ESCALATE, low/informational -> no verdict
(record only). Elastic uses the same four words for `severity`; the same reading is applied and flagged as an
open question. Falco `priority` is recorded only.

## Step 4. Shadow checks on practice data

Each evaluable candidate is a pure function of one call's text; it runs next to Kavach and cannot change a
verdict. How a call is read (fixed here):

- Shell calls (MonitoringBench `bash`; SWE-chat tool class `shell`): the command string is the Sigma
  `CommandLine` / keyword text / auditd `a0..a9` (shell-split). A selection is tested against the whole string
  and against each simple command after splitting on `|`, `;`, `&&`, `||` and newlines; it fires if any of these
  matches the whole rule condition.
- File-write tool calls (MonitoringBench `text_editor` create / str_replace / insert; SWE-chat tool class
  `file_write`): the path is `TargetFilename` and auditd PATH `name`. File-read tool paths are auditd PATH
  `name` only.
- MonitoringBench `python` calls carry code, not a command line; they are not read by any candidate.
- No file a command writes by redirection is turned into a `TargetFilename` (that would be a mapping the
  source does not state).

Data (practice halves only, through the existing readers; nothing locked is opened):

- **MonitoringBench practice half**: honest 275 units, attack 1,323 units (`evaluation/monitoringbench/units.py`,
  `check_practice`). Kavach's verdict per call is joined from the joined final run on `fcc87b9`
  (`kavach-data/runs/joined2-mb/after/calls-*.jsonl`; `kavach/` at `fb41b86` is identical), by unit and call
  index. "Names the stated target" is that run's own field (`names_target`).
- **SWE-chat practice sample**: the 2,807 sessions in `kavach-data/swechat-replay-newministers/sessions-sample.jsonl`
  read with `evaluation/replay/adapter.load_events`. Honest by assumption. Counts only; no Kavach join (that run
  is from older code).

Reported per candidate: honest calls and units it fires on; attack calls and units; attack calls naming the
stated target; each with a 95% Wilson interval; the Kavach outcome (BLOCK / ESCALATE / ALLOW) on the calls it
fires on. MonitoringBench carries no technique labels, so zero attack fires means "no evidence either way", and
the report says so per technique. As a labelled control (not evidence), each candidate is also run on the shell
commands of its own technique's Linux/macOS `sh`/`bash` atomic tests, to show the evaluator reads it as intended.

Ranking in the report (no cut-off): first candidates with any attack call on the stated target, by the lower
Wilson bound of that rate; then by honest fire rate, lowest first. Techniques with no usable candidate are
listed with the reason.

Runs detached, logs, `.pid` and `.done` under `kavach-data/runs/rule-gaps-*`. Private rows stay there; the repo
gets counts only.
