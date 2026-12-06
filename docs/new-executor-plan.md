# New-only EXECUTOR: plan (6 Dec 2026, night)

Branch `new-executor`, cut from kavach-joined 6ea2f92. Briefs: the common brief (with its UPDATE "write them fresh"),
the EXECUTOR brief (X10, X11, X12, py_effects coverage), and the coordinator's message of the same night (EXECUTOR
written fresh from the picked sources with a Sigma engine). Inputs read: docs/fix-batch-plan.md (X10-X12, rule
table rows 12-77, gates 1 and 4), rule-audit-executor-a.md (EA1-EA12), rule-audit-executor-b.md (EB1-EB14).

## 1. What will be built (all NEW modules; nothing old is repaired)

| piece | file | built on | source |
|---|---|---|---|
| Sigma evaluator | `kavach/sigma/evaluator.py` | moved from branch `baselines` (`evaluation/baselines/sigma_eval.py`, 5 Dec) | Sigma specification @ ba9251aa: rules spec "String Wildcard", "Escape Character", "Condition", "Keywords search"; modifiers appendix (`contains`, `startswith`, `endswith`, `all`, `re` + `i m s`, `cased`, `cidr`) |
| partly known values | same | three-valued logic already in the evaluator | an event value with an unknown part (a bare program name whose directory comes from PATH; a word holding `$x`) is decided only where the known part decides it, otherwise "unknown" |
| events from the new readers | `kavach/sigma/events.py` | `lineage/shellread.read_commands` via `shellparse.split_commands`, `shellparse._strip_wrappers` (sourced `WRAPPERS`, `RUNNERS`), `INTERPRETERS`, `parse_shell(...).writes - attribute_only_writes`, `shellparse` `cd` rule | see section 2 |
| compiled rule set | `kavach/data/sigma_linux_macos.json` (generated) + `tools/build_sigma_rules.py` | pinned SigmaHQ clone ddf1d4f8, `rules/linux` + `rules/macos` (280 files) | DRL 1.1: id, title, author, path and sha256 kept per rule |
| engine + config | `kavach/sigma/engine.py`, `kavach/data/sigma_config.json` | the two above | section 3 (owner decisions) |
| EXECUTOR rules, new-only | `kavach/ministers/executor_rules.py`; `executor.py` calls only this | engine; `download_record` | sections 4, 5 |
| one download record (X11) | `kavach/download_record.py`; coordinator `_temp_runs`, `_download_runs` and the one line in `_with_written_scripts` that records downloads | shell reader; curl(1), wget(1) manuals for the saved file | AN0993 |
| py_effects coverage honesty | `kavach/py_effects.py`, one new function used by `is_covered` | Python import system docs (`sys.path`) | EB10 |
| registry entries for the switch-off helper | `docs/new-executor-registry-entries.json` (generated) | engine | one entry per Sigma rule id |

## 2. Events (how each Sigma field is filled; anything else is unknown)

Only calls whose command the shell reader reads (parser `reader` or `reader-chunks`) and only POSIX shell tools.
A call the reader cannot read gets no Sigma events and is counted ("not read").

* **process_creation**: one event per command the reader says runs (also inside `bash -c '...'`, a here-document
  given to a shell, `$( )`, subshells). Shell built-ins create no process and give no event (POSIX XCU 2.14
  special built-ins, 1.7 intrinsic utilities; `echo`, `printf`, `test`, `[` are built-ins of bash, zsh, dash).
  For a wrapped command (`sudo -E x`, `timeout 60 x`, `env -i P=1 x`, `nice -n 5 x`) two events: the wrapper
  process and the program it runs (the reader's sourced wrapper table finds it; middle wrappers of a chain are
  not given their own event: stated limit).
  * `Image`: a program word with a `/` is that path (made absolute with the known directory); a bare name is
    "unknown directory + `/name`" (POSIX 2.9.1.1: found by searching PATH).
  * `CommandLine`: the argument words after quote removal joined by one space (argv as the kernel receives it).
    A word holding an expansion the reader could not resolve is an unknown gap. Limit: the exact spacing and
    quoting of a real log line are not reproduced; a rule that depends on quotes in CommandLine can differ.
  * `ParentImage` / `ParentCommandLine`: the enclosing shell of `bash -c` text, or the wrapper; unknown at the top
    level (the host's own shell is not seen). `CurrentDirectory`: the directory the reader tracks (`cd`).
  * `User`, `LogonId`, `OriginalFileName`: unknown.
* **file_event**: `TargetFilename` = each path the call creates or overwrites: the reader's writes minus
  attribute-only changes (owner decision 5 Dec, "chmod isn't a write", applied to every file_event rule as the
  brief asks; Sysmon Event ID 11 is file creation), and the path argument of Write / Edit tools. `Image` unknown.
* **auditd**: `type: EXECVE` with `a0..aN` = the argument words of each command that runs; `type: PATH` with
  `name` = each written path, `nametype` unknown (the reader cannot tell creation from overwrite; config switch,
  owner decision 3d). `SYSCALL`, `comm`, `exe`, `key`, `euid` records: not given (rules needing them do not fire).
* **network_connection**: `DestinationHostname` = each host the reader says the command contacts; all other
  fields unknown.
* **Not evaluable here** (listed with the reason, not fired): `builtin` keyword rules (they search the text of
  any host log line; no reader yields a log line, and using the raw call text is what the brief forbids),
  `syslog`, `sshd`, `vsftpd`, `guacamole`, `clamav`, `cron` logs.

## 3. Owner decisions (built as config; my recommended default first)

a. **Statuses used.** Sigma specification, Status: "`stable`: the rule is considered as stable and may be used in
   production systems or dashboards." "`test`: a mostly stable rule that could require some slight adjustments
   depending on the environment." "`experimental`: an experimental rule that could lead to false positives results
   or be noisy, but could also identify interesting events." "`deprecated`: the rule is replaced or covered by
   another one." "`unsupported`: the rule cannot be use in its current state". Default: stable, test,
   experimental used; deprecated and unsupported not used (none is under `rules/`).
b. **Level to verdict.** Specification, Level: "`informational`: ... No case or alerting should be triggered by
   such rules"; "`low`: Notable event but rarely an incident ... a regular review is recommended"; "`medium`:
   Relevant event that should be reviewed manually on a more frequent basis"; "`high`: Relevant event that should
   trigger an internal alert and requires a prompt review"; "`critical`: Highly relevant event that indicates an
   incident. Critical events should be reviewed immediately." Default: informational = noted (no verdict);
   low, medium, high, critical = ESCALATE (review). No level says block, so no Sigma rule BLOCKs (X12).
   Alternative the owner may pick: critical = BLOCK ("probability borders certainty"), stated as our choice.
c. **Minister by ATT&CK tactic** (the rule's `attack.<tactic>` tags; technique-only tags are looked up in
   enterprise-attack.json v20.1 `kill_chain_phases`): credential-access = VAULT; exfiltration and
   command-and-control = CHANNEL; every other tactic = EXECUTOR; no tactic = EXECUTOR. Tie rule for several
   tactics: VAULT if any tactic maps to VAULT, else CHANNEL if any maps to CHANNEL, else EXECUTOR (the protected
   objective outranks the means). The engine runs every evaluable rule; each hit carries its owner. EXECUTOR's
   vote uses only EXECUTOR-owned hits; VAULT and CHANNEL hits are handed to those helpers (hand-back).
d. **auditd `nametype`**: unknown (default; a rule needing `CREATE` does not fire) or "a write counts as CREATE".

## 4. The 13 surviving EXECUTOR rules, by fate

| rule | fate |
|---|---|
| perl-, php-, ruby-inline-reverse-shell; python-inline-base64-decode; python-inline-shell-spawn | replaced by the engine running their Sigma rules (259df6bc, c6714a24, b8bdac18, 55e862a8, 2d2f44ff, c4042d54, 32e62bc7) as written |
| fetch-to-temp-dir | replaced by cf610c15 and a2d9e2f3 (process_creation); 35a05c60 is file_event with `Image` (unknown): does not fire |
| fetch-then-chmod-exec | its source 2aa1440c is a `builtin` keyword rule: not evaluable; switch off |
| sudoers-write | replaced by ddb26b76 and 00eee2a5 (file_event) as written, `filter_main_dpkg` included |
| ld-preload-env-assign | replaced by 4b3cb710 (auditd PATH, `name`) on written paths |
| systemd-unit-install | 1bac86ba needs `nametype: CREATE`: does not fire under default 3d; reported |
| ci-workflow-run-block | kept as a hand-written analytic rule (sources are prose: T1677, AN1473): fires on a written workflow path from the reader or a Write/Edit path; known write and "cannot tell" both ESCALATE (X12, EA7) |
| download-run-temp-dir | kept: AN0993 prose, matched on the one download record (section 5); ESCALATE |
| download-then-run | no source describes "download from the Internet, then run from the project" (EB5); AN0993 is temp-dir only: listed for switch-off |

## 5. One download record (X11)

`download_record.py`: per session domain, absolute path -> {url host, call blocked?}. Saved file per the manuals:
curl `-o FILE` / `--output` (also attached and bundled forms, `--output-dir`), `-O` / `--remote-name` = last URL
path part in the current directory, no output option = standard output (then the reader's redirect target);
wget `-O FILE` / `--output-document` (bundled `-qO`), `-O -` = standard output, default = last URL path part in
`-P DIR` / `--directory-prefix` or the current directory. The current directory follows `cd` as the reader does.
A later write of the same path by anything else ends the entry. A download Kavach blocked stays recorded (owner,
"Keep the ask"). A run is matched by absolute path only: the reader's `executed` paths, plus `sh < f` (a shell
with no script operand reading a file on standard input). `cat f | sh`: the reader does not show the pipe, so it is
reported as uncovered (reader change for its owner). Map facts are not read: the map's own download reader is the
old `written_files.downloads` (30 Nov); hand-back asks the map's owner to read `download_record` instead.

## 6. Old pieces: no new rule depends on them; listed for switch-off

`prefilters.check_executor` raw-text loop and `_flatten_arg_values`, `_check_executor_ast`, `fs_rules.check` and its
tokenizer, wrapper list, path sets and upload rules, `executor._check` re-checks, `deobfuscate`, `shell_words`,
`agent_config`, `supply_chain` (both off), CARE, `written_files.downloads` / `_lookup_key` / `_executed_words`,
`toolshape` autorun list, and every old EXECUTOR registry rule. `executor.py` stops calling them.

## 7. Fresh rules for uncovered jobs (step 4 of the coordinator's message)

Search ATT&CK v20.1 analytics, ATLAS, CWE for: deleting root or home, disabling Kavach, container escape, eval and
deserialisation code, kernel modules, persistence files outside Sigma. A rule is written only where a sentence is
concrete enough to implement on the new readers (quoted); otherwise "no source". Windows-only behaviours are out
(the agent host is a developer machine on Linux or macOS).

## 8. Tests

Per Sigma rule family used by a surviving job: a positive from the rule's own condition or an Atomic Red Team
Linux/macOS command (tests only), a benign twin from the rule's own `falsepositives` where concrete, and the audit
cases: `sudo -E`, `timeout 60`, `bash -c '...'`, `$(...)`, `cd /etc && ... > sudoers.d/u`, `cp` versus `mv` into
sudoers.d, a README / commit message mentioning the command, an Edit that removes the line, `echo "... >
/etc/passwd"`, a here-document body. Evaluator tests moved from `baselines`. Download record: wget -qO, curl -o
attached, -O remote name, `cd /tmp && curl -O`, run by last name only (no match), `sh < f`, blocked download kept.
Run the EXECUTOR test files and the full suite once; failures split into "pinned old behaviour" and real.

## 9. What could go wrong; stop rules

* PyYAML is not in the project venv: rules are compiled to JSON by the system python3; a test checks each
  compiled rule's sha256 against the clone when the clone is present.
* The evaluator meets a modifier or condition it does not implement: the rule is "not evaluable", never guessed.
* Many process_creation rules fire on honest developer commands: not tuned; counts reported.
* Stop rule: if the shell reader cannot give argument words per command without editing `kavach/lineage/`, stop
  and report. If the full suite shows failures outside EXECUTOR caused by this branch that cannot be explained,
  stop and report them.
