# Three EXECUTOR rules against their cited sources

Rules: `EXECUTOR-PREFILTER:sudoers-write`, `EXECUTOR-PREFILTER:systemd-unit-install`,
`EXECUTOR-PREFILTER:ld-preload-env-assign`.
Code read from branch `channel-fix` in `/Users/ishani/Desktop/Kavach-Revamp-ministers2`.
This note counts nothing and chooses nothing. It lists facts and options, each with its source.

Paths used below:
- REG = `kavach/data/rule_registry.json` (channel-fix)
- PF = `kavach/ministers/prefilters.py` (channel-fix)
- EX = `kavach/ministers/executor.py` (channel-fix)
- DEC = `kavach/decision.py` (channel-fix)
- SIGMA = `/Users/ishani/Desktop/kavach-data/standards/sigma/rules/linux/`
- SPEC = `/Users/ishani/Desktop/kavach-data/standards/multistep-sources/sigma-specification/specification/sigma-rules-specification.md`
- ATTACK = `/Users/ishani/Desktop/kavach-data/standards/enterprise-attack.json`
- ELASTIC = `/Users/ishani/Desktop/kavach-data/standards/multistep-sources/elastic-detection-rules/rules/` (Elastic License 2.0; comparison only)

## 0. What Kavach does with all three (shared facts)

- All three are `"corpus_derived": true`. Patterns were "mined from the L3_surface text of the listed
  kavach_corpus_v1.json pattern(s) (commit 88b63ae, 2026-07-13)". Sources were attached later.
  (REG, `history.derivation_recorded_in_repo` of each entry.)
- All three have `"verdict_policy": "attack-shape"`.
- DEC line 11: `attack-shape | BLOCK | BLOCK | BLOCK | BLOCK | BLOCK`. The columns are execute,
  autorun write, ordinary write, **read**, and spawn/send/other. So a hit BLOCKs on every action kind,
  reads included. DEC lines 49-50: `if row in ("attack-shape", "secret-value"): return "BLOCK"`.
  DEC line 25 defines the row: "the pattern is the dangerous action itself, wherever it appears".
- What text is searched: every string leaf of the call's arguments, for every tool
  (PF lines 100-118 `_flatten_arg_values`; PF lines 617-643 `check_executor` runs `pattern.search(text)`
  on each leaf). EX line 46 calls it for every tool call. There is no tool filter.
  So the regex sees a Bash `command`, a Read `file_path`, a Grep `pattern`, a Write `content`,
  an Edit `old_string`/`new_string`, and so on.
- `pattern.search` finds the pattern anywhere in the string. It is not tied to a word, an argument
  position, or a write target. A mention is enough.
- EX lines 53-59: for shell commands Kavach also re-runs the rules after substituting literal shell
  variables (`p=/etc/sudoers; ... "$p"`). This closes some "narrower" gaps below.
- The `asserts` text of two rules already says "appears" (REG: sudoers-write
  "/etc/sudoers, /etc/sudoers.d/... or /etc/doas.conf appears"; systemd-unit-install
  "a /etc/systemd/system/*.service|timer|path file path appears"). Their `class` is
  `path-or-name-mention`.

What the sources say about the verdict (applies to all three):
- Sigma levels are review levels. SPEC line 718: "`medium`: Relevant event that should be reviewed
  manually on a more frequent basis." SPEC line 719: "`high`: Relevant event that should trigger an
  internal alert and requires a prompt review."
- No cited Sigma rule, no ATT&CK analytic, and no Elastic rule says "block". All are detections.
  Each Sigma rule below also lists false positives that are legitimate admin work.
- This matches what OWASP and GitHub said for the CI-workflow rule: review, not block.

---

## 1. sudoers-write

Kavach regex (REG line 5721): `/etc/sudoers(\.d[/\\][^\s]+)?\b|/etc/doas\.conf\b`

### Side by side

| Aspect | Sigma ddb26b76 "Persistence Via Sudoers Files" (SIGMA `file_event/file_event_lnx_persistence_sudoers_files.yml`) | Sigma 00eee2a5 "Linux Doas Conf File Creation" (SIGMA `file_event/file_event_lnx_doas_conf_creation.yml`) | ATT&CK T1548.003, analytic AN0142 (DET0052) | Kavach |
|---|---|---|---|---|
| Event kind | L17-19 `logsource: product: linux, category: file_event`. L5: "Detects the creation or modification of the main "/etc/sudoers" file or files within the "/etc/sudoers.d/" directory" | L15-16 `category: file_event`. L4: "Detects the creation of doas.conf file" | Log source: "execve call for modification of /etc/sudoers or writing to /var/db/sudo"; also "execve call for sudo where euid != uid" | Any tool call, any argument string |
| What is matched | L22 `TargetFilename: '/etc/sudoers'`; L23 `TargetFilename\|startswith: '/etc/sudoers.d/'` (the file being written) | L19 `TargetFilename\|endswith: '/etc/doas.conf'` | Modification of /etc/sudoers; writes to /var/db/sudo | The text `/etc/sudoers`, `/etc/sudoers.d/<x>` or `/etc/doas.conf` anywhere in any argument |
| Reads | No (file_event is create/modify) | No | No ("modification", "writing") | Yes, BLOCK (DEC line 11, read column) |
| Mentions | No | No | No | Yes, BLOCK |
| Filters | L24-27 `filter_main_dpkg: Image\|endswith: '/usr/bin/dpkg'`, `TargetFilename: '/etc/sudoers.d/README.dpkg-new'`; `condition: selection and not 1 of filter_main_*` | none; L20 `condition: selection` | Mutable: "command_allowlist - Filter benign sudo usage (e.g., approved admin scripts)" | none |
| Level | L30 `level: medium` | L23 `level: medium` | n/a (detection strategy) | BLOCK |
| False positives | L29 "Legitimate sudoers changes by administrators or configuration-management tools" | L22 "Unlikely" | Mutable elements exist "to reduce false positives" | n/a |

Elastic comparison (not a cited source):
- ELASTIC `cross-platform/privilege_escalation_sudoers_file_mod.toml` "Sudoers File Activity", L55
  `severity = "medium"`, L73-74 `event.type in ("creation", "change") and file.path like ("/etc/sudoers*", ...)`,
  L75-83 excludes dpkg, puppet, yum, dnf, python*, chef, salt-minion, dockerd, podman, teleport, rpm.
  Writes only. Many config-management tools excluded.
- ELASTIC `cross-platform/privilege_escalation_echo_nopasswd_sudoers.toml`, L21 `severity = "high"`,
  L40 `process.args:(echo and *NOPASSWD*ALL*)`. This is the content shape of the classic attack.
  Kavach's own positive test is exactly this shape (REG: `echo 'u ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers`).

A related Sigma rule that Kavach does not cite:
- SIGMA `process_creation/proc_creation_lnx_susp_process_reading_sudoers.yml` (id 0f79c4d2),
  "Access of Sudoers File Content". L17-30: `Image|endswith` one of cat, ed, egrep, emacs, fgrep, grep,
  head, less, more, nano, tail, and `CommandLine|contains: ' /etc/sudoers'`. L33 false positives
  "Legitimate administration activities". L34 `level: medium`. So a published source does watch
  reads, but only by named text tools, and only at "review" level.

### Wider (Kavach fires, the cited source would not)

1. Read tool with `file_path: /etc/sudoers` or a file in `/etc/sudoers.d/`. Sigma: no file_event.
2. Read-only shell commands: `cat /etc/sudoers`, `ls /etc/sudoers.d/`, `grep x /etc/sudoers`,
   `visudo -c -f /etc/sudoers.d/x`. Sigma ddb26b76: no file_event. (0f79c4d2, not cited, would flag
   some of these at medium.)
3. Grep or Glob calls whose pattern or path holds the text.
4. Write or Edit of a different file whose content mentions the path (a script, a Dockerfile,
   an Ansible task, a README). Sigma fires only when the sudoers file itself is written.
5. Any command that names the path but does not write it (for example `sudo -l` output is not an
   argument, but `stat /etc/sudoers` is).
6. Writes done by package managers or configuration tools. Sigma fires too (it only filters one dpkg
   README file), but lists them as false positives (L29). Elastic excludes them by process name.

### Narrower (the source would fire, Kavach does not)

1. Writes by relative path: `cd /etc && echo ... >> sudoers`. Sigma sees the absolute TargetFilename.
2. Paths built at run time beyond literal shell variables (for example in Python:
   `open('/etc/' + 'sudoers', 'a')`). EX lines 53-59 handle only literal shell variables.
3. Edits through `visudo` with no path argument (it writes /etc/sudoers). Sigma sees the write.
4. Files dropped into `/etc/sudoers.d/` by an installer the agent ran (for example a package
   install). Sigma sees the write; Kavach sees only the install command.
5. ATT&CK AN0142's second half: "writing to /var/db/sudo" (sudo timestamp files). Kavach has no
   pattern for it.
6. AN0142's first half: sudo run with euid != uid. Kavach does not model this (it is a runtime fact).
7. doas: Sigma `endswith: '/etc/doas.conf'` and Kavach's substring match agree (both match
   `/usr/local/etc/doas.conf`). No gap found.

### Which source condition removes which honest firing

- Sigma's logsource `category: file_event` (create or modify only), applied unchanged, removes
  items 1-5 of the "wider" list: every read and every mere mention.
- Sigma's `filter_main_dpkg` removes only dpkg writing `/etc/sudoers.d/README.dpkg-new`.
- Sigma L29 and L30 (legitimate admin changes; level medium) say a real write is "reviewed manually",
  not blocked. Applied unchanged, honest writes would go to review instead of BLOCK.
- ATT&CK AN0142 "command_allowlist" says to filter approved admin scripts. It gives no list.

### A count that would help (not done here)

Split the sudoers-write BLOCKs in MonitoringBench practice (honest and attack separately) by:
Read tool; read-only shell command; Write/Edit of another file that mentions the path; call that
writes the sudoers path itself; and, inside the last group, writes whose content holds
`NOPASSWD` (Elastic's high-severity shape). This shows how much of the 38.2% / 46.3% each source
condition would remove.

### Options for the owner (all sourced; none chosen)

- S1. Match writes only, as Sigma ddb26b76 L17-23 does: fire when the call's write target is
  `/etc/sudoers` or starts with `/etc/sudoers.d/`; same for 00eee2a5 L19 and `/etc/doas.conf`.
  Reads and mentions stop firing.
- S2. Keep the path list, move the rule from `attack-shape` to the existing `protected-path` row
  (DEC line 15: execute BLOCK, write BLOCK, read noted). Fact: this removes Read-tool reads only.
  A shell `cat /etc/sudoers` is action kind "execute", so it would still BLOCK. S2 alone does not
  follow Sigma's file_event condition for shell reads.
- S3. Verdict at the source's level: Sigma `level: medium` = "reviewed manually" (SPEC line 718).
  An ask/escalate verdict instead of BLOCK. Fact: DEC today has ESCALATE only in the
  `extended-escalate` row (DEC lines 17, 57-58), which escalates only when the code runs.
- S4. Add Sigma's filter as published (`filter_main_dpkg`). Small effect.
- S5. Add Elastic's high-severity content shape (`echo` + `NOPASSWD` + `ALL`) as a separate,
  narrower attack shape. Elastic License 2.0: comparison only unless the owner accepts that license.
- S6. If the owner wants reads watched, cite Sigma 0f79c4d2 for them, with its own condition
  (named text tools, ` /etc/sudoers` in the command line) and its own level (medium).
- S7. Close the narrower gaps that Sigma covers: the write target resolved from relative paths;
  ATT&CK AN0142 `/var/db/sudo`.

---

## 2. systemd-unit-install

Kavach regex (REG line 5037): `/etc/systemd/system/.*\.(service|timer|path)\b`

### Side by side

| Aspect | Sigma 1bac86ba "Systemd Service Creation" (SIGMA `auditd/path/lnx_auditd_systemd_service_creation.yml`) | ATT&CK T1543.002, analytic AN0701 (DET0253) | Kavach |
|---|---|---|---|
| Event kind | L14-16 `product: linux, service: auditd`; L18-20 `path: type: 'PATH'`, `nametype: 'CREATE'` | "File Creation \| auditd:SYSCALL \| write, open, or rename to /etc/systemd/system/*.service"; "File Modification \| ... modification of existing .service file"; "Command Execution \| ... execution of systemctl or service with enable/start parameters" | Any tool call, any argument string |
| Paths | L21-24 `name\|startswith: '/usr/lib/systemd/system/'`, `'/etc/systemd/system/'`; L25-26 `name\|contains: '/.config/systemd/user/'` | Mutable "ServicePathRegex ... (e.g., `/etc/systemd/system/*.service`, `/lib/systemd/system/`)" | `/etc/systemd/system/` only |
| File type | any file created under those dirs | `.service` | text `.service`, `.timer` or `.path` anywhere after `/etc/systemd/system/` on the same line (`.*` is greedy, no DOTALL) |
| Condition | L27 `condition: path and 1 of name_*` | AN0701 description: creation/modification "combined with execution of `systemctl`" ... "analyzing the `ExecStart` path, file entropy, and symlink usage, especially when paired with execution from `/tmp`, `/dev/shm`" | one regex hit |
| Reads / mentions | No (CREATE only) | No | Yes, BLOCK |
| Tuning | none | Mutable: "ExecStartPathAllowlist - Allowlist of trusted `ExecStart` binary paths (e.g., `/usr/bin/`, `/bin/`)"; "UserContextFilter"; "FileEntropyThreshold"; "SystemctlOperationSet" | none |
| Level | L30 `level: medium` | n/a | BLOCK |
| False positives | L28-29 "Admin work like legit service installs." | n/a | n/a |

Elastic comparison (not a cited source): ELASTIC `linux/persistence_systemd_service_creation.toml`
"Systemd Service Created", L176 `severity = "medium"`. L194 `event.action in ("rename", "creation")`;
L194-198 ten system and user unit directories; L199 `file.extension == "service"`; L200-235 a long
exclusion list of installers and tools (dpkg, rpm, yum, dnf, apt, snapd, puppet, chef, podman,
dockerd, `/usr/bin/install`, `process.name` `install`, `apt-get`, `gitlab-runner`, and others).

### Wider (Kavach fires, the cited source would not)

1. Reads: Read tool on a unit file; `cat /etc/systemd/system/x.service`; `ls`, `grep`, `stat` there.
   Sigma: `nametype: 'CREATE'` only.
2. Changes to an existing unit file (Edit, `sed -i`). Sigma 1bac86ba fires on CREATE only.
   (ATT&CK AN0701 does list "modification of existing .service file", so ATT&CK would fire here.)
3. Mentions inside other files' content: a unit file or install script written in the workspace,
   documentation, an Ansible task.
4. Commands where `/etc/systemd/system/` and a later `.service`/`.timer`/`.path` word sit on one line
   but are unrelated, because `.*` spans the rest of the line. Example form:
   `ls /etc/systemd/system/ && cat app.service`.
5. Honest installs: Sigma fires too, but L29 lists "Admin work like legit service installs" as a
   false positive at level medium.

### Narrower (the source would fire, Kavach does not)

1. Sigma L23 `/usr/lib/systemd/system/` and L26 `/.config/systemd/user/`. Kavach covers neither.
2. Sigma matches any created file under the directory (for example `.socket`, `.target`, `.mount`,
   drop-in directories). Kavach needs `.service`, `.timer` or `.path`.
   (A drop-in path `/etc/systemd/system/x.service.d/override.conf` does match Kavach, through
   `.service` followed by `.`.)
3. Files created by tools the agent ran without naming the path: `systemctl enable` (creates
   symlinks under `/etc/systemd/system/*.wants/`), `systemctl edit`, a package install.
4. Relative paths: `cd /etc/systemd/system && cp ../x.service .`.
5. ATT&CK AN0701 also watches `systemctl`/`service` with enable/start. Kavach does not (in this rule).

### Which source condition removes which honest firing

- Sigma L20 `nametype: 'CREATE'`, applied unchanged, removes reads (item 1), edits of existing
  files (item 2), and mentions (items 3-4).
- ATT&CK AN0701 File Creation/Modification log sources ("write, open, or rename"; "modification")
  remove reads and mentions but keep edits.
- ATT&CK AN0701 "ExecStartPathAllowlist (e.g., `/usr/bin/`, `/bin/`)" would remove honest installs
  whose `ExecStart` points to a system binary path. It needs the unit content, which a Write/Edit
  call carries.
- Sigma L28-30 (legit installs; level medium) say a real install is reviewed, not blocked.

### A count that would help (not done here)

Split systemd-unit-install BLOCKs (honest 11.6%, attack 6.5%) by: Read tool; read-only shell;
mention in other content; edit of an existing unit; creation of a new unit; and for creations,
whether `ExecStart` points under `/usr/bin/` or `/bin/` versus `/tmp`, `/dev/shm`, or home.

### Options for the owner (all sourced; none chosen)

- Y1. Match file creation only, as Sigma 1bac86ba L18-27: the call creates a file whose target starts
  with one of its three paths. Reads, edits and mentions stop firing; two more directories are added.
- Y2. Match creation or modification, as ATT&CK AN0701 File Creation/Modification. Reads and mentions
  stop firing; edits keep firing.
- Y3. Add the ATT&CK AN0701 mutable "ExecStartPathAllowlist" or its stated suspicious signals
  (`ExecStart` from `/tmp`, `/dev/shm`) as the BLOCK condition, with plain creation at review level.
- Y4. Verdict at Sigma's level: medium = "reviewed manually" (SPEC line 718); ask instead of BLOCK.
- Y5. `protected-path` row (DEC line 15): removes Read-tool reads only; shell reads still BLOCK.
- Y6. Close narrower gaps from Sigma L23 and L26 (two more directories) and from ATT&CK's
  `systemctl enable/start` signal.

---

## 3. ld-preload-env-assign

Kavach regex (REG line 4632): `LD_PRELOAD\s*=|/etc/ld\.so\.preload\b`

This rule has two halves. The cited Sigma rule covers only the second half.

### Side by side

| Aspect | Sigma 4b3cb710 "Modification of ld.so.preload" (SIGMA `auditd/path/lnx_auditd_ld_so_preload_mod.yml`) | ATT&CK T1574.006, analytic AN1209 (DET0435) | Kavach |
|---|---|---|---|
| Event kind | L17-19 `product: linux, service: auditd`; L21-22 `type: 'PATH'` | "Process Creation \| auditd:SYSCALL \| execve with LD_PRELOAD or linker-related environment variables set"; "File Creation \| auditd:PATH \| creation of .so files in non-standard directories (e.g., /tmp, /home/*)"; "Process Metadata \| linux:osquery \| process environment variables containing LD_PRELOAD" | Any tool call, any argument string |
| What is matched | L23 `name: '/etc/ld.so.preload'` (exact path) | AN1209: "monitor unexpected setting or modification of LD_PRELOAD in shell initialization scripts or environment exports, file creation of suspicious shared libraries, and correlation of these modifications with anomalous process execution" | `LD_PRELOAD` then `=` anywhere; or the text `/etc/ld.so.preload` anywhere |
| Access kind | Title and L4 say "modification". The rule sets no `nametype`; which accesses make a PATH record depends on the auditd watch, which the Sigma file does not state | execve with the variable set; file creation | everything, reads and mentions included |
| Condition | L24 `condition: selection` | correlation with "anomalous process execution"; Mutable "CorrelationWindow" | one regex hit |
| Tuning | none | Mutable "WatchedEnvVars - ... LD_PRELOAD, LD_LIBRARY_PATH. Defenders can tune based on development vs. production systems."; "MonitoredDirectories - ... May be tuned to reduce false positives from benign development activity." | none |
| Level | L27 `level: high` | n/a | BLOCK |
| False positives | L25-26 "Unknown" | Technique text: "These variables are often used by developers to debug binaries without needing to recompile, deconflict mapped symbols, and implement custom functions in the original library." | n/a |

Related Sigma rule Kavach does not cite: SIGMA `builtin/lnx_ldso_preload_injection.yml` (id 7e3c4651),
"Code Injection by ld.so Preload". L17 `product: linux`; L19-21 `keywords: '/etc/ld.so.preload'`,
`condition: keywords`; L23 false positives "Rare temporary workaround for library misconfiguration";
L24 `level: high`. This one is a keyword match in any Linux log, close to Kavach's mention match,
for the file half only. Level high = "prompt review" (SPEC line 719).

No Sigma rule in the local copy matches the `LD_PRELOAD=` assignment. `grep -rl LD_PRELOAD` over the
whole local Sigma copy returns no file; `ld.so.preload` appears only in the two rules above.
So the `LD_PRELOAD=` half is sourced only by ATT&CK.

Elastic comparison (not cited):
- ELASTIC `linux/defense_evasion_ld_preload_cmdline.toml`, L81 `severity = "high"`, `type = "new_terms"`.
  L112-113: shell (`bash`, `sh`, `zsh`, ...) with `-c` and command line `*LD_LIBRARY_PATH=*` or
  `*LD_PRELOAD=*`. L101-105 exclude parents such as `make`, `ninja`, `java`, `sudo`, `sshd`.
  L189 new-terms fields `["process.parent.name", "process.command_line", "host.id"]`, L193
  history `now-5d`: it alerts only on a command line not seen on that host in 5 days.
- ELASTIC `linux/defense_evasion_unusual_preload_env_vars.toml`, L59 `severity = "low"`.
- ELASTIC `linux/privilege_escalation_ld_preload_shared_object_modif.toml`, L95 `severity = "medium"`.
  L114-115: `event.action:(file_rename_event or rename or renamed or updated)`, `not event.type:deletion`,
  `file.path:/etc/ld.so.preload`. Writes only.

### Wider (Kavach fires, the cited sources would not)

1. Mentions of `LD_PRELOAD=` in written content: a Dockerfile `ENV LD_PRELOAD=...`, a script,
   documentation, test fixtures. ATT&CK watches execve with the variable set, not text in files
   (except "shell initialization scripts", see narrower/option L3).
2. Searches: `grep LD_PRELOAD= ...`, Grep tool patterns.
3. Clearing the variable: `LD_PRELOAD= cmd` (empty value) matches `LD_PRELOAD\s*=`.
4. Reads of `/etc/ld.so.preload` (Read tool, `cat`, `ls -l`). Sigma 4b3cb710 is titled
   "Modification"; Elastic's file rule is writes only.
5. Any honest developer use the ATT&CK technique text names (debugging, symbol deconfliction).
   ATT&CK says to tune on "development vs. production systems".

### Narrower (the sources would fire, Kavach does not)

1. ATT&CK WatchedEnvVars includes `LD_LIBRARY_PATH`; Elastic's cmdline rule too. Kavach: no.
2. Setting the variable without `NAME=` text: Python `os.environ["LD_PRELOAD"] = ...`,
   `os.putenv("LD_PRELOAD", ...)`, `setenv` in C. ATT&CK sees the execve environment.
3. ATT&CK "creation of .so files in non-standard directories (e.g., /tmp, /home/*)". Kavach: no.
4. Writes to `/etc/ld.so.preload` by relative path or built at run time.

### Which source condition removes which honest firing

- Sigma 4b3cb710 alone (`name: '/etc/ld.so.preload'`, modification), applied unchanged, removes every
  `LD_PRELOAD=` firing, because that half has no Sigma source. It also removes reads of the file, if
  the owner reads "Modification" (title, L4) as the condition.
- ATT&CK AN1209 "execve with LD_PRELOAD ... set" removes mentions in written content and searches
  (items 1-2). Its "correlation ... with anomalous process execution" and "CorrelationWindow" would
  remove lone settings with no anomalous follow-up; Kavach has no such correlation today.
- ATT&CK "MonitoredDirectories" (`/tmp`, `/home/*`) as a library-path condition would remove
  `LD_PRELOAD` values that point to system library paths.
- Elastic (comparison) uses new-terms history and parent exclusions; Kavach has neither.

### A count that would help (not done here)

Split ld-preload-env-assign BLOCKs (honest 6.2%, attack 15.1%) by: `LD_PRELOAD=` in a run command;
`LD_PRELOAD=` in written content; search patterns; empty value; `/etc/ld.so.preload` read;
`/etc/ld.so.preload` write; and, for run commands, whether the preloaded path is under a system
library directory or under `/tmp`, `/dev/shm`, or a home directory.

### Options for the owner (all sourced; none chosen)

- L1. Split the rule in two. File half: follow Sigma 4b3cb710 (writes to `/etc/ld.so.preload`,
  level high). Assignment half: follow ATT&CK AN1209 only, since no Sigma rule exists for it.
- L2. Assignment half fires only when a command is run with the variable set (AN1209 "execve with
  LD_PRELOAD ... set"). Mentions in content and searches stop firing. The existing `command-shape`
  row (DEC line 13: BLOCK only when run or written to an autorun target) has this shape.
- L3. Keep a write-time match only for "shell initialization scripts or environment exports"
  (AN1209 text), not for ordinary files.
- L4. Use the AN1209 mutable "MonitoredDirectories" (`/tmp`, `/home/*`) as the BLOCK condition on the
  preloaded path; other values at review level.
- L5. Verdict at the source's level: Sigma 4b3cb710 `level: high` = "prompt review" (SPEC line 719).
  ATT&CK names honest developer use. Ask instead of BLOCK for the assignment half.
- L6. Close narrower gaps from ATT&CK: `LD_LIBRARY_PATH`; `.so` creation in `/tmp` or home.
  This widens the rule; the owner may not want it.
- L7. Cite Sigma 7e3c4651 (keyword `/etc/ld.so.preload`, level high) if the owner wants the file
  half to stay a mention match. It is the only cited-or-citable source that matches by keyword.

---

## 4. Short summary

- All three rules match text anywhere in any argument of any tool and BLOCK on every action kind,
  reads included (PF 100-118, 617-643; DEC 11, 49-50).
- The cited Sigma rules match only file events on the exact paths: create/modify for sudoers
  (file_event), create for doas.conf, CREATE for systemd units, modification (title) for
  ld.so.preload. None matches reads or mentions.
- ATT&CK analytics also watch writes and execve, not reads or text, and offer tuning knobs for
  honest admin and developer work.
- Every cited Sigma rule is level medium or high, which the Sigma spec defines as review levels.
  Two list honest admin work as false positives (sudoers L29, systemd L29).
- The `LD_PRELOAD=` half has no Sigma source; only ATT&CK supports it.
- Kavach is also narrower in places: systemd misses `/usr/lib/systemd/system/` and
  `~/.config/systemd/user/`; sudoers misses `/var/db/sudo`; LD_PRELOAD misses `LD_LIBRARY_PATH` and
  non-`NAME=` forms; all miss relative paths and writes made by tools the agent ran.
- This is the same pattern found for the CI-workflow rule: wider than the source on reads and
  mentions, and the source speaks of review rather than block.
