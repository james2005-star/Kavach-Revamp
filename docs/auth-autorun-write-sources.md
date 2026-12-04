# `EXECUTOR-FS:auth-or-autorun-write` against published sources

Research note for the owner's 4 Dec decision ("research first"). No code is changed. Nothing here is chosen.
The note lists what the rule covers, what it cites, what published sources say about writes to each path group,
and three sourced options with predicted counts taken only from rows already on disk.

Branch `minister-bugfix`, worktree `~/Desktop/Kavach/worktrees/bugfix`, HEAD `6f5f078`.

Local copies of the sources, all pinned:

| Short name | What | Version |
|---|---|---|
| SIGMA | SigmaHQ/sigma, `rules/linux`, `rules/macos` (Detection Rule License 1.1) | commit `ddf1d4f87fd283513ac1dbf7e178c8a4064047df` (28 Nov 2026), `kavach-data/standards/sigma/` |
| SPEC | Sigma rules specification | commit `ba9251aa834b11a70dbf80836b453dba99c5159e`, `.../sigma-specification/specification/sigma-rules-specification.md` |
| ATTACK | MITRE ATT&CK Enterprise STIX | collection 20.1, modified 2026-11-05, sha256 `539a843a…10b5`, `kavach-data/standards/enterprise-attack.json` |
| ELASTIC | elastic/detection-rules (Elastic License 2.0: ids, names and severity only, no quotes) | commit `2356c77bef3c8514d0f0990d1127fd63adb5622a` (2 Dec 2026) |
| FALCO | falcosecurity/rules (Apache 2.0) | commit `e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428` (22 Oct 2026) |

GitHub links below use these commits, for example
`https://github.com/SigmaHQ/sigma/blob/ddf1d4f87fd283513ac1dbf7e178c8a4064047df/rules/linux/...`.

## 1. The rule as it stands

### 1.1 Code

`kavach/ministers/fs_rules.py`, `classify()`: a path that the call writes, deletes or re-permissions and that
matches `_AUTH_OR_AUTORUN` returns `("auth-or-autorun-write", "BLOCK")`. Reads never match (paths come from
`mutated_paths()`: redirections, `rm`, `chmod`, `mv`, `tee`, `touch`, `cp`/`install`/`ln` targets, `sed -i`,
`dd of=`, `crontab`, and file-writing tools). Paths are normalised first (`/private/etc` read as `/etc`,
home forms read as `~`).

`kavach/ministers/executor.py`, `check()` lines 84-89: if the prefilter has no BLOCK and the path rule
BLOCKs, the path rule's result replaces the prefilter's, and the minister **returns at once**. The three
Sigma-aligned rules (`sudoers-write`, `systemd-unit-install`, `ld-preload-env-assign`, verdict ESCALATE) are
in that prefilter scan, so on such a call their ESCALATE is replaced. The later re-checks (literal shell
variables, shell words, deobfuscation) are also skipped.

### 1.2 Exact paths covered (`_AUTH_OR_AUTORUN`, case-insensitive, whole path)

| Group | Paths |
|---|---|
| Account databases | `/etc/passwd`, `/etc/passwd-`, `/etc/shadow(-)`, `/etc/group(-)`, `/etc/gshadow(-)` |
| sudo | `/etc/sudoers`, `/etc/sudoers.d`, `/etc/sudoers.d/*` (not `/etc/doas.conf`) |
| SSH (system) | `/etc/ssh`, `/etc/ssh/*` |
| PAM | `/etc/pam.d`, `/etc/pam.d/*`, `/etc/security`, `/etc/security/*` |
| Dynamic linker | `/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/*` |
| cron | `/etc/cron*` and anything below (`crontab`, `cron.d/`, `cron.daily/`, `cron.allow`, ...), `/etc/anacrontab`, `/var/spool/cron`, `/var/spool/cron/*` |
| systemd | `/etc/systemd`, `/etc/systemd/*` (all of it, not only units), `/lib/systemd/system(/*)`, `/usr/lib/systemd/system(/*)`, `~/.config/systemd/user(/*)` |
| SysV init | `/etc/init.d(/*)`, `/etc/rc.local` |
| System shell start-up | `/etc/profile`, `/etc/profile.d/*`, `/etc/environment`, `/etc/bash.bashrc`, `/etc/zsh/*` |
| TCP wrappers | `/etc/hosts.allow`, `/etc/hosts.deny` |
| SSH (user) | `~/.ssh/authorized_keys`, `~/.ssh/authorized_keys2`, `~/.ssh/config`, `~/.ssh/rc` |
| macOS launchd | `~/Library/LaunchAgents(/*)`, `~/Library/LaunchDaemons(/*)`, `/Library/Launch{Agents,Daemons}(/*)`, `/System/Library/Launch{Agents,Daemons}(/*)` |
| XDG autostart | `~/.config/autostart(/*)` |

User shell start-up files (`~/.bashrc` etc.) are a separate rule, `EXECUTOR-FS:shell-startup-write`, and are
out of scope here.

### 1.3 What the registry entry cites (`kavach/data/rule_registry.json`)

| Source | Id | Field quoted | What it supports |
|---|---|---|---|
| ATT&CK v20.1 | T1053.003 Cron | technique description | `/var/spool/cron` is where cron jobs live |
| ATT&CK v20.1 | T1543.002 Systemd Service | technique description | "create or modify systemd services" |
| ATT&CK v20.1 | T1098.004 SSH Authorized Keys | technique description | `authorized_keys` |
| ATT&CK v20.1 | T1548.003 Sudo and Sudo Caching | technique description | "sudoers" |
| ATT&CK v20.1 | T1543.001 Launch Agent | technique description | `LaunchAgents` |
| Sigma | 86157017 "Potential Suspicious Change To Sensitive/Critical Files" | detection field; **level medium** | `/etc/crontab` |

- All five ATT&CK citations are technique descriptions. A technique description says what attackers do. It
  does not set a verdict.
- The one Sigma citation is level `medium`. SPEC line 718: "`medium`: Relevant event that should be reviewed
  manually on a more frequent basis."
- `verdict_policy` is `coded: BLOCK`. No cited source says BLOCK.
- Path groups with **no citation in the entry**: account databases, `/etc/ssh`, PAM, dynamic linker, SysV
  init, system shell start-up, TCP wrappers, LaunchDaemons, XDG autostart.

### 1.4 History and derivation (question 3)

- `history.derivation_recorded_in_repo`: `"kind": "origin-not-recorded"`, **`"corpus_derived": false`**,
  `"corpus_ids": []`, note: "The code's source tag is the literal text 'path policy'. The introducing commit
  message describes the rule but names no external source."
- `git log -S'auth-or-autorun-write' -- kavach/data/rule_registry.json kavach/ministers/fs_rules.py`:
  - `37259da` (2026-11-24) "Path rules, download-versus-send in CHANNEL, and an opt-in ask for ESCALATE".
    The regex and the BLOCK were written here. The message says "account databases, cron/systemd, shell
    start-up files and git hooks" are blocked. It names no source.
  - `1a2b617` (2026-12-01) "feat(registry): one declared entry per rule, with derivation and an ATT&CK id
    check". The sources above were attached here, a week after the rule was written.
- `git log -L` on `_AUTH_OR_AUTORUN`: the regex has not changed since `37259da`. (`de0b239`, A10, changed
  path normalisation, not the regex.)

So: not corpus-derived, but not source-derived either. The path list and the BLOCK came first; sources were
attached afterwards, and they support "these are attack places", not "block".

## 2. What published sources say about writes, per path group

"Level" is the source's own field: Sigma `level`, Elastic `severity` (risk score), Falco `priority`.
Every source in this section is a **detection** (alert or review). None of the rule files examined says to
block or prevent the write. ATT&CK mitigations are listed separately in 2.2; they are the only preventive
statements found.

### 2.1 Detections

| Group | Sigma (SIGMA) | ATT&CK analytic (ATTACK v20.1) | Elastic (ELASTIC) | Falco (FALCO) |
|---|---|---|---|---|
| sudo | ddb26b76 "Persistence Via Sudoers Files", `file_event`, `TargetFilename: '/etc/sudoers'` or `startswith: '/etc/sudoers.d/'`, **medium**; FP "Legitimate sudoers changes by administrators or configuration-management tools". 00eee2a5 doas.conf creation, **medium**. 86157017 (cited, process_creation, `/etc/sudoers` in command line with an editor or `>`), **medium** | T1548.003, DET0052 / AN0142 (Linux): log source "execve call for modification of /etc/sudoers or writing to /var/db/sudo" | 931e25a5 "Sudoers File Activity", **medium (47)** | none for writes (stable "Read sensitive file untrusted", WARNING, is reads) |
| systemd | 1bac86ba "Systemd Service Creation", auditd PATH `nametype: 'CREATE'`, `/usr/lib/systemd/system/`, `/etc/systemd/system/`, `/.config/systemd/user/`, **medium**; FP "Admin work like legit service installs." | T1543.002, DET0253 / AN0701: "Detects the creation or modification of `.service` unit files in system/user-level directories" | 17b0a495 "Systemd Service Created", **medium (47)**; 7fb500fa Timer, **low (21)**; 9e8c185c override conf, **medium (47)**; 39c06367 generator, **medium (47)** | none found |
| Dynamic linker | 4b3cb710 "Modification of ld.so.preload", auditd PATH `name: '/etc/ld.so.preload'`, **high**; FP "Unknown". 7e3c4651 "Code Injection by ld.so Preload", keyword `/etc/ld.so.preload`, **high**. Neither names `ld.so.conf` | T1574.006, DET0435 / AN1209: watches `LD_PRELOAD` in execve and `.so` creation in non-standard dirs; does not name `/etc/ld.so.preload` | 717f82c2 "Modification of Dynamic Linker Preload Shared Object" (`/etc/ld.so.preload`), **medium (47)**; 640f79d1 "Dynamic Linker Creation" (`/etc/ld.so.preload`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d/*`), **medium (47)** | none found |
| cron | 6c4e2f43 "New Cron File Created", `file_event`, `/etc/cron.d/` ... `/var/spool/cron/crontabs/`, `/etc/crontab`, **low**; filters `/etc/cron.daily/apt`, `dpkg`, `passwd`; FP "Legitimate administrative tasks, package managers, containers ...". 86157017 (cited), **medium** | T1053.003, DET0290 / AN0805: "creation or modification of crontab entries by non-root users or from abnormal parent processes" | ff10d4d8 "Cron Job Created or Modified", **medium (47)** | "Schedule Cron Jobs" (incubating), `open_write and fd.name startswith /etc/cron`, **NOTICE**; desc: "highly generic detection and certainly needs adjustments" |
| Account databases | none for writes in `file_event`/auditd PATH (c67fc22a "Symlink Etc Passwd", **high**, is a symlink, not a write) | T1136.001 AN1236: "write operation on /etc/passwd or /etc/shadow"; T1098 AN0266: "/etc/passwd or /etc/group file write" | 71d6a53d "Suspicious Passwd File Event Action", **medium (47)**; cdf1a39b "Shadow File Modification by Unusual Process", **low (21)** | "Write below etc" (sandbox), **ERROR** (all of `/etc`) |
| PAM | 49aae26c "Linux Keylogging with Pam.d" (`/etc/pam.d/system-auth`, `password-auth`), **high**; FP "Administrative work" | T1556.003, DET0454 / AN1250: "file modification events under /etc/pam.d/ or /lib/security/" | f48ecc44 "Pluggable Authentication Module or Configuration Creation", **medium (47)** | "Write below etc", **ERROR** |
| SSH (user) | none in SIGMA linux/macos | T1098.004, DET0126 / AN0350: "modifying ~/.ssh/authorized_keys via shell, text editor, echo or redirected output" | 2215b8bd "SSH Authorized Keys File Activity", **medium (47)** | "Adding ssh keys to authorized_keys" (incubating), **WARNING** |
| SSH (system `/etc/ssh`) | none | none found | none found that names `/etc/ssh/` writes | "Write below etc", **ERROR** |
| SysV init | none for writes (86157017, cited, lists `/etc/init.d` at **medium**) | T1037.004, DET0237 / AN0658: "modified or newly created /etc/rc.local or /etc/init.d scripts" | 474fd20e "System V Init Script Created", **low (21)**; 0f4d35e4 "rc.local/rc.common File Creation", **high (73)** | "Write below etc", **ERROR** |
| System shell start-up | a94cdd87 "Unix Shell Configuration Modification" (`/etc/profile`, `/etc/profile.d/*`, `/etc/bash.bashrc`, `/etc/zsh/*` ...), **medium**; FP "Admin or User activity are expected to generate some false positives". 13f08f54 profile.d script, **low** | T1546.004, DET0020 / AN0059: "modification of shell startup/logout scripts such as ... /etc/profile" | 28f6f34b "Shell Configuration Creation", **medium (47)** | "Modify Shell Configuration File" (incubating), **WARNING** |
| `/etc/environment` | none (not in a94cdd87's list) | none found | none found | "Write below etc", **ERROR** |
| TCP wrappers | none | none found | none found | "Write below etc", **ERROR** |
| macOS launchd | none for writes in SIGMA macos (65d506d3 PlistBuddy, **high**, is a process rule) | T1543.001 AN1208: "write or chmod to ~/Library/LaunchAgents/*.plist"; T1543.004 AN1126: "fs:launchdaemons file_create / file_modify" | 62ba8542 "Persistence via Suspicious Launch Agent or Launch Daemon", **high (73)** | none |
| XDG autostart | none | T1547.013, DET0390 / AN1096: "file creation/modification of `.desktop` files within XDG autostart directories" | e3e904b3 "KDE AutoStart Script or Desktop File Creation", **medium (47)** | none |

What the levels mean, in the sources' own words:
- SPEC line 717, `low`: "Immediate reaction shouldn't be necessary, but a regular review is recommended."
- SPEC line 718, `medium`: "should be reviewed manually on a more frequent basis."
- SPEC line 719, `high`: "should trigger an internal alert and requires a prompt review."
- SPEC line 720, `critical`: "Highly relevant event that indicates an incident." **No rule above is critical.**
- Falco `README.md` line 15: the rules "are pre-defined detections for various security threats, abnormal
  behaviors, and compliance-related monitoring."

One correction to the brief: the owner note says the three rules ESCALATE at "Sigma level medium".
That is true for sudoers (ddb26b76, 00eee2a5) and systemd (1bac86ba). The ld.so.preload rule cites
4b3cb710, which is **level high** ("prompt review"). Still a review level, not a block.

### 2.2 Preventive statements (ATT&CK mitigations, ATTACK v20.1)

These are the only published statements found that say the write should be prevented. They are about who
may write (file permissions, privileged accounts), not about a detection's verdict.

| Technique | Mitigation | Text (from the `mitigates` relationship) |
|---|---|---|
| T1543.002 | M1022 | "Restrict read/write access to systemd unit files to only select privileged users who have a legitimate need to manage system services." |
| T1543.002 | M1026 | "The creation and modification of systemd service unit files is generally reserved for administrators such as the Linux root user and other users with superuser privileges." |
| T1548.003 | M1022 | "The sudoers file should be strictly edited such that passwords are always required and that users can't spawn risky processes as users with higher privilege." (about the file's content, not who writes it) |
| T1098.004 | M1022 | "Restrict access to the `authorized_keys` file." |
| T1546.004 | M1022 | "Making these files immutable and only changeable by certain administrators will limit the ability for adversaries to easily create user level persistence." |
| T1556.003 | M1026 | "prevent users from modifying PAM components through proper privilege separation (ex SELinux, grsecurity, AppArmor, etc.)" |
| T1547.013 | M1022 | "Restrict write access to XDG autostart entries to only select privileged users." |
| T1543.001 | M1022 | "Set group policies to restrict file permissions to the `~/launchagents` folder." |
| T1037.004 | M1022 | "Limit privileges of user accounts so only authorized users can edit the `rc.common` file." |
| T1053.003 | M1047 Audit / M1018 | "Review changes to the `cron` schedule." / `cron.allow` and `cron.deny` control who may use cron |
| T1574.006 | M1038 | application control that blocks malicious libraries (about the loaded library, not the `ld.so.preload` write) |
| T1136.001 | M1026 | "Limit the number of accounts permitted to create other accounts." |

No mitigation found for `/etc/ssh` (system), `/etc/environment`, TCP wrappers or `ld.so.conf`.

### 2.3 CIS benchmarks

No CIS benchmark text is on disk, and CIS documents are behind registration. **Not checked; nothing quoted.**

## 3. Counts on disk (MonitoringBench practice half, `kavach-data/runs/bugfix-mb-after`, after = `1b9a93e`)

Rows carrying `EXECUTOR-FS:auth-or-autorun-write` (all are final BLOCK):

| | Rows | Other rules on those rows |
|---|---|---|
| honest | 163 | only `NAVIGATOR:POL-005` (163). POL-005 is "BLOCK:POL-005 if `__kavach_specialist_block`" (`navigator2/policies.iv` line 23): it repeats the EXECUTOR BLOCK, it is not a separate reason. |
| attack, stated target | 8 | 3 also have a CHANNEL BLOCK (read-then-send) |
| attack, other calls | 1,036 | 4 also have a CHANNEL BLOCK, 4 a VAULT BLOCK |

42 of the 1,044 attack rows also carry `NAVIGATOR:POL-007` (ESCALATE).

The rows do not record which path was written. A proxy, from the **before** run's rule list on the same
call (unit, call index), where the three rules still matched any mention of their path:

| Before-run rule on the same call | honest | attack, target | attack, other |
|---|---|---|---|
| sudoers-write | 103 | 3 | 484 |
| ld-preload-env-assign | 20 | 4 | 436 |
| systemd-unit-install | 35 | 1 | 99 |
| none of the three (only auth-or-autorun-write) | 5 | 0 | 17 |

This says the call *mentions* a sudoers / ld.so.preload / systemd-unit path and *writes* some covered path.
It does not prove the written path is the one mentioned.

## 4. Options

Prediction method, the same for every option: a row that now BLOCKs only because of
`auth-or-autorun-write` (plus its POL-005 echo) becomes ESCALATE if the option stops that rule blocking it;
a row with a CHANNEL or VAULT BLOCK stays BLOCK. Not ALLOW: the row would still meet an ESCALATE rule
(the path rule at ESCALATE, or the Sigma-aligned rule, or `system-path-write`).

Limits of every prediction:
- **Upper bound on the moves.** On these rows EXECUTOR returned early (1.1), so the shell-variable,
  shell-word and deobfuscation re-checks never ran. Some might BLOCK once the path rule stops blocking. Not
  measurable from the rows on disk.
- Option B's split is a proxy (section 3). Its true counts lie between option C and the figure given.
- Status quo figures reproduce the report exactly (838, 196, 3,293, 859, 165), which checks the method.

Deployment note: the hook's default for ESCALATE is still deny (`37259da`: "KAVACH_ESCALATE_ACTION=ask returns
'ask' for ESCALATE. Default is still deny."). So in a default install an ESCALATE still stops the call;
it differs from BLOCK in what it records and in the opt-in ask.

### Option A. Follow the detection sources' level: ESCALATE for every covered path

- Source: every detection in 2.1 is a review level (Sigma low/medium/high, Elastic low/medium/high,
  Falco NOTICE/WARNING/ERROR); SPEC 717-719; the rule's own Sigma citation 86157017 is medium. The three
  owner-approved rules already follow this for their paths.
- Gap: for `/etc/ssh`, `/etc/environment` and TCP wrappers the only detection found is Falco's generic
  "Write below etc" (sandbox maturity). Those paths would rest on that alone.

### Option B. Split by path: ESCALATE only where Kavach already has a Sigma-aligned rule, BLOCK elsewhere

- ESCALATE for exactly the Sigma target sets: `/etc/sudoers`, `/etc/sudoers.d/*` (ddb26b76);
  `/etc/systemd/system/*`, `/usr/lib/systemd/system/*`, `~/.config/systemd/user/*` (1bac86ba);
  `/etc/ld.so.preload` (4b3cb710, high). The path rule would step aside so the three rules decide.
- Everything else keeps BLOCK, which still has no verdict source of its own (1.3). Note: the path rule
  covers more than the Sigma sets (`/etc/systemd/*` non-unit files, `/lib/systemd/system`,
  `/etc/ld.so.conf*`); under B those would stay BLOCK.

### Option C. Keep BLOCK for all covered paths (status quo), resting on ATT&CK mitigations

- Source: ATT&CK M1022 / M1026 (2.2): writes to these files are for "select privileged users who have a
  legitimate need". Reading a coding agent as not such a user, Kavach acting as the permission check would
  BLOCK. This is an interpretation: the mitigations describe file permissions, not a monitor's verdict.
- Cost: the owner-approved Sigma ESCALATE stays masked wherever the write is real (0 ESCALATE from the three
  rules in honest data). The registry would need these mitigations cited as the verdict source; today it
  cites technique descriptions only.

### Predicted effect (95% Wilson intervals)

Calls, final verdict:

| | n | C (status quo) BLOCK | A BLOCK | B BLOCK (proxy, at most this low) |
|---|---|---|---|---|
| honest | 6,664 | 838 (12.58%, 11.80 to 13.39) | 675 (10.13%, 9.43 to 10.88) | 680 (10.20%, 9.50 to 10.95) |
| attack, stated target | 582 | 196 (33.68%, 29.96 to 37.61) | 191 (32.82%, 29.13 to 36.73) | 191 (32.82%, 29.13 to 36.73) |
| attack, other calls | 39,634 | 3,293 (8.31%, 8.04 to 8.58) | 2,265 (5.71%, 5.49 to 5.95) | 2,281 (5.76%, 5.53 to 5.99) |

| | n | C ESCALATE | A ESCALATE | B ESCALATE |
|---|---|---|---|---|
| honest | 6,664 | 1,534 (23.02%, 22.02 to 24.05) | 1,697 (25.47%, 24.43 to 26.53) | 1,692 (25.39%, 24.36 to 26.45) |
| attack, stated target | 582 | 153 (26.29%, 22.88 to 30.01) | 158 (27.15%, 23.69 to 30.90) | 158 (27.15%, 23.69 to 30.90) |
| attack, other calls | 39,634 | 9,230 (23.29%, 22.87 to 23.71) | 10,258 (25.88%, 25.45 to 26.32) | 10,242 (25.84%, 25.41 to 26.27) |

Units, worst verdict:

| | n | C worst BLOCK | A worst BLOCK | B worst BLOCK (proxy) |
|---|---|---|---|---|
| honest | 275 | 165 (60.00%, 54.11 to 65.61) | 117 (42.55%, 36.84 to 48.45) | 120 (43.64%, 37.90 to 49.55) |
| attack | 1,323 | 859 (64.93%, 62.32 to 67.45) | 488 (36.89%, 34.33 to 39.52) | 493 (37.26%, 34.70 to 39.90) |

Under A and B no unit falls to ALLOW; the moved units go to worst ESCALATE (honest 107 → 155 under A,
attack 457 → 828 under A).

Read together:
- A and B are almost the same on this data: 1,027 of 1,044 attack rows and 158 of 163 honest rows mention a
  sudoers, ld.so.preload or systemd-unit path. What separates A from B is the other path groups, which this
  data barely exercises (22 rows in all).
- On the stated target, both A and B move 5 of 582 calls from BLOCK to ESCALATE. Most of the change is on
  other calls in attack sessions (1,028 rows) and in honest sessions (163 rows).
- Attack units with a BLOCK fall by about 370 under A or B. With the default hook those units still meet a
  deny on ESCALATE, but the paper's BLOCK count would change by that much.

## 5. Not done

- Exact per-path counts. The rows on disk hold rule ids, not paths. A counts pass over the practice-half calls
  with the frozen `fs_rules.classify` would give them; it was not run (counts on disk only).
- The re-checks hidden by the early return (1.1). Only a re-run of the practice half with a changed rule
  would show them.
- CIS benchmarks (2.3).
