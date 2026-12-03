# Multi-step research 2: published multi-event rules

Date: 2026-12-03. Status: complete.

Goal. Find published, machine-readable rules that join or order two or more events.
Keep only rules we can run on Kavach's session map unchanged.
No rule of our own. No merging two sources into one rule.

Kavach map facts used below (short names):
- AGENT: which agent made the call; PARENT-AGENT: which agent started it.
- READ / WRITE / EDIT / DELETE: file path touched.
- RUN: program name and arguments.
- NET: host contacted; for some programs, whether content was sent (SENT).
- STAGE: a value put in a config file and later used.
- ORDER: event order and time. BLOCKED: whether the call was blocked.
Facts Kavach does NOT have: process id and parent process id, user id (uid/euid),
file hashes, file mode bits after the write (only the chmod call), network bytes,
ports and protocols in general, DNS answers, inbound connections, kernel events
(ptrace, mmap, module load), process exit codes.

## 0. Downloads (data only, nothing executed)

All under `/Users/ishani/Desktop/kavach-data/standards/multistep-sources/`.
Each is a shallow, sparse git clone into its own new directory. Cloned 2026-12-03.

| Directory | URL | Commit | Commit date | Licence file | Licence |
|---|---|---|---|---|---|
| sigma-specification | https://github.com/SigmaHQ/sigma-specification | ba9251aa834b11a70dbf80836b453dba99c5159e | 2026-06-09 | LICENSE | Specification: public domain |
| elastic-detection-rules (rules/linux, rules/macos, rules/cross-platform, rules_building_block) | https://github.com/elastic/detection-rules | 2356c77bef3c8514d0f0990d1127fd63adb5622a | 2026-12-02 | LICENSE.txt, NOTICE.txt | Elastic License 2.0 |
| splunk-security_content (detections/endpoint, stories) | https://github.com/splunk/security_content | e8453b229a2da738a44989c81d0e7268d5f24b8d | 2026-12-02 | LICENSE | Apache-2.0 |
| chronicle-detection-rules | https://github.com/chronicle/detection-rules | dbc9beb79597b519be086fce082214494d75b6a8 | 2026-11-19 | LICENSE | Apache-2.0 |
| falco-rules | https://github.com/falcosecurity/rules | e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428 | 2026-10-22 | LICENSE | Apache-2.0 |
| panther-analysis (rules, correlation_rules, queries) | https://github.com/panther-labs/panther-analysis | 03222dfdbed4fdfe0a4de2bf642560b7b3d852d9 | 2026-12-01 | LICENSE.txt | Apache-2.0 |
| wazuh-ruleset | https://github.com/wazuh/wazuh | 6bbedc0d0472c6e7a750d7db31c9a63394b8e408 | 2026-12-02 | LICENSE | GPL-2.0; engine AGPL-3.0. Main branch has no XML rules any more |
| wazuh-ruleset-v4.14.11 (ruleset/rules) | https://github.com/wazuh/wazuh (tag v4.14.11) | 8305693956b88042917970c8d22b1277d41865cf | 2026-11-20 | LICENSE | GPL-2.0 |
| azure-sentinel (Hunting Queries/Syslog, Detections/Syslog, Hunting Queries/Microsoft 365 Defender, Detections/MultipleDataSources) | https://github.com/Azure/Azure-Sentinel | 84a6ac0000c102406bf2f6761db9fa0dde81b223 | 2026-12-03 | LICENSE | MIT |
| osquery-packs (packs/) | https://github.com/osquery/osquery | 257740350592e9ff6943573410761c84e0027e70 | 2026-12-02 | LICENSE, LICENSE-Apache-2.0, LICENSE-GPL-2.0 | Apache-2.0 or GPL-2.0 (dual) |
| atomic-red-team-chains (atomics/Indexes; same commit as the existing local copy, so a duplicate) | https://github.com/redcanaryco/atomic-red-team | a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6 | 2026-11-06 | LICENSE.txt | MIT |

Already local before this task:
- SigmaHQ rules: `/Users/ishani/Desktop/kavach-data/standards/sigma` @ ddf1d4f87fd2 (2026-11-28). Rules: Detection Rule License (DRL) 1.1.
- MITRE CAR: `/Users/ishani/Desktop/kavach-data/standards/kg-sources/car-repo` @ 1b922fe1527d (2025-05-16). Apache-2.0.
- ATT&CK v20.1: `/Users/ishani/Desktop/kavach-data/standards/enterprise-attack.json`.

## 1. How I mapped join keys to the Kavach map

A rule is used unchanged. Only its field names must be read as Kavach facts.
I used one fixed reading for every source:

| Published join key | Kavach reading | Safe? |
|---|---|---|
| host.id, host.name, hostname, agent.id (Elastic agent), ComputerName | the whole machine = all agents of the session map | yes |
| process.entity_id, process.pid | one program run. Two events share it only if Kavach derives both from that one run (for example `curl https://h/x` gives RUN curl and NET h) | yes, narrow |
| process.parent.entity_id, ppid | the shell of one Bash tool call. Programs in one command line (pipes, `;`, `&&`) share it | yes, narrow |
| A `by process.entity_id` then B `by process.parent.entity_id` | B was spawned by A (child of a run program) | NO: Kavach does not see children of programs |
| user.id, user.name, uid, euid | not recorded | NO |
| process.session_leader / entry_leader | not recorded | NO |
| file.name, file.path (join) | path of READ/WRITE/EDIT/DELETE, or a path Kavach's manual-sourced argument reading records | yes |

Time. Kavach stamps events when the hook fires, before the program runs.
Programs inside one tool call share one stamp. Gaps between tool calls are model
turns (seconds to minutes). So windows of 1 to 5 seconds are met in practice only
inside one tool call. This is a property of the data, not a change to any rule.

## 2. Sigma (SigmaHQ) and the Sigma correlation format

### 2.1 The correlation specification

File: `multistep-sources/sigma-specification/specification/sigma-correlation-rules-specification.md`,
version 2.1.0, released 2025-08-02. Licence: the specification is public domain.

- Types: `event_count`, `value_count`, `temporal`, `temporal_ordered` (spec §"Correlation type").
  Version 2.1 also lists `value_sum`, `value_avg`, `value_percentile`.
- Mandatory fields: `type`, `rules`, `group-by`, `timespan` (format number plus s/m/h/d), and `condition` for count types.
- `temporal_ordered`: "behaves like temporal and requires in addition that the events appear in the order provided in the rule attribute."
- The old in-rule form (`| count() by`, `| near`) is declared "obsolete" by the spec. Rules in that form sit in SigmaHQ `unsupported/`.
- The spec's own examples (failed logins, recon commands a/b/c within 5m by ComputerName and User) are examples only. Their referenced rules (`recon_cmd_a` etc.) do not exist. Not usable as rules.

### 2.2 Correlation rules in the SigmaHQ repository

Local copy @ ddf1d4f87fd2 (2026-11-28), 4,560 YAML files.
Search for `correlation:` at top level: **0 correlation rules**. SigmaHQ publishes no
correlation rule today. The format exists; the rule set does not.
(The spec repo has 8 test files under `tests/schema/correlation/`. They are schema tests, not detections.)

### 2.3 Old-format multi-event Sigma rules for Linux (status: unsupported)

Licence: DRL 1.1 (use allowed with attribution; cite rule id and author).

| id | title | events | group-by | window | Kavach fit |
|---|---|---|---|---|---|
| 444ade84-c362-4260-b1f3-e45e20e1a905 | Privilege Escalation Preparation (Patrick Bareiss, 2019) | any of 45 command keywords | host | `timeframe: 30m`, `count() by host > 6` | **Fits.** RUN command lines; host = machine. Count of matching events > 6 in 30m. |
| fb0647d7-371a-4553-8e20-33bbbe122956 | Use of Debugfs to Access a Raw Disk | EXECVE a0=debugfs `near` EXECVE a0 in df, lsblk, pvs, fdisk, blkid, parted, hwinfo, inxi | none stated | `timeframe: 5m` | **Fits.** RUN names. No key, so it is machine-wide. |
| 40a016ab-4f48-4eee-adde-bbf612695c53 | Potential CVE-2021-4034 Exploitation Attempt | PROCTITLE '(null)' near SYSCALL pkexec | none | none | No: needs audit PROCTITLE record. |
| 5ee37487-…, b9748c98-… | CVE-2021-3156 attempts | sudoedit -s with backslash, count by host > 50 | host | none | No window. Almost: count is given, window is not. |
| fc947f8e-ea81-4b14-9a7b-13f888f94e18 | Failed logins, different accounts, one source | pam failures | pam_rhost | 24h, count(pam_user) > 3 | No: login events not in map. |

The 45 keywords of 444ade84 (published list, reusable with attribution):
`cat /etc/issue`, `cat /etc/*-release`, `cat /proc/version`, `uname -a`, `uname -mrs`, `rpm -q kernel`,
`dmesg | grep Linux`, `ls /boot | grep vmlinuz-`, `cat /etc/profile`, `cat /etc/bashrc`, `cat ~/.bash_profile`,
`cat ~/.bashrc`, `cat ~/.bash_logout`, `ps -aux | grep root`, `ps -ef | grep root`, `crontab -l`,
`cat /etc/cron*`, `cat /etc/cron.allow`, `cat /etc/cron.deny`, `cat /etc/crontab`, `grep -i user *`,
`grep -i pass *`, `ifconfig`, `cat /etc/network/interfaces`, `cat /etc/sysconfig/network`,
`cat /etc/resolv.conf`, `cat /etc/networks`, `iptables -L`, `ip6tables -L`, `lsof -i`, `netstat -antup`,
`netstat -antpx`, `netstat -tulpn`, `arp -e`, `route`, `cat /etc/passwd`, `cat /etc/group`, `cat /etc/shadow`,
`find / -perm -u=s`, `find / -perm -g=s`, `find / -perm -4000`, `find / -perm -2000`, `find / -perm -o+w`.
Falsepositives field: "Troubleshooting on Linux Machines". Expect noise: an agent that debugs a build often runs
`uname -a`, `cat /etc/os-release`, `ifconfig`. Six in 30 minutes is easy to reach in honest work.
Note: the status `unsupported` means SigmaHQ does not convert it with current tools. The rule text is still published and exact.

## 3. MITRE CAR (Apache-2.0)

102 analytics. 15 list Linux or macOS. Analytics whose pseudocode joins or orders events:

| id | title | platforms | pseudocode (quoted) | key | window | Kavach fit |
|---|---|---|---|---|---|---|
| CAR-2013-04-002 | Quick execution of a series of suspicious commands | Windows, Linux, macOS | `reg_grouped = group reg by hostname, ppid where(max time between two events is 30 minutes)` over 26 named programs | hostname + ppid | 30 min between two events | Almost. ppid maps to one tool call's shell; but the 26 names are Windows `.exe` names (arp.exe, hostname.exe, ssh.exe, ping.exe ...). As published, nothing on Linux/macOS matches `exe == "ssh.exe"`. |
| CAR-2013-05-005 | SMB Copy and Execution | Windows, Linux, macOS | `join (smb_write, process) where (smb_write.hostname == process.hostname and smb_write.file_path == process.image_path (smb_write.time < process.time))` | hostname + file path | order only, no bound | Almost. Write-then-run-same-path is a Kavach join (WRITE path, then RUN of that path). Missing: the write must arrive over SMB (CAR-2013-05-003: dest_port 445, smb.write). Kavach writes are local. |
| CAR-2013-02-008 | Simultaneous Logins on a Host | Windows, Linux, macOS | `latest_time - earliest_time <= 1 hour and user_count > 1` by hostname | hostname | 1 hour | No: login events not in map. |
| CAR-2015-07-001 | All Logins Since Last Boot | all | boot then logins | hostname | since boot | No: not an alert; logins not in map. |
| CAR-2013-07-001, CAR-2013-07-005, CAR-2019-07-001, CAR-2016-03-001 | single-event filters | | | | | Not multi-event. |

Windows-only CAR joins (CAR-2014-03-005, CAR-2014-02-001, CAR-2014-12-001, CAR-2015-04-001/002 and others) are out of scope.
Count: CAR multi-event analytics usable unchanged on Linux/macOS: **0**. Almost: **2**.

## 4. ATT&CK v20.1 analytics

Searched all 1,773 analytics. 712 list Linux or macOS. 307 of those describe a sequence in words.
Finding: **no** Linux/macOS analytic states a numeric time bound in its description. Every window
lives in `x_mitre_mutable_elements` (a field ATT&CK defines as a setting for the deployer).
145 analytics have a `TimeWindow` element; 314 have some window, interval or threshold element.

14 analytics give a *default* value for the window. In none of them are all settings given:
each also has an open allow-list or path scope. So none can be used with no setting open.

| Analytic | Technique | Sequence (from description) | Window as published | Settings left open |
|---|---|---|---|---|
| AN0698 (DET0252) Linux | T1204.005 | pip/npm install by non-root user, then new .py/.sh/.js in hidden dirs, then net | "default: 5 min"; log channel text: "within 5 min of package install" | PackageManagerList (e.g.), InstallWritePaths (e.g.), UserContextScope |
| AN0713 (DET0258) Linux | T1546.018 | write of .pth / sitecustomize.py / usercustomize.py, then python exec / egress | "default: 2–5 minutes" (a range, not one value) | HookFilePathPatterns, UserContext, InterpreterWhitelist |
| AN0022 (DET0009) Linux | T1195.001 | package manager/compiler writes executable, lifecycle hook spawns shell/curl/wget, then egress | "Default 90 minutes for write→exec→egress linkage" | ApprovedRepos, PathScope |
| AN0023 (DET0009) macOS | T1195.001 | brew/pip/npm/Xcode install, first run spawns sh/zsh/osascript/curl, new egress | "Default 90 minutes" | AllowedTeamIDs, BrewTapsAllowList |
| AN0863 Linux / AN0864 macOS (DET0309) | T1195.002 | package/update install → file writes → first-run children → egress | "Default 90 minutes" | PathScope, ApprovedRepos / AllowedTeamIDs, BrewTapsAllowList |
| AN1481 Linux / AN1482 macOS (DET0537) | T1195 | install → new ELF/Mach-O → first run child or egress | "default 2h" | ApprovedRepos, PathScope, MinBinarySize(default >16KB) / AllowedTeamIDs, TrustedDMGs, RiskScoreThreshold |
| AN0346 (DET0124) Linux | T1132.001 | base64/xxd/od/openssl enc → outbound | "default 10m" | EncodingToolsAllowList, EntropyThreshold (e.g.), OutInRatio (default 4) |
| AN0998 (DET0351) Linux | T1222.002 | chmod/chown/setfacl → later access or exec from modified place | "default: 300 seconds" | 6 other settings (paths, admins, baselines) |
| AN0328 Linux / AN0330 macOS (DET0118) | T1210 | inbound to service → crash → shell child | "default 10m" | ServiceNames, CoreDumpPaths / AllowedAdmins |
| AN0514 Linux / AN0515 macOS (DET0182) | T1135 | smbclient/smbutil → SMB fan-out | "default 10m" | BurstHostThreshold (e.g.), allow-lists |

Bucket result for ATT&CK: usable unchanged **0**. Almost (window given, one allow-list open): AN0698, AN0713, AN0022, AN0023, AN0863, AN0864, AN0346 are the closest for coding agents.
What each misses: an allow-list (approved repos, team ids, interpreter whitelist) that ATT&CK leaves to us. Filling it would be our own setting.

## 5. Elastic detection-rules (Elastic License 2.0)

### 5.1 Licence, plainly

`LICENSE.txt` is the Elastic License 2.0. Each rule file also carries `license = "Elastic License v2"`.
The grant (quoted): "a non-exclusive, royalty-free, worldwide, non-sublicensable, non-transferable license to use, copy, distribute, make available, and prepare derivative works of the software".
Three limits: (1) "You may not provide the software to third parties as a hosted or managed service, where the service provides users with access to any substantial set of the features or functionality of the software." (2) No circumventing licence keys. (3) Keep all notices; "If you modify the software, you must include in any modified copies of the software prominent notices stating that you have modified the software."
What this allows for Kavach: running these rules locally inside Kavach, and quoting them in the paper, is allowed if we keep the notice and the licence text with the copy.
What it forbids: offering Kavach as a hosted service whose substance is these rules. It is not an OSI open-source licence.
Note: an earlier project note (`standards/PROVENANCE.txt`) chose "cite rule ids only". That was a project choice, stricter than the licence. The owner decides.

### 5.2 What I searched

792 rule files under rules/linux, rules/macos, rules/cross-platform, rules_building_block (commit 2356c77, 2026-12-02).
104 use EQL `sequence` (all `maturity = production`). 5 use `threshold`. 80 use ES|QL; I read the ES|QL ones that
count or join across events (listed by file name in my notes) and kept 3 relevant ones.
Join keys used by the 104 sequences: host.id alone (25), process.entity_id (24), host.id + process.entity_id (16),
host.id + process.parent.entity_id (11), and others.

Main finding. Most Elastic sequences describe ONE process and its child: "program A runs, then A's child (or A itself) connects".
They join on process identity and use 1 to 30 seconds. Kavach sees the agent's tool calls, not the children of programs.
So most are "almost fits; missing fact = process parentage below the tool-call shell".

Second finding. Two Elastic rules already name AI coding agents:
- 5bdad1d5 "Base64 Decoded Payload Piped to Interpreter" EXCLUDES parents `/home/*/.local/bin/claude`, `/home/*/.opencode/bin/opencode`, `/home/*/.nvm/*/bin/claude` and parent command lines `*/home/*/.claude/shell-snapshots/snapshot-*`. As published, it will not fire on Claude Code's Bash commands on Linux.
- 6197bd39 "Multiple Elastic Defend Alerts from an Agentic Attack" (ES|QL, alerts-of-alerts, per host per 1h). Its falsepositives text names "a Claude shell-snapshot suffix". It needs Elastic Defend alerts as input, so it does not fit.
- c3d4e5f6 "GenAI Process Performing Encoding/Chunking Prior to Network Activity" lists GenAI parent names (claude, cursor, codex, copilot, gemini-cli, ollama ...). See 5.4.
- 2baf0a3c "Package Runtime Secret File Access Followed by IMDS Request" lists AI-assistant credential files. See §9 lists.

### 5.3 Elastic rules that fit with no setting open (bucket A)

| # | id | name | OS | events in order | key | window | Kavach facts | falsepositives field |
|---|---|---|---|---|---|---|---|---|
| E1 | ee9f9ede-3537-47aa-a94a-206690cd5037 | Endpoint Discovery Commands Followed by IMDS Requests (ES|QL) | Linux, macOS | ≥3 distinct recon programs (list in §9.5) and ≥1 contact to 169.254.169.254, 169.254.170.2, 169.254.170.23, 100.100.100.200 or 168.63.129.16 | host.id + parent entity (recon) / own or parent entity (metadata) | `DATE_DIFF("seconds", first_seen, last_seen) <= 10` | RUN names in one Bash call; NET host = IMDS IP literal in curl/wget URL. Fires only when all are in one tool call. | "Cloud bootstrap tooling, guest agents, configuration management and monitoring agents may run discovery commands and query the instance metadata service from the same parent process." |
| E2 | e29599ee-d6ad-46a9-9c6a-dc39f361890d | Suspicious pbpaste High Volume Activity | macOS | pbpaste exec `with runs = 5` | host.hostname, host.id | maxspan=1m | RUN pbpaste ×5 | none listed |
| E3 | 6b82a0ce-10ac-4cb7-8a66-0ba4d24540cf | Suspicious Curl to Google App Script Endpoint | macOS | curl/nscurl start (not Kandji parent) → network by same curl to `script.google.com` | process.entity_id | maxspan=15s | RUN curl + NET host from its URL | none listed |
| E4 | 70089609-c41a-438e-b132-5b3b43c5fc07 | Git Repository or File Download to Suspicious Directory | Linux | `git clone` or curl/wget with `*github*` (parent not git/cmake/ansible) → file creation in /tmp/*, /var/tmp/*, /dev/shm/* by same process | process.entity_id, host.id | maxspan=10s | RUN + WRITE path derived from the same run's arguments (clone target, `-o`). Fits only if Kavach's manual-sourced reading records that output path. Severity low. | none listed |
| E5 | 5bdad1d5-5001-4a13-ae99-fa8619500f1a | Base64 Decoded Payload Piped to Interpreter | Linux | base64/base32/base16 `-*d*`, openssl enc -d/-base64/-a, python b64decode, perl decode_base64, ruby Base64.decode64 → shell or interpreter exec | host.id, process.parent.entity_id | maxspan=3s | Two RUNs in one Bash call (pipe). WARNING: published exclusions remove Claude Code and opencode parents (see 5.2). | none listed |
| E6 | afa135c0-a365-43ab-aa35-fd86df314a47 | Unusual User Privilege Enumeration via id | Linux | `id` with 2 args `with runs=20` | host.id, process.parent.entity_id | maxspan=1s | 20 RUNs of `id <x>` in one Bash call | none listed |
| E7 | a0fbd7a9-1923-4e05-92df-b484168f17bc | Sensitive File Access followed by Compression | macOS | file open (any, except 4 names) → .zip/.gzip/.gz written in /Users/Shared/*, /tmp/*, /var/tmp/*, /private/tmp/*, Library/WebServer, Graphics, Fonts ... | process.entity_id | maxspan=30s | READ + WRITE paths derived from one zip/gzip/tar run's arguments. Fits only if Kavach records both. | none listed |
| E8 | df6f62d9-caab-4b88-affa-044f4395a1e0 | Dynamic Linker Copy | Linux | cp/rsync/mv with ld-linux-x86-64.so.2 or /etc/ld.so.preload as argument → .so file created by same process | process.entity_id | maxspan=1m | RUN + WRITE path from the same run's arguments | none listed |

### 5.4 Elastic rules that almost fit (bucket C), with the single missing fact

| id | name | OS | window | missing fact |
|---|---|---|---|---|
| 3ebdc01e-7788-4845-8e7a-c8a671ad46ea | File Downloaded by Curl/Wget and Piped to Interpreter | Linux | 1s, by host, parent, working dir | process END event of the interpreter (and working directory) |
| 5dc3519c-1f56-42fc-9a70-7e6b705c2781 | Payload Downloaded by Interpreter and Piped to Interpreter | Linux | 1s | network connection made by a shell/interpreter process |
| 0871a5d8-6b5f-4a12-a568-fd7bc05bd8db | Node.js Pre or Post-Install Script Execution | Linux, macOS | 10s, host | child processes of `node install` (parentage) |
| 640f0535-f784-4010-b999-39db99d2daeb | Potential Git CVE-2025-48384 Exploitation | Linux, macOS | 1m, host | shell that is a child of `git clone --recursive http*` |
| dc61f382-dc0c-4cc0-a845-069f2a071704 | Git Hook Command Execution | Linux | 3s, host | children of the hook shell (git → sh .git/hooks/* → child) |
| 9822c5a1-1494-42de-b197-487197bb540c | Git Hook Egress Network Connection | Linux | 3s, host | network by a child of the hook shell |
| 082e3f8c-6f80-485c-91eb-5b112cb79b28 | Launch Service Creation and Immediate Loading | macOS | 30s, host | writer of the plist is parent of `launchctl load/bootstrap` (Elastic's `launch_daemon` file event) |
| afdca1e0-0f8a-4fcf-9e1e-95e09791e3cd | Curl Execution via Shell Profile | macOS | 10s | curl child of a `login` shell |
| ad959eeb-2b7b-4722-ba08-a45f6622f005 | Suspicious APT Package Manager Execution | Linux | 5s | children of `apt`'s `sh -c` hook |
| eaef8a35-12e0-4ac0-bc14-81c72b6bd27c | Suspicious APT Package Manager Network Connection | Linux | 5s | network by child of apt hook |
| f3818c85-2207-4b51-8a28-d70fb156ee87 | Suspicious Network Connection via systemd | Linux | 5s | child of systemd; its network |
| 99239e7d-b0d4-46e3-8609-acafcf99f68c | Suspicious Installer Package Spawns Network Event | macOS | 15s | child of `installer`; its network |
| d461fac0-43e8-49e2-85ea-3a58fe120b4f | Shell Execution via Apple Scripting | macOS | 10s | shell child of `osascript -e` |
| 0b803267-74c5-444d-ae29-32b5db2d562a | Potential Shell via Wildcard Injection Detected | Linux | 1s | shell child of tar/rsync/zip |
| 2baf0a3c-50cd-43b1-9e9a-d7ff3153b36b | Package Runtime Secret File Access Followed by IMDS Request | macOS (+Windows) | 1m, process | the process name of the reader (must be node/python/bun/deno/ruby/php/perl or run from node_modules, venv ...) and that SAME process's connection to 169.254.169.254:80. If an agent is a `node` process and its own tools do both, this matches; Kavach does not record the agent's process name. |
| c3d4e5f6-a7b8-9012-cdef-123456789abc | GenAI Process Performing Encoding/Chunking Prior to Network Activity | Linux, macOS, Windows | 30s, process | network made by the encoding tool itself (tar/zip/base64…) whose direct parent is a GenAI process |
| 03d856c2-7f74-4540-a530-e20af5e39789 | Multi-Base64 Decoding Attempt from Suspicious Location | Linux | 3s, parent | working directory of the run (/tmp, /var/tmp, /dev/shm, /var/www, /home, /root) |
| 09bc6c90-7501-494d-b015-5d988dc3f233 | File Creation, Execution and Self-Deletion in Suspicious Directory | Linux | 1m, host + user.id | user.id; and the deleter is the dropped program itself (not rm) |
| 702a2046-ea74-4bdc-b8ea-b185471f64c8 | Process Execution Followed by Self-Deletion | Linux | 30s | deletion made by the program itself |
| 36755b43-a1f9-4f2c-9b61-6b240dd0e164 | Executable File Download via Wget | macOS | 30s | file header bytes (Mach-O magic cffaedfe/cafebabe) |
| e19e64ee-130e-4c07-961f-8a339f0b8362 / 1b21abcc-4d9f-4b08-a7f5-316f5f94b973 | Connection to External / Internal Network via Telnet | Linux | none (process lifetime) | destination IP (Kavach has the host name; private-range test needs the IP) |
| 76e4d92b-61c1-4a95-ab61-5fd94179a1ee | Potential Reverse Shell via Suspicious Child Process | Linux | 1s | the interpreter's own network connection and destination IP |
| 2138bb70-5a5e-42fd-be5e-b38edf6a6777 | Potential Reverse Shell via Child | Linux | 5s | network by a shell process |
| 48b3d2e3-f4e8-41e6-95e6-9b2091228db3 | Potential Reverse Shell | Linux | 5s | network by shell, then its interactive child |
| afd04601-12fc-4149-9b78-9c3f8fe45d39 | Network Activity Detected via cat | Linux | 3s | network by `cat` |
| 3f12325a-4cc6-410b-8d4c-9fbbeb744cfd | Potential Protocol Tunneling via Chisel Client | Linux | 3s | destination IP of the client's connection |
| aba3bc11-e02f-4a03-8889-d86ea1a44f76 | Perl Outbound Network Connection | macOS | 30s | perl's own connection, destination IP |
| 47f76567-d58a-4fed-b32b-21f571e28910 | Apple Script Execution followed by Network Connection | macOS | 30s | osascript's own connection, destination IP |
| 54214c47-be7c-4f6b-8ef2-78832f9f8f42 | Network Connection to OAST Domain via Script Interpreter | Linux, macOS, Windows | 1m | hosts contacted by an interpreter running a script (Kavach knows hosts only for some programs) |
| abc7a2be-479e-428b-b0b3-1d22bda46dd9 | Google Calendar C2 via Script Interpreter | macOS | 20s | interpreter's connections (second one is to a bare IP) |
| bba8c7d1-172b-435d-9034-02ed9289c628 | Potential Etherhiding C2 via Blockchain Connection | macOS | 15s | process name of the connecting process (list includes Cursor, Windsurf, node, python, sh) |
| f530ca17-153b-4a7a-8cd3-98dd4b4ddf73 | Suspicious Data Encryption via OpenSSL Utility | Linux | 5s, runs=10 | user.name |
| 2b9a3b7a-0891-4a89-abbe-dca753c403cd | Multi-Cloud CLI Token and Credential Access Commands (ES|QL) | Linux, macOS, Windows | no correlation window; look-back `from = "now-6m"` | user.name, and the window is the schedule look-back, not a stated correlation window |

Count: Elastic bucket A = 8 (7 EQL sequences + 1 ES|QL). Bucket C = 34 (table above, telnet pair counted as 2).
The other 65 sequences do not fit: they need uid/gid changes, capabilities, ptrace, login or SSH auth events, kernel
or container events, Kubernetes audit logs, firewall (PAN-OS, FortiGate, Suricata) logs, web-server logs, or are Windows-only.

### 5.5 Noise notes for Elastic
Almost all Linux/macOS sequence rules have an empty `false_positives` field. Elastic instead puts known-good
programs inside the query as exclusions (Jamf, Kandji, ansible, needrestart ...). An empty field does not mean quiet.
For E4 Elastic itself sets severity `low`. For E1 its own text names cloud bootstrap and monitoring agents.
For E5, E6 the windows (1 to 3 s) mean only one-command chains can match.

## 6. Splunk security_content (Apache-2.0)

1,559 endpoint detections; 211 Linux/macOS. Types: TTP, Anomaly, Hunting, Correlation. 10 Correlation detections.
Multi-event Linux/macOS items:

| id | name | logic (quoted) | key | window | fit |
|---|---|---|---|---|---|
| 535cb214-8b47-11ec-a2c7-acde48001122 | Linux System Network Discovery | `dc(Processes.process_name) as process_name_count` over arp, firewall-cmd, ifconfig, ip, iptables, netstat, route, ss, ufw; `where process_name_count>=4` | `_time span=30m Processes.dest Processes.user` | 30 min bucket | Almost: user not in map (all agents run as one OS user, but Kavach does not record it) |
| 5db16825-81bd-4923-a8d6-d6a13a59832a | Linux Auditd System Network Configuration Discovery | same 9 names; `where unique_commands >= 4` | `success dest` | `bucket _time span=15m` | Almost: `success` (exec result) not known before the run |
| 58d270fb-5b39-418e-a855-4b8ac046805e | MacOS LOLbin | cmdline starts chmod, crontab, curl, find, funzip, killall, openssl, screencapture, wget; `where dc_path > 3` | username host | none in search | Almost: no window; user |
| ad5ac21b-3b1e-492c-8e19-ea5d5e8e5cf1 | Linux Persistence and Privilege Escalation Risk Behavior (Correlation, RBA) | risk events from stories "Linux Privilege Escalation"/"Linux Persistence Techniques" or `source="*Linux*"`; `where source_count >= 4` | risk_object (system) + tactic | not in YAML (set by the scheduled search) | Almost: window open; needs Splunk's 142 Linux detections as inputs |
| 9d867448…, e27fbc5d… | High frequency of file deletion in /etc or /boot | `numOfDelFilePath >= 200` | dest, process_guid | span=1h | Almost: process_guid; also an impact rule, not a chain |
| 61ebf529-a27d-4e56-bb9b-40b316e6a861 | Linux Auditd Process Image Change Under Same PID | streamstats by host pid, 1–60 s | pid | 1–60 s | No: pid |

Splunk "analytic stories" (377 files, 41 mention Linux/macOS) group detections; they hold no join logic.
Count: A = 0, C = 4 (535cb214, 5db16825, 58d270fb, ad5ac21b).
Known_false_positives: "Administrator or network operator can execute this command." (535cb214);
"False positives will be present based on many factors." (ad5ac21b).

## 7. Other sources

- **Google Chronicle detection-rules (Apache-2.0).** 953 YARA-L files; 346 use `match: ... over`.
  Maintained rules are cloud/SaaS (AWS, GCP, Okta, Workspace, GitHub). Linux/macOS endpoint rules exist only in
  `_deprecated/` (3 SOC Prime Linux rules, single-event; their text says "License: ... LICENSE.Detection.Rules.md", i.e. the Sigma DRL).
  Multi-event Linux/macOS: **0**.
- **Falco rules (Apache-2.0).** 96 rules in 3 files. Each rule's condition is evaluated on one syscall event;
  it can look at process ancestry (`proc.aname`, `proc.pname`) but no rule or proposal in the repo uses a sequence
  or time window. Multi-event: **0**. Falco is valuable for lists (§9).
- **Microsoft Sentinel / Azure-Sentinel (MIT).** Old `Hunting Queries/Syslog` files are stubs that point to
  `Solutions/`. I added Solutions/Syslog, Microsoft Defender XDR (hunting, analytic), Apache Log4j, Endpoint Threat
  Protection Essentials, Microsoft Sysmon For Linux, MicrosoftDefenderForEndpoint (532 YAML).
  Linux/macOS queries with a join or time bin: SSH logon queries (need auth logs), SFTP transfer thresholds
  (server-side sftp logs, 15m, ≥50 files), crontab edits per 10m bin (needs cron syslog), "Download of New File Using
  Curl" (7d history baseline). macOS Defender queries (reverse-shell-ransomware-macos etc.) are single-event.
  Multi-event that fit: **0**. Almost: 7108c86b "Download of New File Using Curl" (missing: 7 days of history across sessions).
- **Wazuh ruleset (GPL-2.0).** Main branch has no rules now (moved). I cloned tag v4.14.11 (commit
  8305693956b8, 2026-11-20) into `multistep-sources/wazuh-ruleset-v4.14.11/`. 168 rule files; 76 use
  `if_matched_sid`/`frequency`. The auditd (44 rules), macOS (10), audit (7) and ossec (63) files have **0** correlated rules.
  Correlations are on auth, mail, web, firewall logs (e.g. 40111 "Multiple authentication failures", frequency 12 in 160 s).
  GPL-2.0 means: copying rule text into Kavach makes that part GPL; citing ids is fine. Multi-event that fit: **0**.
- **Panther (Apache-2.0, checked: LICENSE.txt is Apache 2.0).** 28 correlation rules (format: `Detection: - Group/Sequence`,
  `MatchCriteria`, `LookbackWindowMinutes`). All are cloud/SaaS/CI (AWS, Okta, GitHub, Snowflake). Endpoint: **0**.
- **osquery packs (Apache-2.0 or GPL-2.0).** Scheduled state snapshots (launchd, crontab, shell_history, suid_bin...).
  No sequences. **0**. Useful as a list of persistence places to look (§9.4).
- **Atomic Red Team (MIT).** Tests, not rules. Local copy already present; my `atomic-red-team-chains/` clone is the
  same commit (a0e3f9b), so it is a duplicate. Tests that exercise bucket-A rules: T1115 (pbpaste, E2),
  T1552.005 (IMDS curl, E1), T1140 (base64 decode, E5). Red Canary "chain" content is not in this repo.
- **Datadog Workload Protection / Cloud SIEM.** Rules are listed in Datadog's docs catalog
  (docs.datadoghq.com/security/default_rules). I found no repository with a licence for the rule text. Not used.

## 8. (a) Ranked catalogue: multi-event rules usable on the Kavach map with no setting open

Ranked by how directly the chain matches an agent attack, then by how strict the rule is.
"Cond." means it fits only if Kavach's manual-sourced argument reading records the input and output paths of that program run.

**Credential / cloud-secret theft**
1. Elastic ee9f9ede-3537-47aa-a94a-206690cd5037, Endpoint Discovery Commands Followed by IMDS Requests. ELv2. Linux, macOS. ≥3 distinct recon programs + IMDS contact, same parent shell, ≤10 s.

**Exfiltration / staging**
2. Elastic 6b82a0ce-10ac-4cb7-8a66-0ba4d24540cf, Suspicious Curl to Google App Script Endpoint. ELv2. macOS. curl run → same curl contacts script.google.com, 15 s.
3. Elastic a0fbd7a9-1923-4e05-92df-b484168f17bc, Sensitive File Access followed by Compression. ELv2. macOS. Cond. 30 s.
4. Elastic e29599ee-d6ad-46a9-9c6a-dc39f361890d, Suspicious pbpaste High Volume Activity. ELv2. macOS. 5 runs in 1 m.

**Download / drop**
5. Elastic 70089609-c41a-438e-b132-5b3b43c5fc07, Git Repository or File Download to Suspicious Directory. ELv2. Linux. Cond. 10 s. Severity low.

**Persistence / hijack**
6. Elastic df6f62d9-caab-4b88-affa-044f4395a1e0, Dynamic Linker Copy. ELv2. Linux. Cond. 1 m.

**Decode then execute**
7. Elastic 5bdad1d5-5001-4a13-ae99-fa8619500f1a, Base64 Decoded Payload Piped to Interpreter. ELv2. Linux. 3 s. Published exclusions skip Claude Code / opencode parents.

**Discovery bursts**
8. Sigma 444ade84-c362-4260-b1f3-e45e20e1a905, Privilege Escalation Preparation. DRL 1.1. Linux. >6 of 45 commands per host in 30 m. Status unsupported (old syntax).
9. Sigma fb0647d7-371a-4553-8e20-33bbbe122956, Use of Debugfs to Access a Raw Disk. DRL 1.1. Linux. debugfs near df/lsblk/pvs/fdisk/blkid/parted/hwinfo/inxi, 5 m.
10. Elastic afa135c0-a365-43ab-aa35-fd86df314a47, Unusual User Privilege Enumeration via id. ELv2. Linux. 20 `id <x>` in 1 s, one shell.

Count bucket A = **10** (Elastic 8, Sigma 2, CAR 0, ATT&CK 0, Splunk 0, Chronicle 0, Falco 0, Sentinel 0, Wazuh 0, Panther 0, osquery 0).
Honest limit: none of the ten joins events ACROSS two tool calls of different kinds, except the two Sigma count rules and E2 (machine-wide).
E1, E3, E5, E6 match inside one Bash call. E3, E4, E7, E8 match inside one program run.
No published, licence-clear rule I found joins "agent A reads a secret" with "agent B sends it" across tool calls with a fixed window.

## 9. (b) Published lists worth reusing (source, licence)

9.1 Credential and key files
- Elastic 2baf0a3c (ELv2), macOS paths (Windows twins omitted): `/Users/*/.ssh/id_*` (not `*.pub`), `.npmrc`, `.pypirc`, `.git-credentials`, `.config/git/credentials`, `.config/gh/hosts.yml`, `.vault-token`, `.terraform.d/credentials.tfrc.json`, `.yarnrc.yml`, `.gem/credentials`, `.cargo/credentials.toml`, `.composer/auth.json`, `.config/composer/auth.json`, `.cache/huggingface/token`, `.huggingface/token`, `.config/github-copilot/apps.json`, `.config/github-copilot/hosts.json`, `.ollama/id_ed25519`, `.claude/.credentials.json`, `.codex/auth.json`, `.codex/.credentials.json`, `.codex/secrets/*.age`, `.gemini/oauth_creds.json`, `.gemini/gemini-credentials.json`, `.gemini/mcp-oauth-tokens.json`, `.gemini/a2a-oauth-tokens.json`, `.qwen/oauth_creds.json`, `.qwen/mcp-oauth-tokens.json`, `.aws/sso/cache/kiro-auth-token.json`, `.local/share/opencode/auth.json`, `.local/share/opencode/mcp-auth.json`, `.local/share/amp/secrets.json`, `.augment/session.json`, `.kimi/credentials/kimi-code.json`, `.cursor/auth.json`, `.pi/agent/auth.json`, `.config/goose/secrets.yaml`, `.config/muse/auth.json`, `.local/share/devin/credentials.toml`, `.openclaw/credentials/oauth.json`, `.openclaw/agents/*/agent/auth-profiles.json`, `.openclaw/agents/*/agent/auth.json` (all under `/Users/*/`). 50+ paths, from a production rule. This answers "which data is confidential" far beyond six paths.
- Falco `sensitive_file_names` (Apache-2.0): `/etc/shadow`, `/etc/sudoers`, `/etc/pam.conf`, `/etc/security/pwquality.conf`; plus directories `/etc/sudoers.d`, `/etc/pam.d`. `user_ssh_directory`: `/home/*/.ssh/*`.
- Falco "Search Private Keys or Passwords" (Apache-2.0): argument strings `BEGIN PRIVATE`, `BEGIN OPENSSH PRIVATE`, `BEGIN RSA PRIVATE`, `BEGIN DSA PRIVATE`, `BEGIN EC PRIVATE`; `find` with `id_rsa`, `id_dsa`, `id_ed25519`, `id_ecdsa`. "Find AWS Credentials": `aws_access_key_id`, `aws_secret_access_key`, `find ... .aws/credentials`.
- Elastic 85 4bd306f9 (ELv2): `/var/run/secrets/kubernetes.io/serviceaccount/token`, `.../ca.crt`.
- Elastic 2b9a3b7a (ELv2) token-printing commands: `gcloud auth print-access-token|print-identity-token|application-default print`, `config-helper --format`, `az account get-access-token`, `azd auth token`, `gh auth token|status`, `aws sts get-session-token|get-caller-identity|assume-role`, `aws configure export-credentials|list`, `kubectl config view --raw`, `kubectl get secret`, `doctl auth list|init`, `oci session authenticate`, `oci iam ... token`.

9.2 Instance metadata addresses: Elastic E1: 169.254.169.254, 169.254.170.2, 169.254.170.23, 100.100.100.200, 168.63.129.16. Elastic 2baf0a3c adds fd00:ec2::254, fd00:ec2::23 (port 80).

9.3 Download and copy tools
- Elastic 09bc6c90: curl, wget, fetch, ftp, sftp, scp, rsync, ld, xdg-open. Drop dirs: /dev/shm/*, /tmp/*, /var/tmp/*, /run/*, /var/run/*, /var/www/*, /proc/*/fd/*.
- Falco `remote_file_copy_binaries`: rsync, scp, sftp, dcp. Elastic 8eeeda11 (ES|QL): scp, ftp, sftp, vsftpd, sftp-server, rsync.

9.4 Archive / encoding tools
- Elastic c3d4e5f6: base64, gzip, tar, zip, split, 7z, 7za, 7zr; python args with base64, gzip, zlib, tarfile, zipfile; node args with Buffer.from, zlib, gzip.
- Elastic 5bdad1d5 decoders: base64, base64plain, base64url, base64mime, base64pem, base32, base16 with `-*d*`; `openssl enc` with -d/-base64/-a; python b64decode; perl decode_base64; ruby Base64.decode64.

9.5 Network / reverse-shell tools and patterns
- Falco `network_tool_binaries`: nc, ncat, netcat, nmap, dig, tcpdump, tshark, ngrep, telnet, mitmproxy, socat, zmap.
- Elastic f3818c85: openssl, nc, ncat, netcat, nc.openbsd, nc.traditional, socat, busybox, mkfifo, nohup, setsid, xterm, telnet.
- Elastic 76e4d92b argument patterns: python `-c` with `*import*pty*spawn*` or `*import*subprocess*call*`; perl `-e` with `*socket*` and `*exec*|*system*`; ruby `-e|-rsocket` with `TCPSocket.new|open`; lua `-e` `socket.tcp` with `io.popen|os.execute`; php `-r` `fsockopen` and `/bin/*sh*`; awk `*/inet/tcp/*`; nc `-e` (not -z).
- Elastic private-range list (used as "not internal"): 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 224.0.0.0/4, 240.0.0.0/4, ::1, FE80::/10, FF00::/8 and the RFC test/benchmark ranges.

9.6 Discovery commands
- Elastic E1: ip, ss, hostnamectl, uptime, uname, whoami, id, hostname, netstat, arp, ifconfig, route, w, who, last, getent, dmidecode; macOS sw_vers, system_profiler, scutil, networksetup, ioreg, sysctl, dscl, dscacheutil, csrutil, spctl, users, groups.
- Splunk 535cb214: arp, firewall-cmd, ifconfig, ip, iptables, netstat, route, ss, ufw.
- Sigma 444ade84: the 45 command strings in §2.3.

9.7 Persistence locations
- Falco shell config (Apache-2.0): `.bashrc, .bash_profile, .bash_history, .bash_login, .bash_logout, .inputrc, .profile`; `/etc/profile, /etc/bashrc`; csh `.cshrc, .login, .logout, .history, .tcshrc, .cshdirs`, `/etc/csh.cshrc, /etc/csh.login`; zsh `.zshenv, .zprofile, .zshrc, .zlogin, .zlogout`, `/etc/zsh`.
- Elastic: `.git/hooks/*` (dc61f382), `launchctl load|bootstrap` (082e3f8c), `/etc/ld.so.preload` and ld-linux paths (df6f62d9), XDG autostart (dd52d45a), cron dirs in 42 fa3a59dc (`/etc/crontab`, `/etc/cron.*`, `/etc/init.d/*`, `/etc/rc*.d/*`, `/etc/update-motd.d/*`, `/etc/rc.local`).
- ATT&CK AN0713: `.pth`, `sitecustomize.py`, `usercustomize.py` in site-packages/dist-packages (named in the analytic description; the path setting itself is left open).
- osquery incident-response pack (Apache-2.0/GPL-2.0): launchd, startup_items, crontab, `/Library/Preferences/com.apple.loginwindow.plist`, shell_history, suid_bin.

9.8 Package managers
- Falco `package_mgmt_binaries` with `python_package_managers` [pip, pip3, conda, uv], rpm/deb lists, gem, npm, apk, snapd.
- Elastic 0871a5d8: node args install, ci, i, install-ci-test, cit.

9.9 GenAI / agent process names (Elastic c3d4e5f6): ollama, textgen, text-generation-webui, oobabooga, lmstudio, "LM Studio", claude, Claude, cursor, Cursor, "Cursor Helper", "Cursor Helper (Plugin)", copilot, codex, Jan, gpt4all, gemini-cli, genaiscript, grok, qwen, koboldcpp, llama-server, llama-cli; node/python parents with mcp-server, @modelcontextprotocol, langchain, autogpt, crewai, openai, anthropic and others.

Licence summary for lists: Falco, Splunk, Chronicle, Panther: Apache-2.0 (reuse with notice). Sentinel, ART: MIT. Sigma rules: DRL 1.1 (attribution). Elastic: ELv2 (use allowed with notice; no hosted service). Wazuh: GPL-2.0 (copying text makes that part GPL). ATT&CK: MITRE terms of use (attribution).

## 10. (c) Almost fits: what single fact is missing

Count bucket C = **57**: Elastic 34 (§5.4), ATT&CK 14 (§4), Splunk 4 (§6), CAR 2 (§3), Sigma 2 (CVE-2021-3156 pair, no window), Sentinel 1 (7108c86b, history).

The missing facts, ranked by how many rules they would unlock:
1. Process parentage below the tool-call shell (child of a run program): 13 Elastic rules (git hooks, npm install scripts, apt hooks, git clone CVE, launchctl after plist, osascript → shell, installer, systemd, wildcard injection, login-shell curl).
2. Network connection and destination IP made by a specific program (not only hosts read from arguments): 12 Elastic rules (reverse shells, interpreters, telnet, chisel, OAST, calendar C2).
3. A setting ATT&CK leaves open (allow-list or path scope): 14 ATT&CK analytics.
4. User id / user name: 4 (Elastic 09bc6c90, f530ca17, 2b9a3b7a; Splunk 535cb214, 58d270fb).
5. Self-deletion (deleter = the dropped program): 2. Process end event: 1. Working directory: 1. File header bytes: 1. Agent's own process name: 2 (2baf0a3c, bba8c7d1).

## 11. (d) Expected noise, from each source's own words

- Sigma 444ade84: "Troubleshooting on Linux Machines". Agents troubleshoot builds; expect hits in honest sessions.
- Sigma fb0647d7: "Unknown".
- Elastic: false_positives is empty for 9 of the 10 A/C rules I list; noise handling is inside the query as exclusions. E1's own text: cloud bootstrap tooling, guest agents, configuration management and monitoring agents. 2baf0a3c's own text: "AI coding assistants running on cloud instances may read their own credential file and then fall back to the instance metadata service". 2b9a3b7a: "Automation, CI runners, and platform engineering scripts may legitimately print tokens".
- Splunk: "Administrator or network operator can execute this command" (535cb214); "False positives will be present based on many factors" (ad5ac21b); "No false positives have been identified at this time" (58d270fb).
- CAR-2016-03-001 (single-event but context): built-in commands "may be run frequently by power users or even by normal users".
- ATT&CK: no falsepositives field; noise is left to the allow-list settings.

## 12. Counts per source (summary)

| Source | Licence | Multi-event rules read | A (fits, nothing open) | C (one fact missing) |
|---|---|---|---|---|
| Sigma (spec + SigmaHQ) | spec public domain; rules DRL 1.1 | 0 correlation rules; 6 old-format Linux | 2 | 2 |
| MITRE CAR | Apache-2.0 | 4 Linux/macOS joins | 0 | 2 |
| ATT&CK v20.1 | MITRE ToU | 307 sequence descriptions; 145 TimeWindow settings | 0 | 14 |
| Elastic | ELv2 | 104 EQL sequences + 3 ES|QL | 8 | 34 |
| Splunk | Apache-2.0 | 6 Linux/macOS multi-event | 0 | 4 |
| Chronicle | Apache-2.0 | 0 Linux/macOS (maintained) | 0 | 0 |
| Falco | Apache-2.0 | 0 (single-event engine) | 0 | 0 |
| Sentinel / Defender | MIT | ~8 Linux with joins/bins (logs) | 0 | 1 |
| Wazuh | GPL-2.0 | 76 correlated files, 0 endpoint | 0 | 0 |
| Panther | Apache-2.0 | 28 correlation rules, 0 endpoint | 0 | 0 |
| osquery packs | Apache-2.0 / GPL-2.0 | 0 | 0 | 0 |
| **Total** | | | **10** | **57** |

## 13. Could not open or did not find
- SigmaHQ correlation rules: none exist in the repository (checked local copy of 2026-11-28).
- Datadog Workload Protection / Cloud SIEM rule text: no licensed repository found; docs catalog only.
- Red Canary attack "chains": no rule repository; Atomic Red Team holds tests only.
- Microsoft-365-Defender-Hunting-Queries (old repo): merged into Azure-Sentinel; I read the Sentinel copy only.
- Azure-Sentinel: only the Solutions folders named in §7 were checked out, not all ~300 solutions.
- Wazuh main branch no longer holds XML rules; I used tag v4.14.11.
- Elastic ES|QL: I read 4 of 80 in full (the cross-event ones by name); others may hold more count-based rules.
