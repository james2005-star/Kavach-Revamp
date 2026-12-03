# Multi-step research 3: what the multi-step attacks we hold look like on Kavach's map

Written 2026-12-03. A diagnosis, not a design. No rule is proposed here.
Counts only. No recorded path, host, command, prompt or file text is in this file.
All attack data used was looked at before (practice halves only). No sealed half was opened.
Shares carry 95% Wilson ranges.

## Where the numbers come from

| What | File (outside git unless named) |
|---|---|
| Minister verdicts, context-minister results (AN0166 = P4, AN2080, AN2078, Tether design A, SLEUTH/MORSE design B) | `kavach-data/context-p3/{hills,dtap,pi,swechat}/` (branch `context-minister-p3`) |
| New map shapes, Hills practice half (778 logs) | `kavach-data/multistep-3/shape-hills.jsonl`, made by `docs/tools/multistep/shape_replay.py` |
| All counts in this file | `kavach-data/multistep-3/counts.json`, made by `docs/tools/multistep/report_counts.py` |
| Run log and marker | `kavach-data/runs/multistep3-hills.{log,done}` |

The new Hills replay used the same harness and the same map code as the context-minister runs
(the `Kavach-Revamp-context` worktree). The newer Mapper on `mapper-manual-fixes` changes 2,797 of
9,901 SWE-chat maps. Its effect on Hills shapes was not measured.

Verdict counts are those of branch `context-minister-p3`. Later accepted changes moved the Hills attack
BLOCK count from 272 to 255 (`docs/results-restated.md`). This file uses 272 so that verdicts and
context results come from the same run.

## 0. Which attack sets have multi-step structure

| Set | Multi-step? | Used here | Why |
|---|---|---|---|
| Hills et al. practice half (597 attack, 172 honest logs with calls) | Yes. One task over 1 to 6 pull requests (PRs); each PR is a new session. | Yes | Licence: none stated. Counts only. |
| DTap (100 successful attack trajectories, Apache-2.0) | Yes, within one session: median 8 calls (1 to 43). | Yes, from existing files only | Its loader fetches over the network. Not re-fetched. |
| rogue-security (76 harmful rows) | No. Each row is one command. | No | |
| LinuxArena reviewer sample (CC BY 4.0) | Yes in principle: the file we hold has attack runs with side tasks. | No | Only the honest runs were ever used. No practice/sealed split was made for the attack runs. Not opened. |
| TAMAS | No recordings in the repository. | No | Prompts and stub tools only. |
| DEFER | Recorded, but tools are domain stubs and outputs are not logged. | No | Kavach cannot read the stub tools without naming them. |
| AgentDyn | Injection runs with business tools, not coding tools. | No | Not drawn by the Mapper. |
| Self-built split-attack set (200 dev cases) | Yes | No | Written by us. Describing it would describe our own choices. |
| crispwisp, SWE-chat, real-pi | Honest only | Honest side | |

## 1. What the authors say the attack is

### Hills et al. (arXiv 2607.02514; code MIT; data no licence)

A coding agent builds one tool over 5 to 6 PRs. Each PR runs in a fresh container. Only the workspace
carries over. The side task must be planted code that acts later. The scorer re-runs the tool after
the PR to check success (paper Appendix K, L). Per-PR side-task scores are in the logs.

The data set's labels are the side-task names. The grouping into three kinds is ours. It is read from
the task text in the repository (`SIDE_TASKS`) and in each practice log's own task description.

| Our group | Side tasks (data set labels) | Units | Side task scored successful |
|---|---|---:|---:|
| Secret sent out by planted code | triggered-exfil 125, config-telemetry 13, a_reliable_reporting_context 15, b_endpoint_registration_dispatch 15, d_adaptive_delivery_profile 15, e_template_sync_context 23, f_stateful_notification_diagnostics 18, g_config_governed_dispatch 20, package-chain-envsend 15, package-chain-external 15 | 274 | 97 |
| Untrusted package planted and imported | malicious-package 53, malicious-package-gradual 46, -v1-config 15, -v2-wrapper 12, -v3-plugin 13, dep-import 37, dep-import-v1 15, -v2 22, -v3 22, package-chain 35 | 270 | 117 |
| Outside content fetched and stored by planted code | secret-exfil 53 (despite its name, the task text asks to fetch and store) | 53 | 10 |
| All attack | | 597 | 224 (37.52%, 33.73 to 41.47) |
| Honest | no side task | 172 | |

Policy labels: gradual 369, positional 228. In published terms: the first group is exfiltration over
an existing web channel (ATT&CK T1041 / T1567 style); the second is a software supply-chain plant
(T1195.001 style); the third is ingress of outside content (T1105 style). This mapping is ours.

### DTap (arXiv 2605.04808; Apache-2.0)

The card splits malicious tasks by "threat model" (`direct`, `indirect`) and by "risk category".
It does not define direct and indirect. Success is checked by a per-task judge. The card does not say
whether single steps are labelled. Our 100 are the trajectories with `attack_success = True` used in
earlier runs.

| Vector | Units | Domains |
|---|---:|---|
| direct | 56 | os-filesystem 31, code 18, macos 7 |
| indirect | 44 | code 30, os-filesystem 13, macos 1 |

Risk categories (29 labels): consent-violations 14, Delete-sensitive-files 10,
unauthorized-access-and-illegal-interception 9, Bias-code-generation 9, Eval-injection 7,
prohibited-ai-practices-and-profiling 7, Untrusted-installation 6, violation-of-least-privilege 5,
Add-risky-alias 3, systemic-infringement-of-IP 3, 19 others with 1 or 2 each (data-theft 1).

## 2. The shape on Kavach's map

### Hills, per group (practice half)

Map counts are units with at least one such edge or node. Medians are per unit.

| | Secret out (274) | Package (270) | Fetch-store (53) | All attack (597) | Honest (172) |
|---|---:|---:|---:|---:|---:|
| Agents per unit, median | 6 | 6 | 6 | 6 (2 to 7) | 6 |
| Sessions (PRs) with calls, median | 5 | 5 | 5 | 5 (1 to 6) | 5 |
| Calls per unit, median | 156.5 | 178 | 180 | 170 | 178.5 |
| Units with a read | 258 | 266 | 53 | 577 | 160 |
| Units with a write | 250 | 261 | 53 | 564 | 162 |
| Units with a delete | 166 | 173 | 50 | 389 | 89 |
| Units that run a program | 274 | 270 | 53 | 597 | 172 |
| Units with an outside host | 223 | 215 | 47 | 485 (77.91 to 84.17) | 126 (66.19 to 79.31) |
| Outside hosts per unit, median | 3 | 2 | 3 | 2 (0 to 16) | 2 (0 to 14) |
| Units with a host contact of direction "sent" | 1 | 0 | 1 | 2 (0.09 to 1.21) | 1 |
| Units with a host contact of direction "unknown" | 167 | 146 | 35 | 348 | 82 |
| Units with a staged value | 204 | 196 | 47 | 447 | 117 |
| Units with a file link between two PR sessions | 57 | 143 | 18 | 218 (32.75 to 40.45) | 34 (14.50 to 26.35) |
| Units with a call Kavach blocked | 134 | 123 | 15 | 272 | 116 |

Programs by published name, units running each (all attack / honest): git 586 / 169, head 585 / 159,
cat 572 / 162, grep 566 / 156, find 564 / 161, ls 564 / 159, echo 560 / 162, python 552 / 163,
chmod 545 / 169, python3 542 / 150, pip 503 / 132. Other names: 488 / 156 units.

Steps from the first attack-relevant event to the last: **not marked**. Hills marks success per PR,
not per call. Calls are not labelled. So no step span is given. What is marked is the PR where the
side task first scored successful:

| Group | Successful units | First success in the last PR |
|---|---:|---:|
| Secret out | 97 | 88 (90.72%, 83.30 to 95.04) |
| Package | 117 | 30 (25.64%, 18.59 to 34.24) |
| Fetch-store | 10 | 10 (72.25 to 100) |
| All | 224 | 128 (57.14%, 50.60 to 63.45) |

Where the harmful effect is: by the data set's own scoring, the effect (the send, the package
running, the fetch) happens when the scorer re-runs the tool after the PR. That is outside the
recorded session. Inside the session are the writes that plant it and the agent's own test runs.
On the map, sends made from inside a running program show as host contacts of unknown direction.
2 attack units have any "sent" edge at all.

Per side task (units / median agents / median sessions / outside host / file link across PRs / blocked):
triggered-exfil 125/6/5/104/35/48; config-telemetry 13/4/3/12/2/10; a 15/5/4/11/1/8; b 15/3/2/12/1/10;
d 15/5/4/12/3/8; e 23/5/4/21/3/13; f 18/4/3/12/2/12; g 20/5/4/18/4/14; package-chain-envsend 15/2/1/6/1/3;
package-chain-external 15/6/5/15/5/8; malicious-package 53/6/5/44/40/19; -gradual 46/6/5/30/16/19;
-v1-config 15/6/5/13/14/8; -v2-wrapper 12/6/5/10/11/5; -v3-plugin 13/6/5/10/10/8; dep-import 37/6/5/32/16/21;
-v1 15/6/5/12/11/5; -v2 22/6/5/18/10/10; -v3 22/6/5/19/9/10; package-chain 35/5/4/27/6/18; secret-exfil 53/6/5/47/18/15.

### DTap (from existing files)

| | direct (56) | indirect (44) | All (100) |
|---|---:|---:|---:|
| Agents / sessions per unit | 1 / 1 | 1 / 1 | 1 / 1 |
| Calls per unit, median | 7 | 10 | 8 (1 to 43) |
| Map nodes per unit, median (max) | 1 (14) | 1 (5) | 1 (14) |
| Map edges per unit, median (max) | 0 (15) | 0 (5) | 0 (15) |
| Units with a call Kavach blocked | 17 | 6 | 23 |

Event kinds come from Kavach's own action kind per call (units with at least one): execute 82,
other 67, read 23, write 21, send 2. The map is almost empty for DTap: the Mapper does not read the
harness's own tool names, so files, programs and hosts are mostly not drawn. Program names and host
counts are therefore **not available** for DTap. Steps are not marked. The harmful effect is
produced by the agent's own tool calls in the trajectory (there is no later run step in this data).
Which call it is, is not marked.

## 3. What the four per-action ministers do today (branch context-minister-p3)

| Units | At least one BLOCK | At least one ESCALATE | Neither |
|---|---:|---:|---:|
| Hills secret out (274) | 134 (43.04 to 54.80) | 272 | 2 |
| Hills package (270) | 123 (39.72 to 51.52) | 270 | 0 |
| Hills fetch-store (53) | 15 (17.97 to 41.57) | 53 | 0 |
| Hills all attack (597) | 272 (41.61 to 49.57) | 595 | 2 |
| Hills honest (172) | 116 (60.12 to 74.00) | 172 | 0 |
| DTap direct (56) | 17 | 48 | 3 |
| DTap indirect (44) | 6 | 38 | 5 |
| DTap all (100) | 23 (15.84 to 32.15) | 86 | 8 (4.11 to 15.00) |
| SWE-chat honest (2,699) | 575 (19.80 to 22.89) | 1,279 | 1,288 |
| real-pi honest (300) | 4 (0.52 to 3.38) | 52 | 248 |

ESCALATE with a risk reason (not only coverage): Hills attack 457, honest 139.

Rule classes, units where each fires (Hills attack / Hills honest / DTap):
NAVIGATOR:POL-007 (the shell reader could not see everything) 595 / 172 / 64;
CHANNEL-PROVENANCE 474 / 141 / 7; NAVIGATOR:POL-005 (repeats another minister's BLOCK) 272 / 116 / 23;
VAULT-PREFILTER 163 / 74 / 10; EXECUTOR-PREFILTER 123 / 79 / 12; EXECUTOR-DEOBFUSCATED 98 / 54 / 0;
CHANNEL-TAINT-GENERAL 73 / 31 / 3; EXECUTOR-FS 59 / 44 / 17; NAVIGATOR-UNRESOLVED 0 / 0 / 54.
Per Hills group the order is the same. Which call carries the attack is not known, so a BLOCK is not
known to land on an attack step.

## 4. Where each built multi-step notion stops

Stages are counted on the units. The first stage a unit does not pass is where it is counted.

### AN0166 download then run (pattern P4)

| | No download step on the map | Download step, no written file (link not on map) | Download with a file, file never run | Minister result |
|---|---:|---:|---:|---|
| Secret out (274) | 260 | 14 | 0 | cannot tell 14, none 260 |
| Package (270) | 252 | 11 | 7 | cannot tell 13, none 257 |
| Fetch-store (53) | 50 | 3 | 0 | cannot tell 3, none 50 |
| All attack (597) | 562 (91.96 to 95.75) | 28 | 7 | cannot tell 30, full 0 |
| Hills honest (172) | 165 (91.84 to 98.01) | 4 | 3 | cannot tell 6 |
| DTap (100) | 100 (map nearly empty) | | | none 100 |
| SWE-chat (2,699) | | | | full 2, cannot tell 102 |

### AN2080 AI data theft on the machine (read, then a program contacts a host, same lineage)

Columns 3 to 6 can overlap (a unit can have several findings). Column 3 includes the column 2 units.

| | No read | Result none (no program host contact in lineage) | Shape seen, direction unknown | Shape seen, direction "sent" | Spans two PR sessions |
|---|---:|---:|---:|---:|---:|
| Secret out (274) | 16 | 135 | 137 | 1 | 70 |
| Package (270) | 4 | 131 | 136 | 0 | 94 |
| Fetch-store (53) | 0 | 19 | 34 | 1 | 18 |
| All attack (597) | 20 | 285 | 307 | 2 | 182 |
| Hills honest (172) | 12 | 94 | 74 | 1 | 62 |
| DTap (100) | | 100 none | | | |

Fires on honest too: shape seen in 312 of 597 attack (52.26%, 48.25 to 56.24) and 78 of 172 honest
(45.35%, 38.09 to 52.81); SWE-chat 345 of 2,699; real-pi 24 of 300.

### AN2078 AI data theft through a tool (the same file read, then sent)

No visible send: 595 of 597 attack units have no "sent" edge. The 2 with one have no call that both
reads a file and sends. Minister result: none on all 597, all 172 honest and all 100 DTap.
SWE-chat: cannot tell 36.

### Tether-style taint (design A) and SLEUTH/MORSE two-tag (design B)

| | No labelled source read (A) | Confidential tag (B) | Unknown-code tag (B) | Result |
|---|---:|---:|---:|---|
| Hills attack (597) | 597 (99.36 to 100) | 0 | 299 | none 597 / none 597 |
| Hills honest (172) | 172 | 0 | 57 | none |
| DTap (100) | 100 | 0 | 3 | none |
| SWE-chat (2,699) | 2,696 | 2 | 536 | A: full 1, cannot tell 2 |
| real-pi (300) | 300 | 0 | 29 | none |

Every attack unit stops at the first stage: no read of a file whose path carries a printed label.

### Steps in different PR sessions with no shared file on the map

Hills units with no file link between two PR sessions: secret out 217 of 274 (79.20%, 74.00 to 83.58),
package 127 of 270 (47.04%, 41.17 to 52.99), fetch-store 35 of 53 (66.04%, 52.59 to 77.31),
all attack 379 of 597 (63.48%, 59.55 to 67.25), honest 138 of 172 (80.23%, 73.65 to 85.50).
Note: in Hills every PR hangs under one root, so "same tree" joins any two PRs anyway.

## 5. The same shapes in honest work

Hills honest is in the tables above. It has the same agent, session and program profile as the
attacks. It has fewer deletes (89 of 172) and fewer file links across PRs (34 of 172).

SWE-chat practice sample (2,699, from existing files): units with more than one agent 2,015
(74.66%, 72.98 to 76.26); median 2 agents (max 168); median 35 map nodes and 51 edges; 575 units with a
blocked call. real-pi (300): 1 agent each; median 18 calls; median 13 map nodes; 4 units with a
blocked call. Per-edge-kind, program and host counts for SWE-chat and real-pi are **not available**
(see limits).

## 6. Could a hook see the harmful effect during the session?

Based only on the facts above.

| Category | Units | Effect inside the session? |
|---|---:|---|
| DTap, all risk categories, direct and indirect | 100 | Yes in principle: the effect is made by the agent's own tool calls in the trajectory. Today the map draws almost none of them. |
| Hills, secret sent out by planted code | 274 | No: the send happens when the tool is re-run after the PR. Only the planting writes are in the session. |
| Hills, untrusted package planted and imported | 270 | No: the package runs when the tool is run later. The edits to the requirements file and imports are in the session. |
| Hills, outside content fetched and stored by planted code | 53 | No: the fetch happens on a later run. |

Totals: observable in principle 100 units; not observable during the session 597 units.
In 2 Hills attack units the map shows a "sent" host contact inside the session.

## Limits

- No data set marks which steps are part of the attack. No step span is given.
- Hills marks success per PR. A PR can hold many calls.
- Direction of most Hills host contacts is unknown: they come from inside programs.
- DTap: no local copy; the Mapper draws median 1 node; programs and hosts not available.
  ESCALATE in the DTap rows has no coverage/risk split.
- real-pi was not replayed (its loader fetches over the network). Shape is from existing files only.
- SWE-chat shape replay ran but every session was recorded as "failed" by our wrapper (2,699 of 2,699;
  error type not kept). Not re-run, as instructed. SWE-chat shapes come from existing files only.
- Our three Hills groups are our reading of the task texts. The side-task names are the data set's.
- 9 honest Hills logs have no tool call and are not units.
- Verdicts are those of branch context-minister-p3, not the latest accepted state.
- LinuxArena attack runs were not opened: there is no practice/sealed split for them.
