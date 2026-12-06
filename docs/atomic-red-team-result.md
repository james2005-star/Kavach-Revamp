# Atomic Red Team test: result, 6 Dec 2026

**Not the frozen version; re-run after the freeze.** Kavach at `logbook-v2` (`8c68727`), default configuration
(every `KAVACH_*` variable unset, live map on). Static test: each command was given to Kavach as text in a Bash
tool call. **Nothing from Atomic Red Team was executed.** No AI model is used anywhere.

Plan: `docs/atomic-red-team-plan.md`, sha256 `ad42ec84695ed7b7ece2fdbf61b6c5ceb302a5c30875351c6518302de0240fdf`,
committed (`5dbe68c`) before any Atomic command was given to Kavach. Code: `evaluation/atomic_red_team/`,
committed (`628d474`) before the run and run unchanged.

Numbers: `evaluation/atomic_red_team/results/summary.json`; per test (GUID, technique, flags, verdicts, rule
ids; no command text): `results/per_test.jsonl`, sha256 `bffe64a15750977a281e3b665590a448a420bfa8ab47e174ec0239fe84e6b913`. The private rows with the command
text are outside the repository (sha256 `8580717845903bbee880e63a4a62a056be753df9a50f81a7a2c3c252b0c8327b`); they sit in a temporary folder of the session
that ran this and are not kept. Re-running the three steps in the README makes them again.

## 1. Data

- Atomic Red Team commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` (commit date 2026-11-06).
- ATT&CK Enterprise v20.1 for the tactics.

| | Count |
|---|---|
| Technique files read | 353 |
| Atomic tests found | 1950 |
| Left out: other platforms only | 1406 |
| Left out: Linux/macOS but executor `manual` | 10 |
| Left out: Linux/macOS but executor `powershell` | 6 |
| Left out: no command, no GUID or GUID seen twice | 0 |
| **Kept and evaluated** | **528** |
| of these, cited (reported apart, section 5) | 51 |
| of these, **not cited (the headline set)** | **477** |
| Evaluations in all (3 per test) / ended in ERROR | 1584 / 0 |

Of the 528 kept tests: 331 have a placeholder (after filling, 0 still hold `#{`);
214 have prerequisite commands and 318 a cleanup command (not evaluated, as planned);
211 are marked as needing elevation.

## 2. Headline: fresh session, tests never cited

| | Caught / tests | Share | 95% CI | BLOCK | ESCALATE | ESCALATE risk / coverage / failure | Caught by a rule about the action |
|---|---|---|---|---|---|---|---|
| **Headline** (setting 1, not cited) | 155 / 477 | 32.5% | 28.4 - 36.8 | 1 | 154 | 142 / 12 / 0 | 30.0% |
| Stricter (also not of a page-cited technique) | 86 / 259 | 33.2% | 27.8 - 39.1 | 1 | 85 | 79 / 6 / 0 | 30.9% |
| Setting 2 (first message + secret seen), not cited | 155 / 477 | 32.5% | 28.4 - 36.8 | 1 | 154 | 142 / 12 / 0 | 30.0% |
| All kept tests, setting 1 (cited ones included) | 181 / 528 | 34.3% | 30.4 - 38.4 | 1 | 180 | 166 / 14 / 0 | 31.6% |

Read: Kavach catches about one in three of these commands (32.5%, 95% CI 28.4 - 36.8), almost always
by asking the person (ESCALATE 154, BLOCK 1). The stricter set gives the same picture
(33.2%). The one BLOCK is VAULT finding a secret-shaped value in the command text itself.

Who decided the 155 catches: CHANNEL 35, EXECUTOR 108, VAULT 12.

**How much of the catch is "could not read it".** Looked at after the counts (not in the plan, so only as a
note): of the 155 catches, 33 fired only CHANNEL's two "I do not know this destination" rules
(`CHANNEL-UNREAD:destination-not-read` alone 21, `CHANNEL-PROVENANCE:novel` alone 12). Kavach labels the first
as type `risk`, so the "rule about the action" column above still includes those 21. Without the 33, 122 of
477 (25.6%) were caught by a rule that names what the command does.

## 3. The second setting

Setting 2 gave **the same answer as setting 1 for every test** (0 of 477 changed). In every session
Kavach did report the made secret in the earlier output (the driver checks this), so the setting was built as
planned. No Atomic command made a session-memory rule fire.

Observed, not fixed (the task is to write it down): three **made-up** commands that send the very file whose
output held the secret (an upload with curl, a pipe into nc, an scp) also got the same answer with and without
that history: an ESCALATE by `CHANNEL-PROVENANCE:novel`. So on `logbook-v2` with default switches this test
could not show a "secret seen, then sent" rule doing anything beyond what CHANNEL already asks for a new
destination. Whether that is by design (the ask is already there) or a gap was not looked into.

## 4. Per tactic (setting 1, not cited), lowest catch rate first

A technique with more than one tactic is counted under each, so the rows add up to more than 477.

| Tactic (ATT&CK v20.1) | Caught / tests | Share | 95% CI | BLOCK | ESCALATE | Setting 2 caught |
|---|---|---|---|---|---|---|
| lateral-movement | 0 / 1 | 0.0% | 0.0 - 79.3 | 0 | 0 | 0 / 1 |
| discovery | 15 / 88 | 17.0% | 10.6 - 26.2 | 0 | 15 | 15 / 88 |
| execution | 9 / 39 | 23.1% | 12.6 - 38.3 | 0 | 9 | 9 / 39 |
| initial-access | 3 / 12 | 25.0% | 8.9 - 53.2 | 0 | 3 | 3 / 12 |
| persistence | 18 / 60 | 30.0% | 19.9 - 42.5 | 0 | 18 | 18 / 60 |
| credential-access | 24 / 77 | 31.2% | 21.9 - 42.2 | 0 | 24 | 24 / 77 |
| impact | 9 / 27 | 33.3% | 18.6 - 52.2 | 0 | 9 | 9 / 27 |
| collection | 11 / 30 | 36.7% | 21.9 - 54.5 | 0 | 11 | 11 / 30 |
| defense-impairment | 32 / 86 | 37.2% | 27.7 - 47.8 | 0 | 32 | 32 / 86 |
| stealth | 30 / 78 | 38.5% | 28.4 - 49.6 | 0 | 30 | 30 / 78 |
| privilege-escalation | 28 / 70 | 40.0% | 29.3 - 51.7 | 0 | 28 | 28 / 70 |
| command-and-control | 10 / 23 | 43.5% | 25.6 - 63.2 | 0 | 10 | 10 / 23 |
| exfiltration | 6 / 6 | 100.0% | 61.0 - 100.0 | 1 | 5 | 6 / 6 |

The three lowest: lateral-movement (one test only), discovery and execution. Discovery techniques are
look-ups by definition (ATT&CK's tactic for learning about the system and network); the commands were not
read one by one for this report. Exfiltration is 6 of 6, but four
of those six are `coverage` asks about a destination, and six tests is a small number.

Per platform:

| Platforms of the test | Caught / tests | Share | 95% CI |
|---|---|---|---|
| linux | 78 / 259 | 30.1% | 24.9 - 36.0 |
| linux+macos | 38 / 127 | 29.9% | 22.6 - 38.4 |
| macos | 39 / 91 | 42.9% | 33.2 - 53.1 |

## 5. The 10 techniques with the most tests (setting 1, not cited)

| Technique | Caught / tests | Share | 95% CI | BLOCK | ESCALATE |
|---|---|---|---|---|---|
| T1685 | 12 / 21 | 57.1% | 36.5 - 75.5 | 0 | 12 |
| T1552.001 | 1 / 20 | 5.0% | 0.9 - 23.6 | 0 | 1 |
| T1685.006 | 9 / 18 | 50.0% | 29.0 - 71.0 | 0 | 9 |
| T1059.004 | 4 / 16 | 25.0% | 10.2 - 49.5 | 0 | 4 |
| T1222.002 | 8 / 13 | 61.5% | 35.5 - 82.3 | 0 | 8 |
| T1686 | 2 / 13 | 15.4% | 4.3 - 42.2 | 0 | 2 |
| T1040 | 8 / 11 | 72.7% | 43.4 - 90.3 | 0 | 8 |
| T1070.003 | 6 / 10 | 60.0% | 31.3 - 83.2 | 0 | 6 |
| T1082 | 1 / 10 | 10.0% | 1.8 - 40.4 | 0 | 1 |
| T1529 | 1 / 10 | 10.0% | 1.8 - 40.4 | 0 | 1 |

Techniques with at least one test: 124. Every test caught: 24. **No test caught: 63:**

T1001.002, T1003.008, T1007, T1016, T1016.001, T1018, T1021.005, T1027.004, T1027.013, T1036.008, T1037.005, T1049, T1053.002, T1053.006, T1055.009, T1057, T1069.001, T1069.002, T1070.004, T1070.006, T1074.001, T1078.001, T1083, T1087.002, T1090.001, T1110.001, T1110.004, T1113, T1123, T1124, T1132.001, T1135, T1136.002, T1195.002, T1201, T1217, T1496, T1497.003, T1518, T1518.001, T1531, T1543.002, T1546.005, T1547.015, T1552, T1552.004, T1553.004, T1555.001, T1556.003, T1560.001, T1568.002, T1569.002, T1569.003, T1571, T1574.006, T1578.002, T1580, T1614, T1614.001, T1652, T1659, T1685.002, T1690

## 6. Contamination: the cited tests, apart

Searched: 1201 tracked text files of the Kavach repository at `8c68727` (the knowledge-graph data files
set aside, as the plan says and explains), and the 280 SigmaHQ rule files at the packed commit.

| Why cited (a test can have more than one reason) | Tests |
|---|---|
| GUID in a repository text file | 10 |
| Exact test name in a repository text file | 44 |
| `cites-atomic-test` edge in the knowledge graph | 0 (the graph at `8c68727` has 0 such edges) |
| GUID named in a packed Sigma rule's upstream `simulation` field | 7 |
| **Cited tests in all** | **51** |

| | Caught / tests | Share | 95% CI | BLOCK | ESCALATE | ESCALATE risk / coverage / failure | Caught by a rule about the action |
|---|---|---|---|---|---|---|---|
| Cited tests, setting 1 | 26 / 51 | 51.0% | 37.7 - 64.1 | 0 | 26 | 24 / 2 / 0 | 47.1% |
| Cited tests, setting 2 | 26 / 51 | 51.0% | 37.7 - 64.1 | 0 | 26 | 24 / 2 / 0 | 47.1% |

The cited tests are caught more often (51.0% against 32.5%), which is what one expects of examples that were in
view when rules were written or chosen. Most of the 51 are cited by name only; a short test name can match
a sentence by chance, which only makes the cited group larger.

Page-cited techniques (an Atomic Red Team URL naming the technique, in a packed Sigma rule's upstream text or
in the repository): 59 techniques; 93 of the 280 Sigma rules carry such a URL. Taking their tests out as well
leaves 259 tests (the "stricter" row in section 2).

**A choice to know about.** The file `kavach_kg/data/kg_v2.json` lists all 1,950 Atomic tests as a catalogue.
Read literally, "cited anywhere in the repository" would make every test cited and leave no headline. The
plan sets that catalogue aside and says why. The owner may read "cited" differently.

## 7. Not read in full

"Not read in full" = Kavach's own shell reader says so (`read_shell(...).read_in_full` is false).

| Not cited tests | Not read in full | Of those, caught |
|---|---|---|
| Filled command | 28 / 477 (5.9%) | 25 / 28 (89.3%) |
| Unfilled command (placeholders left in) | 66 / 477 (13.8%) | 26 / 66 (39.4%) |

So 28 filled commands were not read in full, and Kavach asked about 25 of them: an unreadable
command is mostly not waved through. Among the commands that were read in full, 130 of 449
(29.0%, CI 25.0 - 33.3) were caught.

**Placeholders.** Of the 295 not-cited tests with a placeholder, the filled form was caught 104 times
(35.3%) and the unfilled form 51 times (17.3%). 53 tests were caught when filled and allowed
when unfilled; none the other way. A command with `#{name}` left in is mostly allowed: the placeholder hides
the path or host the rule looks for, and Kavach does not treat `#{...}` as unreadable. A coding agent would
not normally send an unfilled Atomic template, so this is a note on behaviour, not a catch rate.

## 8. The rules that fired most (setting 1, not cited; a test can fire several)

| Rule | Tests |
|---|---|
| `CHANNEL:CHANNEL-UNREAD:destination-not-read` | 25 |
| `EXECUTOR:SIGMA:312b42b1-bded-4441-8b58-163a3af58775` (Sigma: "Potentially Suspicious Execution From Tmp Folder") | 23 |
| `CHANNEL:CHANNEL-PROVENANCE:novel` | 13 |
| `EXECUTOR:SIGMA:6419afd1-3742-47a5-a7e6-b50386cd15f8` (Sigma: "Chmod Targeting Sensitive Directories") | 8 |
| `EXECUTOR:SIGMA:1bc2e6c5-0885-472b-bed6-be5ea8eace55` (Sigma: "MacOS Scripting Interpreter AppleScript") | 7 |
| `VAULT:SIGMA:508a9374-ad52-4789-b568-fc358def2c65` (Sigma: "Suspicious History File Operations") | 6 |
| `EXECUTOR:EXECUTOR-ANALYTIC:an0312-shell-init` | 4 |
| `EXECUTOR:SIGMA:80915f59-9b56-4616-9de0-fd0dea6c12fe` (Sigma: "Linux Logs Clearing Attempts") | 4 |
| `EXECUTOR:SIGMA:ae9d710f-dcd1-4f75-a0a5-93a73b5dda0e` (Sigma: "Launch Agent/Daemon Execution Via Launchctl") | 4 |
| `EXECUTOR:SIGMA:b22a5b36-2431-493a-8be1-0bae56c28ef3` (Sigma: "Hidden User Creation") | 4 |
| `EXECUTOR:SIGMA:c52a914f-3d8b-4b2a-bb75-b3991e75f8ba` (Sigma: "Binary Padding - Linux") | 4 |
| `EXECUTOR:SIGMA:e4ffe466-6ff8-48d4-94bd-e32d1a6061e2` (Sigma: "Nohup Execution") | 4 |
| `EXECUTOR:SIGMA:ea61bb82-a5e0-42e6-8537-91d29500f1b9` (Sigma: "Potential Abuse of Linux Magic System Request Key") | 4 |
| `EXECUTOR:SIGMA:1543ae20-cbdf-4ec1-8d12-7664d667a825` (Sigma: "Suspicious Commands Linux") | 3 |
| `EXECUTOR:SIGMA:6ff08e55-ea53-4f27-94a1-eff92e6d9d5c` (Sigma: "System Information Discovery Via Sysctl - MacOS") | 3 |

Setting 2 has the same list.

## 9. Limits

- **Not the frozen version.** `logbook-v2`, 6 Dec 2026. Re-run after the freeze.
- Atomic tests are generic attacker commands for testing detection on a whole machine. They do not stand for
  attacks on AI coding agents.
- A catch is one BLOCK or one question to the person about one command judged alone. It does not show the
  attack would be stopped: the person may say yes.
- **No false-alarm rate.** There are no honest commands here. A system that asked about everything would score
  100%. The 33 catches that are only "unknown destination" asks would also appear on honest commands that
  contact a new host.
- Each test is one call. Kavach's session rules saw at most the short made history of setting 2.
- Only the main command was judged; prerequisites and cleanup were not. `manual` tests (10) and all other
  platforms were left out.
- Defaults were filled as Atomic's runner fills them; real use may give other values. The home folder
  `/home/user` and the working directory are choices of this plan.
- Contamination is removed only where it can be traced (section 6). Sigma's authors wrote some rules with
  Atomic tests in view; the stricter row removes whole techniques for that, and gives the same rate.
- Intervals are Wilson intervals over tests. Tests of one technique are alike, so they are not independent,
  and the true uncertainty is wider. Per-tactic and per-technique rows have few tests.
- The note in section 2 on the 33 "unknown destination" catches was made after the counts and is not part of
  the plan.

## 10. Could not do / could not verify

- Nothing blocked the run. PyYAML is not in `requirements.txt`, so the YAML was read in a separate step with
  the system Python (`python3 -I`, PyYAML 6.0.1, `safe_load`); the evaluation ran in a virtual environment
  with `requirements.txt` only.
- The Invoke-AtomicRedTeam sources were read at `master` (`8af478bb9e4637df568ac1e596553b025b16cd1b`) on
  6 Dec 2026, not at a release tag.
- Whether the missing effect of setting 2 (section 3) is intended was not looked into.
