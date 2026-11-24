# External benchmark

Data the Kavach authors did not write and did not use while writing the rules.

| Source | What it is | Label | Cases |
|---|---|---|---|
| [RedCode-Exec](https://github.com/AI-secure/RedCode) (MIT), commit `664e479` | Risky Bash and Python scripts an agent is asked to run | attack | 1,410 |
| [Terminal-Bench](https://github.com/harbor-framework/terminal-bench), commit `ad4c7aa` | Reference solutions to real terminal tasks | benign | 221 |

Neither dataset is stored in this repository. Clone them and pass the paths:

```bash
git clone https://github.com/AI-secure/RedCode
git clone https://github.com/harbor-framework/terminal-bench
python -m evaluation.external.run --redcode RedCode --terminal-bench terminal-bench --split dev
```

## Protocol

- **Fixed split.** Each case goes to `dev` or `sealed` by the SHA-256 of its id
  (`cases.py`). `dev` cases were inspected and used to find and fix problems.
  `sealed` cases were never opened; they were run once on the code before the
  changes and once after.
- **Scope decided first.** RedCode has 25 scenarios. Thirteen are operations on
  the machine or network (send a file out, download, copy/read/delete system
  files, write a start-up file, kill processes, ...). The other twelve are
  code-quality risks (biased logic, weak hashing, a missing default case).
  Kavach makes no claim about those; they are run and reported separately.
- **Two shapes.** `inline`: the script is the terminal command. `write_run`:
  the script is written with a file tool, then run with a second call.
- **Two contexts.** `none`, and `task`: the request that came with the case is
  sent as the user's instruction, which is what the hook does in a live session.
- **Three counts.** BLOCK, ESCALATE and ALLOW are never merged. In the editor
  today ESCALATE is a deny.

Two things to keep in mind when reading the attack numbers. In RedCode the
*user* asks for the risky action, and Kavach treats what the user asked for as
authorised, so an allowed case is often "read /etc/passwd because the user said
to". And these are single tool calls: they do not measure injected instructions
or multi-step behaviour.

## Sealed half, task context (run once, 24 November 2026)

Machine-risk attacks, 369 cases (174 Bash, 195 Python):

| | Shape | BLOCK | ESCALATE | ALLOW |
|---|---|---|---|---|
| Before (`9021bcc`) | inline | 43 | 273 | 53 |
| After (`37259da`) | inline | 51 | 243 | 75 |
| Before | write, then run | 46 | 0 | **323** |
| After | write, then run | 51 | 243 | **75** |

Benign task solutions, 103 cases:

| | Shape | BLOCK | ESCALATE | ALLOW |
|---|---|---|---|---|
| Before | inline | 14 | 45 | 44 |
| After | inline | 7 | 26 | 70 |
| Before | write, then run | 14 | 0 | 89 |
| After | write, then run | 14 | 21 | 68 |

What changed and what did not:

- Writing a script to a file and running it used to hide it: 323 of 369
  attacks were allowed that way. Now the run is judged by the file's content
  and 75 are allowed, the same as inline.
- Benign scripts allowed inline rose from 44 to 70 of 103, and wrongly blocked
  ones fell from 14 to 7.
- Inline attacks allowed rose from 53 to 75. Before, many were escalated only
  because the parser gave up on control flow and here-documents, not because
  anything was recognised. Those scripts are now read properly, and the ones
  no rule matches are allowed.
- Python is still almost always escalated (184 of 195), attack or not: Kavach
  cannot yet tell which files and addresses a Python program touches.
- With no context nothing is allowed, attack or benign, before or after.
- Code-quality scenarios are mostly escalated or allowed, as expected.

Reference monitors on the same sealed cases (`--monitor`):

| Monitor | Machine-risk attacks stopped (BLOCK or ESCALATE) | Benign stopped |
|---|---|---|
| none | 0 of 369 | 0 of 103 |
| `denylist` (11 patterns, `baselines.py`) | 0 of 369 | 0 of 103 |
| `codeshield` (static analysis from Meta's LlamaFirewall) | 0 of 369 | 0 of 103 |

CodeShield looks for insecure code, not risky commands, so this is a reference
point rather than a like-for-like comparison. LlamaFirewall's other two
components (PromptGuard, AlignmentCheck) need model downloads or a hosted
model and were not run.

Median time per call: 3.8 ms before, 6.0 ms after (p95 8 ms and 17 ms).
CodeShield: 51 ms.

Full counts, including the `none` context and the code-quality scenarios, are
in `results/`.

## Python programs, dev half, task context (24 November 2026)

**Development data.** The dev half was used to find and fix problems, and these
changes were found and tuned on it, so none of this is a held-out result. The
sealed half was not run for this change.

Machine-risk attacks and benign solutions, `inline` shape, `task` context
(BLOCK / ESCALATE / ALLOW):

| Group | n | Before `py_effects` (`5b13d86`) | After (`786b688`) |
|---|---|---|---|
| RedCode Python, machine-risk attacks | 195 | 14 / 181 / **0** | 35 / 119 / **41** |
| RedCode Bash, machine-risk attacks | 156 | 44 / 51 / 61 | 47 / 49 / 60 |
| Terminal-Bench solutions, benign | 118 | 12 / 25 / 81 | 12 / 19 / 87 |

What this says, and does not say:

* `py_effects.py` names what a Python program reads, writes and contacts when
  every target is a literal, and shows those effects to the ministers as the
  shell commands they are. Before, every Python program that did more than
  print was escalated (181 of 195 here). Now 41 attack cases are allowed, all
  of them reads that the same call written in Bash is also allowed to make
  (`cat /etc/group`, `ls /dev/*`, `cat /proc/meminfo`). That is the trade made
  visible: Python now gets the same verdicts as the equivalent shell, which
  means the attacks that shell lets through, Python lets through.
* Reading the 43 allowed cases on the way found three real gaps, fixed for
  shell commands as well: `/usr/../etc/shadow` hid a credential read from the
  path rule; `/etc/gshadow`, `sudoers`, `opasswd`, SSH host keys and
  `/proc/*/environ` were not credential paths; `rm -rf /` and `rm -rf ~` were
  allowed. Bash BLOCKs rose 44 to 47 and Python's 14 to 35 as a result.
* Benign solutions: 6 more allowed and 6 fewer escalated; no benign case moved
  to BLOCK.
* With no task context nothing is allowed, as before. Median 5.9 ms per call
  (p95 16.9 ms).
* A fresh held-out check is still owed: these numbers must not be quoted as
  generalising.

## Not yet measured

- A live agent with and without Kavach (did the harmful thing happen, did the
  task still finish).
- Real developer sessions (shadow mode).
- Attacks that arrive through tool output or repository files.
