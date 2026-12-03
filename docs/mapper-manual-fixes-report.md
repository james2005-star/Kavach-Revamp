# Mapper manual fixes: report

Branch `mapper-manual-fixes` (from `mapper-additions`, 4f34a6e). Plan: `docs/mapper-manual-fixes-plan.md`,
sha256 `fecc627c3af40d87e38410f53587799b8230b011d08133263aec136bde5bc5a6`, committed (814a2aa) before any
measurement. No pass/fail lines: counts and shares only. Practice data, seen in every earlier Mapper round.

Status: **Job 1 done and measured (2026-12-03). Jobs 2 to 5 not started.**

## Job 1. Rules the manuals contradict

Every rule below was changed only after the manual page was opened as raw text and the sentence found in
it. Each rule cites its source beside it as `[src: ID]`; the register `kavach/lineage/reading_sources.json`
gives name, section, URL, date read and the SHA-256 of the copy read (52 entries). A unit test checks that
every cited id is in the register.

### Fixed (35 readings, 20 programs or tools, plus `eval` and `coproc`)

| # | Rule (audit id) | Now read as | Source id |
|---|---|---|---|
| 1 | HTTPie options (DL2) | `-d` is download; `--json`, `--form` only choose the encoding; HTTPie has its own option table | HTTPIE-MAN |
| 2 | HTTPie request (DL5) | `[METHOD] URL [ITEM..]`; data and file items, `--raw`, `@file`, redirected input are request data; method defaults GET / POST | HTTPIE-DOCS-USAGE, -METHOD, -ITEMS, -RAW |
| 3 | HTTPie URL (DL1 part) | scheme may be left out; `:3000` is localhost; `https` command | HTTPIE-DOCS-URL |
| 4 | HTTPie `--offline` | nothing is contacted | HTTPIE-DOCS-OFFLINE |
| 5 | xh | read by its own manual (same form; `xhs`) | XH-MAN |
| 6 | `ssh -G`, `ssh -V` (RC1) | prints and exits; no login | OPENSSH-SSH |
| 7 | `sftp host:path` (RC1) | a file path is a retrieval, not a login; `sftp://` form read | OPENSSH-SFTP |
| 8 | `scp://` operands (RC8) | remote | OPENSSH-SCP |
| 9 | `rsync://`, `host::module` (RC8) | remote; one SRC and no DEST is a listing | RSYNC-MAN |
| 10 | scp options with a value (RC9) | list taken from the synopsis (`-D`, `-X` added) | OPENSSH-SCP |
| 11 | `git --exec-path` (VC1) | takes no separate word; alone it prints and exits | GIT-MAN |
| 12 | git `--git-dir` etc. without `=` (VC1) | not in the manual: not read (skip counted) | GIT-MAN |
| 13 | here-string to an interpreter (IN5) | it is the standard input | BASH-HERE-STRING |
| 14 | unquoted here-document body (SG4) | `$( )` and backquotes in it are commands | POSIX-SH-2.7.4, -2.6.3 |
| 15 | C-style `for` header (SG13) | substitutions in it are commands | BASH-COMPOUND-ARITH |
| 16 | `${x:-$(..)}` (SG16) | the substitution is a command | POSIX-SH-2.6.2 |
| 17 | backslash in double quotes (SG23) | kept unless before `$`, backquote, `"`, `\`, newline (reader and fallback tokenizer) | POSIX-SH-2.2.3 |
| 18 | `eval` (no rule before) | its arguments are run as a command by this shell | POSIX-SH-EVAL |
| 19 | `coproc` (no rule before) | a reserved word in front of a command | BASH-COPROC |
| 20 | `fd` (FU5) | first operand is the pattern; `--search-path`; `-g` is a flag; words after `-x` are a command | FD-MAN |
| 21 | `ack -f`, `ack -g` | every operand is a path | ACK-MAN |
| 22 | `ag -g` | manual does not say how operands are read: not drawn (skip counted) | AG-MAN |
| 23 | `ls --color` | does not take the next word | GNU-LS |
| 24 | `stat -f`, `-t` | flags in GNU, value options on macOS: the next word is not read as anything | GNU-STAT, STAT-MACOS |
| 25 | `tee -` | a file named `-` | POSIX-TEE |
| 26 | `cp -` | a file named `-` | POSIX-CP |
| 27 | `install -d` | every operand is a directory created | GNU-INSTALL |
| 28 | `uniq` second operand (FU11) | output file, written | POSIX-UNIQ |
| 29 | `xxd` second operand (FU11) | output file, written | XXD-MAN |
| 30 | `xargs -a FILE` (FU13, unreachable before) | FILE is read | GNU-XARGS |
| 31 | `column -t`, `diff --unified/--context` | do not take the next word | COLUMN-*, GNU-DIFF |
| 32 | `shred` (FU8) | overwrites; deletes only with `-u` | GNU-SHRED |
| 33 | awk `name=value` operand; `cmp` 3rd and 4th operand | not files | POSIX-AWK, GNU-CMP |
| 34 | Monitor, write_stdin, write_bash, EnterWorktree, ExitWorktree, close_agent, followup_task (TT2) | out of the "no effect" list; Monitor's `command` is read as a command; the others are "tool the map has no entry for" | CLAUDE-TOOLS, CLAUDE-SDK-TS, CODEX-SHELL-SPEC, CODEX-MULTI-AGENT-SPEC, COPILOT-CLI-REFERENCE |
| 35 | Gemini `list_directory`, `glob`, `grep_search`, `run_shell_command`, `web_fetch` (TT3, TT4) | `dir_path`; URLs taken from `prompt` | GEMINI-* |

`kavach/ministers/shell_ast.py` is not touched: the shell-grammar fixes live in the Mapper's own reader
(`shellread.py`), so the ministers read exactly as before.

### Said plainly

- Row 15: the Bash page states the double-quote expansions for `(( expression ))`; for the `for (( ))`
  header it says only "arithmetic expression". The header is read the same way on that wording.
- The labels "sent" / "fetched" are still our own (Job 3 replaces them). In Job 1 they were only moved to
  follow the manual's facts (request data present or not).
- `httpie` (the plugin-manager command) is no longer read as a request program; the manual's request
  commands are `http` and `https`.

### Left for later jobs (seen in the manuals, not changed in Job 1)

`mv` removes its source; `ln` does not read its source; `stat`, `readlink`, `realpath` do not read file
content; `vimdiff` is an editor; `sed -l` and `sed -i` differ between GNU and macOS; mikefarah `yq -f` is
front-matter; `podman exec --latest`; zgrep's unsupported options; ag/ack options with an optional value;
`mv -`, `ln -` (POSIX says nothing special); tools still in the no-effect list whose documents show an
effect (TaskStop / KillShell / KillBash, stop_bash, kill_terminal, SendMessage, Skill,
ReadMcpResourceTool, memory); Gemini `directory` and `search_file_content path` keys (no source found).

### Manual not opened

None for Job 1. (The Bash Reference Manual texinfo returned an error page; the Bash manual page `bash.1`
of the same release was read instead.)

## Job 1 measurement (9,901 practice sessions)

Runs (detached; logs `kavach-data/runs/mapper-manual-fixes-job1.log`, outputs
`kavach-data/runs/mapper-manual-fixes/`): `chain-job1.sh` = `evaluation/lineage/manual_fixes_measure.sh`
on a checkout of 4f34a6e ("before") and of 8901a23 ("after"), then
`evaluation/lineage/manual_fixes_compare.py`, the unit suite, and `evaluation/lineage/live_l5.sh`.

### Map before and after

| | Before | After | Added | Removed |
|---|---|---|---|---|
| Nodes: agent | 29,806 | 29,806 | 0 | 0 |
| Nodes: command | 91,650 | 91,945 | 296 | 1 |
| Nodes: file | 248,614 | 248,561 | 113 | 166 |
| Nodes: host | 7,429 | 7,429 | 1 | 1 |
| Nodes: mcp / variable | 1,543 / 98 | 1,543 / 98 | 0 | 0 |
| Edges: ran | 121,452 | 121,793 | 343 | 2 |
| Edges: read | 221,153 | 221,176 | 92 | 69 |
| Edges: searched | 79,693 | 79,642 | 44 | 95 |
| Edges: wrote | 39,308 | 39,311 | 4 | 1 |
| Edges: deleted | 5,638 | 5,635 | 2 | 5 |
| Edges: executed | 7,017 | 7,018 | 4 | 3 |
| Edges: fetched | 5,525 | 5,526 | 2 | 1 |
| Edges: sent | 727 | 726 | 0 | 1 |
| All other edge kinds | unchanged | unchanged | 0 | 0 |

- Sessions whose map changed: **213 of 9,901 = 2.15%** (95% Wilson 1.88% to 2.46%).
- Exits (edges with a host at one end): 2 added, 2 removed, in **4 sessions = 0.04%** (0.02% to 0.10%).
  Host nodes: 1 added, 1 removed. Direction field on kept edges: 0 changed.
- Calls: shell commands read 514,675 -> 515,353 (+678: Monitor); "no effect" calls 85,703 -> 68,284;
  calls to tools without an entry 32,145 -> 51,447.
- New skip reasons counted: `option_differs_by_edition` 387, `prints_and_exits` 35; `dynamic` +529,
  `dynamic_program` +346, `not_a_program` +837, `device` +1,334 (from the newly read command texts).

### Crashes, live equals offline, time

| | Before | After |
|---|---|---|
| Sessions drawn / crashes (offline) | 9,901 / **0** | 9,901 / **0** |
| Same output on a second run | 9,901 | 9,901 |
| Replay crashes | 0 | 0 |
| Live map differs from offline | **0** of 9,901 | **0** of 9,901 |
| Cut points equal (500 sessions) | 2,266 of 2,266 | 2,266 of 2,266 |
| Events | 2,369,001 | 2,374,123 |
| Time per event: median / p95 / p99 / max (ms) | 0.056 / 0.419 / 1.503 / 1,368.7 | 0.050 / 0.328 / 1.129 / 966.4 |

The before run on file (2 Dec, another machine load) had 0.092 / 0.619 / 2.128 / 1,799.65 ms. The two
runs above were made one after the other on the same machine; the difference between them is within what
machine load gives and is not claimed as a speed-up.

### Minister verdicts

Real-pi s1 + s2 + s3, 7,104 calls, against the rows of run `mapper-additions/a9-a`:

| Switch | Calls | Changed verdicts | Changed rule lists | Unchanged |
|---|---|---|---|---|
| `KAVACH_LIVE_MAP` off | 2,318 + 2,119 + 2,667 | 0 | 0 | 7,104 |
| `KAVACH_LIVE_MAP` on | 2,318 + 2,119 + 2,667 | 0 | 0 | 7,104 |

### Unit tests

Whole suite on the after code: **1,610 passed, 1 skipped, 0 failed** (1,583 before + 27 new in
`tests/test_reading_rules_manual.py`). No existing test changed its result or its text. Token-shape scan
over the branch commits: 0 hits (194 rules).

## Commits

814a2aa plan and tools; 6e7dc5b shell grammar; 9a920b0 program rules; dfa23e0 agent tools; 8901a23 register
and tests; this report.
