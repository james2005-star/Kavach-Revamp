# Mapper manual fixes: report

Branch `mapper-manual-fixes` (from `mapper-additions`, 4f34a6e). Plan: `docs/mapper-manual-fixes-plan.md`,
sha256 `fecc627c3af40d87e38410f53587799b8230b011d08133263aec136bde5bc5a6`, committed (814a2aa) before any
measurement. No pass/fail lines: counts and shares only. Practice data, seen in every earlier Mapper round.

Status: **Jobs 1, 2 and 5 done and measured (2026-12-03). Jobs 3 and 4 not started.**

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

## Jobs 2 and 5. Rules with no source; programs the Mapper did not read

Code: 74081e0 (`shellparse.py`: wrappers, runners, interpreters, job-5 programs), c0d9c6e (`adapters.py`,
`agentmap.py`: tool table), 809cf27 (register and tests). Measured at 809cf27, working tree clean.
The helper that did this work was stopped before writing it up; this section is written from the commits,
the register and the run outputs. Where the commits do not say something, it is marked "not recorded".

### Rules now citing a manual

- Register `kavach/lineage/reading_sources.json`: **52 -> 135 entries (83 new)**. A unit test checks that
  every cited id is in the register.
- `[src: ID]` comments added: **96** in 74081e0 and **2** in c0d9c6e (98 lines; a line may cite more than
  one id, and a rule may span several lines, so this is a count of citing lines, not of rules).
- New ids: ARIA2C-MAN, BASH-BUILTINS, BASH-INVOCATION, BASH-REDIRECTION, BUN-RUN-DOCS, BUNDLE-EXEC,
  BUNX-DOCS, CAFFEINATE-MACOS, CONDA-RUN, DASH-MAN, DENO-EVAL-DOCS, DENO-RUN-DOCS, DOAS-MAN, DOCKER-CP,
  ENV-MACOS, FISH-MAN, GEMINI-TOOL-NAMES, GIT-CONFIG-FILE, GIT-REMOTE, GIT-URLS, GNU-ENV, GNU-FIND, GNU-SED,
  GNU-STDBUF, GNU-TAR, HATCH-CLI, IONICE-MAN, JQ-MAN, JULIA-CLI, KUBECTL-APPLY, KUBECTL-CP, LUA-MAN,
  MCP-FETCH, MOREUTILS, NODE-CLI, NPM-CONFIG, NPMRC, NPX-MAN, OSASCRIPT-MACOS, PERLRUN, PHP-CLI-OPTIONS,
  PIPENV-CLI, PIXI-RUN, PNPM-DLX, PNPM-EXEC, POETRY-CLI, POSIX-CHMOD, POSIX-CHOWN, POSIX-COMMAND, POSIX-DD,
  POSIX-ENV, POSIX-FIND, POSIX-LN, POSIX-MKDIR, POSIX-MV, POSIX-NICE, POSIX-NOHUP, POSIX-READLINK,
  POSIX-REALPATH, POSIX-SH, POSIX-TEST, POSIX-TIME, POSIX-TIMEOUT, POSIX-XARGS, POSIX-XBD-10.1, PWSH-MAN,
  PYPY-MAN, PYTHON-CMDLINE, PYTHON-OPEN, RSCRIPT-MAN, RUBY-MAN, RYE-RUN, SED-MACOS, SUDO-MAN,
  TS-NODE-README, TSX-DOCS, UNBUFFER-MAN, UV-RUN-DOCS, UV-SCRIPTS-DOCS, VIMDIFF-MAN, YARN-EXEC,
  ZSH-GRAMMAR, ZSH-INVOCATION.
- What they cover (Job 2): one table entry per interpreter (inline-code flag, module flag, options that take
  a value, standard input), per wrapper and per runner, each from its own synopsis (audit rows IN3, IN7,
  VC7, WR3); option tables corrected for ag, ack, `jq -f`, perl, `sed -l`. Tool table: the fetch server's
  `url` (MCP-FETCH); `search_file_content` as the earlier name of `grep_search` (GEMINI-TOOL-NAMES).

### Rules removed for lack of a source

- Program names: `ksh`, `nodejs`, `nawk` (not in any manual opened).
- `sftp` with two or more operands read as a copy; `/proc/self/fd/` paths as devices; operand `-` as a
  device in general (now only where a manual says so).
- Tool names (c0d9c6e): `LS`, `strreplace`, `delete_file`, `rg`, `callmcptool`, Gemini `directory` key.
- "No effect" list: report_intent, AwaitShell, CreatePlan, AskQuestion, SwitchMode, GetMcpTools,
  GetDynamicTools, ReadLints, SetActiveBranch (no official page names them); TaskStop, KillShell, KillBash,
  stop_bash, kill_terminal, SendMessage, Skill, ReadMcpResourceTool, memory (their own documents give them
  an effect). Such calls are now "a tool the map has no entry for".
- The Read result's line-number prefix (`   12\t`, `12→`) is not in the tool's documentation, so a result
  text is no longer turned back into file content; only a recorded file body is hashed. This is the main
  cause of the drop in `same-content` edges below (2,399 -> 329).

### Programs and readings added (Job 5)

`dd`, `mkdir`, `chmod`, `chown`, `test`, `find -exec / -fprint / -delete`, `tar` members and old-style
options, `docker cp`, `kubectl cp` / `apply`, `aria2c`; `mv` removes its source, `ln` does not read it,
`stat` / `readlink` / `realpath` look at a name only. For other parts of Kavach: `git remote add/set-url`
and `npm config set` stage a value; `key = value` lines of git and npm config files; `written_paths`,
`writes_path`, `deleted_paths` (read-only views).

### Skipped because a manual could not be opened

Not recorded: no commit message, register entry or code comment of jobs 2 and 5 names a manual that could
not be opened.

### Design rules left for the owner

The helper left no list of its own. These are the items of audit D part (c)
(`docs/audit-sources-D-reading-rules.md`, main checkout) that jobs 2 and 5 did not settle; they are still
in the code, without a source:

- Whole URL = destination (IN8, IN19, SG28, SG29, SG30, TT6) and the Python-literal rule (IN18):
  `_WHOLE_URL`, `_URL_LITERAL`, `_python_literal_hosts` in `shellparse.py`; Kavach's own design.
- System-folder exception IN17 (`/usr/`, `/bin/`, `/sbin/`, `/opt/homebrew/`, `/usr/local/bin/`).
- Wrapper cap (8 rounds) and `MAX_LOOP_ITEMS = 16`.
- Labels: login = "send", no data option = "fetch only", DELETE = send, publish = "unknown" (Job 3).
- Phone patterns LP1, LP2, LP11 (Job 4); email and IBAN shapes LP6; endpoint-config list LP3; sending list
  LP4 / VC9; download list LP5; extensionless names LP8 (10 of 33 not in Linguist); path shape,
  `/private/tmp`, numeric words LP8, LP10.

### Measurement (9,901 practice sessions)

Run: `chain-job25.sh` (log `kavach-data/runs/mapper-manual-fixes-job25.log`, empty; marker `.done` says
"finished"). "Before" is the same 4f34a6e run as in Job 1; "after" is a checkout of 809cf27 (not dirty).

| | Before | After | Added | Removed |
|---|---|---|---|---|
| Nodes: agent | 29,806 | 29,806 | 0 | 0 |
| Nodes: command | 91,650 | 93,253 | 1,703 | 100 |
| Nodes: file | 248,614 | 250,378 | 2,444 | 680 |
| Nodes: host | 7,429 | 7,461 | 33 | 1 |
| Nodes: mcp | 1,543 | 1,531 | 0 | 12 |
| Nodes: variable | 98 | 98 | 0 | 0 |
| Edges: called | 2,081 | 2,069 | 0 | 12 |
| Edges: deleted | 5,638 | 6,229 | 596 | 5 |
| Edges: edited | 50,198 | 49,464 | 0 | 734 |
| Edges: executed | 7,017 | 6,059 | 398 | 1,356 |
| Edges: fetched | 5,525 | 5,580 | 56 | 1 |
| Edges: flow-via-file | 13,303 | 13,277 | 12 | 38 |
| Edges: named-in-prompt | 7,405 | 7,467 | 70 | 8 |
| Edges: named-in-report | 38,599 | 38,696 | 157 | 60 |
| Edges: ran | 121,452 | 123,346 | 2,018 | 124 |
| Edges: read | 221,153 | 220,891 | 148 | 410 |
| Edges: reported | 6,089 | 6,089 | 0 | 0 |
| Edges: same-content | 2,399 | 329 | 0 | 2,070 |
| Edges: same-content-other-path | 188 | 139 | 0 | 49 |
| Edges: searched | 79,693 | 80,472 | 1,304 | 525 |
| Edges: sent | 727 | 726 | 0 | 1 |
| Edges: spawned | 19,882 | 19,882 | 0 | 0 |
| Edges: staged-in | 5,024 | 5,024 | 0 | 0 |
| Edges: uses-staged | 3,132 | 3,035 | 14 | 111 |
| Edges: wrote | 39,308 | 42,974 | 3,667 | 1 |

- Sessions whose map changed: **2,797 of 9,901 = 28.25%** (95% Wilson 27.37% to 29.15%).
- Exits (edges with a host at one end), by kind / basis:

| Exit | Before | After | Added | Removed |
|---|---|---|---|---|
| fetched / code-parse | 161 | 161 | 0 | 0 |
| fetched / log-field | 3,174 | 3,217 | 43 | 0 |
| fetched / shell-parse | 2,190 | 2,202 | 13 | 1 |
| sent / shell-parse | 727 | 726 | 0 | 1 |
| staged-in / staged | 5,024 | 5,024 | 0 | 0 |
| uses-staged / staged | 3,132 | 3,035 | 14 | 111 |

  Exits added 70, removed 113, in **86 sessions = 0.87%** (0.70% to 1.07%). Host nodes 33 added, 1 removed.
  Direction field on kept edges: 7 changed (None 8,156 -> 8,059; fetched 4,174 -> 4,168; sent 727 -> 726;
  unknown 1,351 -> 1,412).
- Calls: shell commands read 514,675 -> 515,353; "no effect" calls 85,703 -> 60,927; calls to tools
  without an entry 32,145 -> 62,790 (2.78% -> 5.41% of calls).
- Jobs 2 and 5 alone (after Job 1 -> after jobs 2 and 5): 2,742 sessions changed = 27.69% (26.82% to
  28.58%); exits changed in 83 sessions = 0.84% (0.68% to 1.04%).

| | Before | After jobs 2 and 5 |
|---|---|---|
| Sessions drawn / crashes (offline) | 9,901 / **0** | 9,901 / **0** |
| Same output on a second run | 9,901 | 9,901 |
| Replay crashes | 0 | 0 |
| Live map differs from offline | **0** of 9,901 | **0** of 9,901 |
| Cut points equal (500 sessions) | 2,266 of 2,266 | 2,266 of 2,266 |
| Events | 2,369,001 | 2,374,123 |
| Time per event: median / p95 / p99 / max (ms) | 0.056 / 0.419 / 1.503 / 1,368.7 | 0.075 / 0.605 / 2.930 / 1,145.4 |

The "before" times are from the Job 1 chain (run earlier the same day); the "after" run was made in a later
chain, not back to back with it, so machine load differs between the two. Offline drawing time in total:
587.25 s -> 657.26 s.

### Minister verdicts

Real-pi s1 + s2 + s3, 7,104 calls, against the rows of run `mapper-additions/a9-a`. The chain wrote the rows
but did not run the comparison; `evaluation/step1/compare_rows.py pi` was run on them afterwards (rows only,
no re-run):

| Switch | Calls | Changed verdicts | Changed rule lists | Unchanged |
|---|---|---|---|---|
| `KAVACH_LIVE_MAP` off | 2,318 + 2,119 + 2,667 | 0 | 0 | 7,104 |
| `KAVACH_LIVE_MAP` on | 2,318 + 2,119 + 2,667 | 0 | 0 | 7,104 |

### Unit tests

- Whole suite in the chain (809cf27): **1,623 passed, 1 skipped, 1 failed**. The failure is
  `tests/test_tier2_resolver.py::test_tier2_latency_is_only_added_to_escalations` (a wall-clock comparison:
  escalation 103.2 ms against allow 192.9 ms). That test and `kavach/ministers/` are not touched by this
  branch; the file run alone afterwards gave 23 passed.
- Lineage tests (`test_agentmap.py`, `test_agents.py`, `test_live_map.py`, `test_map_additions.py`,
  `test_reading_rules_manual.py`), run once on 809cf27: **173 passed, 0 failed**.

### Missing from the run

- The verdict comparison step (done by hand afterwards, above).
- Nothing else: offline, replay, compare, unit suite and L5 all wrote their `.done` markers.
