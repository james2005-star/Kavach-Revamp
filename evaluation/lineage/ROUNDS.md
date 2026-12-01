# Agent-map improvement rounds (counts only)

All data is the **dev half** (SWE-chat `split_manifest_v1.csv`, `half == dev`) plus the crispwisp
development fixture. No sealed session was opened. These are development numbers: the fixes were made
after looking at this same data, so every number here is **FITTED** (same data, after fixing what we saw),
never a headline. Reports and drawings: `kavach-data/agentmap-runs/` (outside git).

**Round set** (rounds 0–3): 61 crispwisp sessions + 546 SWE-chat dev sessions = 607. The SWE-chat part was
all 46 dev sub-agent sessions downloaded at that time, plus a seeded random sample (seed 1) of 500 dev
single-agent sessions from the files downloaded so far. No SWE-chat sub-agent transcript files had arrived yet.

How to read the junk numbers:
- **junk v1 (strict):** the file node's raw word fails the general path-shape test (no `/`, no extension,
  not a dotfile, not a well-known project file, or it has a space, quote, glob or shell character).
- **junk v2:** the same test, but absolute paths may hold spaces and brackets (real folders such as
  `Application Support`, `[id]`) and Windows paths count. v2 was added in round 2, and round 1 was re-measured with it.
- **shell-only:** file nodes that come only from shell parsing and never appear as a structured path
  argument. This is an upper bound, not a junk count: `cat package.json` is a real file that is often read only through the shell.

## Round 0: original prototype (`kavach-data/tools/agentmap.py`), Claude-format sessions only (461)

The prototype reads only the native Claude layout. Its graphs store no raw word, so its junk number is
**approximate**: the session's working folder is cut from each path before the shape test.

| Check | Value |
|---|---|
| Sessions with a drawn sub-agent | 0 (no inline-progress, workflow or external sub-agent support) |
| Spawn calls with a child id | 1,070 of 1,129 (94.8%) |
| Junk, approx. v1 / v2 | 17.06% / 14.39% of 9,004 file nodes |
| Shell-only file nodes | 39.3% |
| Tool calls not understood ("other") | 2,654 of 36,533 (7.3%) |
| Deterministic | 461 / 461 |
| Time | 5.2 s total, median 4.7 ms per session |

## Rounds 1–3: new drawer, same 607 sessions

| Check | Round 1 | Round 2 | Round 3 |
|---|---|---|---|
| Crashes | 0 | 0 | 0 |
| Formats read | claude 461, codex 73, opencode 49, cursor 9, copilot 8, hooklog 1, unknown 6 | + gemini 5, unknown 1 | same |
| Sessions with more than one agent | 138 | 138 | 138 |
| Spawn calls | 1,208 | 1,208 | 1,208 |
| … with child id | 1,119 (92.6%) | 1,157 (95.8%) | 1,157 (95.8%) |
| … without child id | 89 | 51 (27 failed call, 9 no result, 10 workflow with no files, 5 other) | 51 |
| … child trace present / absent | 486 / 633 | 486 / 671 | 486 / 671 |
| Orphan sub-agent traces | 0 | 0 | 0 |
| Async spawn with no report found | 0 | 0 | 0 |
| File nodes | 14,869 | 14,768 | 14,952 |
| Junk v1 (strict) | 668 (4.49%) | 585 (3.96%) | 612 (4.09%) |
| Junk v2 | 266 (1.79%) | 188 (1.27%) | 215 (1.44%) |
| Junk v2, Claude-format only (461) | 157 (1.29%) | — | 84 (0.70%) |
| Junk v2, approx. method as round 0 (Claude only) | 5.46% | — | 4.89% |
| Shell-only file nodes | 37.8% | 37.4% | 38.2% |
| Other tool calls | 1,255 (1.94%) | 1,255 (1.94%) | 1,255 (1.92%) |
| Tool calls drawn from code-mode cells | 0 | 0 | 585 |
| Duplicate tool_use copies skipped | 338 | 338 | 338 |
| Bad JSON lines | 2 | 2 | 2 |
| Shell commands: bashlex / chunked / fallback / failed | 28,848 / 112 / 198 / 5 | same | 29,408 / 113 / 198 / 5 |
| Deterministic (two runs, sha256) | 607 / 607 | 607 / 607 | 607 / 607 |
| Time: total / median / p95 / max per session | 18.4 s / 9 ms / 113 ms / 0.78 s | 18.4 s / 9 ms / 114 ms / 0.78 s | 18.5 s / 9 ms / 113 ms / 0.77 s |
| Speed, peak memory (max) | 49 MB/s, 113 MB | 49 MB/s, 113 MB | 49 MB/s, 113 MB |

### What changed in each round (general rules; each has a unit test in `tests/test_agentmap.py`)

**Before round 1** (found on crispwisp while building):
- bashlex through Kavach's `ast_parse`, then chunk fallback.
- Per-program argument roles: grep, sed, awk, jq, find, curl, cp and others.
- Safe line chunks that never split inside quotes.
- `$((…))` is arithmetic, not a command.
- Reserved words are skipped.
- Workflow-run sub-agents (`subagents/workflows/<runId>/`).
- Inline `agent_progress` sub-agents.
- Format adapters.

**Round 2:**
- Interpreter scripts must look like files (`bun install` and `bun run lint:fix` are not scripts).
- `command -v` runs nothing.
- `jq --args` values are not files.
- `find` expressions are read from the raw words.
- Windows paths are never joined onto a POSIX working folder.
- Team-mate spawns (`agent_id`) and Codex spawn results (`{"agent_id"}`) give child ids.
- Gemini CLI documents are read.
- Unlinked spawns are split into failed / no result / workflow with no files.

**Round 3:**
- Literal `tools.<name>({...})` calls inside Codex code-mode cells are drawn (basis `code-parse`, evidence only).
- Template strings with `${}` are not trusted.
- Inner calls with missing arguments are skipped.
- Junk rose by 27 here because the newly drawn inner commands search bare folder names (`rg x src`).

## Round 4: whole downloaded dev half (9,840 SWE-chat dev sessions + 61 crispwisp = 9,901)

Same code as round 3, plus one new rule:
- If a sub-agent's spawn call is not in the log (for example, it was made before a resume), but a
  task-notification naming the child is, then a `reported` edge is drawn. The child still counts as an orphan.

The SWE-chat download had finished by this round, so the 59 dev sub-agent transcript files (17 sessions,
listed in `subagent_tasks.parquet`) are included. No sealed session was opened.

| Check | Value |
|---|---|
| Crashes | 0 |
| Formats read | claude 7,299; codex 1,037; opencode 936; cursor 210; copilot 209; pi 68; gemini 48; hooklog 26; unsupported 68 |
| Sessions with more than one agent drawn | 1,751 |
| Spawn calls | 21,378 |
| … with child id | 19,897 (93.1%) |
| … without child id | 1,481 (357 failed calls, 354 no result, 196 workflow runs with no files, rest mostly Codex `spawn_agent` results that give no id) |
| … child trace present / absent | 6,110 / 13,787 (most children were never logged inline and have no separate file) |
| Spawn link by group: Claude sub-agent sessions / Claude single / Codex / OpenCode | 97.0% / 96.4% / 52.7% / 99.1% |
| Orphan sub-agent traces | 23 (21 of them linked back through a task-notification) |
| Async spawns with no report found | 5 |
| File nodes | 249,163 |
| Junk v2 / v1 (strict) | 3,874 (1.55%) / 9,424 (3.78%); Codex alone 5.55% v2 |
| Shell-only file nodes | 40.6% |
| Other tool calls | 31,618 (2.73%): mostly Codex code-mode `exec` cells (22,181), then `search_replace`, `run_terminal_command`, `js` |
| Duplicate tool_use copies skipped | 15,073 |
| Bad JSON lines | 2 |
| Shell commands: bashlex / chunked / fallback / failed | 510,094 / 2,508 / 2,011 / 62 |
| Deterministic (two runs, sha256) | 9,901 / 9,901 |
| Time: build total / median / p95 / max | 396 s / 11 ms / 141 ms / 8.0 s per session; 16.8 GB at 42 MB/s |
| Peak memory (one session, tracemalloc) | max 167 MB |

## Round 5: new shell reader (same 9,901 sessions)

The shell reading moved from the old parser to `kavach.ministers.shell_ast` (tree-sitter-bash), through
`shellread.py`. Marks were written before the change; full report: `docs/mapper-cleanup-report.md`.

| Check | Round 4 | Round 5 |
|---|---|---|
| Crashes / deterministic | 0 / 9,901 | 0 / 9,901 |
| File nodes | 249,163 | 248,614 |
| Junk v2 / v1 (strict) | 3,874 / 9,424 | 3,747 / 9,297 |
| Command nodes | 107,828 | 91,650 |
| Command names that are not plain lower-case (upper bound on odd names) | 6,931 | 394 |
| Host nodes | 5,102 | 5,662 |
| File nodes with an exact basis | 147,914 | 147,914 |
| Spawn calls with child id | 93.07% | 93.07% |
| Shell commands: full tree / in pieces / tokenizer only / failed | 510,094 / 2,508 / 2,011 / 62 | 514,032 / 134 / 449 / 60 |
| Time: median / p95 / max per session | 11 ms / 141 ms / 8.0 s | 8.4 ms / 87 ms / 2.6 s |

Known losses: `$( )` inside an unquoted here-document body, and commands inside a single-quoted remote
command string, are no longer read (see the report).

## Still failing (next round)
- **Missing child traces.** Most spawned children have no trace in the data (13,787). This is a data gap, not a parser bug.
- **Codex spawn ids.** About half of Codex `spawn_agent` calls get no child id: their results give only a nickname or nothing.
- **Code-mode cells.** Only literal `tools.*` calls inside Codex `exec`/`js` cells are drawn. Other code in these cells (browser automation, file I/O in JavaScript) is not.
- **Missing tool names.** Tools that are not yet in the name tables: `search_replace`, `run_terminal_command`, `PowerShell`, `runTests`.
- **Bare folder names count as junk.** Most of the remaining junk v2 is bare folder names given to search or list commands (`rg x src`). These are real folders that the shape test counts as junk. A smaller part is shell words that are not files.
- **Shell parser gaps.** In 60 commands nothing could be read. 583 commands are not fully read by the reader; most are PowerShell or other text that is not POSIX shell.
- **Unsupported formats.** Kimi Code and Project Runner logs (68 sessions with tool calls in an unread format).
