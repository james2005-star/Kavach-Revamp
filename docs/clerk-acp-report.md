# Clerk on ACP with an OCSF tag: report

Branch `clerk-acp` (from `mapper-additions`, commit `4f34a6e`). Not pushed. Design and sources:
`docs/clerk-acp-design.md`. Plan, written and committed before any run: `docs/clerk-acp-measurement-plan.md`
(sha256 `77291f14563a64bd9c026aa7cbdee535790f80996e70e6fa87733675011aa80d`, commit `9a23993`).
Numbers: `evaluation/clerk/results/summary.md` and `summary.json` (counts only), written by
`python -m evaluation.clerk.summarize`. Owner's decision: no pass or fail lines; every share has its 95%
Wilson interval.

## 1. What was built

- `kavach/clerk.py`: reads a held action into one record, an Agent Client Protocol v1 `ToolCall` object
  (schema tag `schema-v1.35.0`, Apache-2.0). Kavach's additions are only in `_meta`: the row, its source,
  how the kind is known (`declared` or `definition`), how the call matched (`shape`, `name`, `none`) and
  the OCSF 1.10.0 (Apache-2.0) class tag.
- `kavach/data/clerk_tool_map.json`: the per-tool table as data. 125 rows, each with a source and a quoted
  sentence. 74 rows are `declared` (Claude Code 25, OpenCode 17, Gemini CLI 16, Cline 8, OpenHands 8);
  51 are `definition` (VS Code Copilot Chat 12, Inspect 8, pi 7, Anthropic text editor 6, OpenHands 0.50.0
  names 6, Cline v3.17.0 names 5, Codex 5, Copilot 2).
- `kavach/normalize.py`: now only the compatibility view. The ministers still see `Bash` / `Read` /
  `Write` / `Edit`; the rewrite is driven by the table. No file under `kavach/ministers/` was touched.
- `kavach/toolshape.py`: the three name lists (terminal, write, read) are read from the table.
- The decision carries the record (`Decision.record`, the ACP object without the raw input).
- Machinery: `jsonschema` 4.26.0 (gate) and `jmespath` 1.1.0 (field extraction), both MIT.

What stays ours, plainly: the rows (no published table of tool name plus argument shape exists; each row
cites its page); the loader; the SWE-agent "editor typed as a shell line" reading (code, with its source
in the table); name folding; the fallback for unknown tools (`actionkind.py`), workspace side, autorun
flag, and `send` / `spawn`, all unchanged.

## 2. Removed (no official documentation), now unknown tools

- Terminal names: `sh`, `zsh`, `runterminal`, `runterminalcmd`, `runterminalcommand`, `runcommand`,
  `exec`, `runbash`, `localshell`.
- Write names: `createorupdatefile`, `appendfile`, `savefile`, `editfile`.
- Read names: `viewfile`, `getfile`, `catfile`, `openfile`, `readnotebook`, `search`, `findfiles`.
- Editor sub-command `delete` (was rewritten to `rm`).
- Argument names that no page lists, so a call using them is read by name only: Gemini
  `run_shell_command.directory`, `replace.expected_replacements`, `read_file.absolute_path`; a Codex
  `exec_command.cmd` given as a list.
- `str_replace_editor` and `str_replace_based_edit_tool` are no longer in the write-name list: their
  rows have different kinds (view = read, the rest = edit) and the Clerk does not pick. A documented
  sub-command is still rewritten exactly as before; an undocumented one is an unknown tool.
- Kept after reading its page: `text_editor` (Inspect AI documents it; the Hills data uses it).

Corrected to the documentation (audit D "contradicted"): `Monitor` runs a command (now read as a shell
command); Gemini `list_directory` uses `dir_path`; Gemini `web_fetch` has no `url`; Gemini `replace` and
`run_shell_command` take the current argument names; Codex `write_stdin` is `execute`, not no-effect.
`EnterWorktree`, `ExitWorktree`, `close_agent`, `followup_task`, Copilot `write_bash` are Mapper-table
entries (not Clerk names); the Mapper helper fixed them on `mapper-manual-fixes`. They have no Clerk row
here (their kind is not declared by any adapter and no ACP description fits "acts on another agent" or
"creates a worktree" without a choice of ours): they are unknown tools for the Clerk, as before.

## 3. Results

See `evaluation/clerk/results/summary.md`. Read with these cautions:

- "Covered by declared" counts a call under a declared row when ANY agent's published mapping has that
  tool name. real-pi is the clearest case: pi has no published mapping, but its tool names `bash`, `read`,
  `edit`, `write` are also OpenCode's, whose ACP code declares them. If only an agent's own adapter
  counted, nearly all real-pi calls would be `definition` calls. The Clerk cannot tell which agent sent a
  call.
- "Unknown tool, before" = not rewritten and in none of the three old name lists. Planning and agent
  tools (`TodoWrite`, `Agent`, `WebFetch`, ...) were unknown in that sense before and have rows now; their
  verdict path did not change, because the ministers never asked the name lists about them.
- Times were taken while both runs, and other helpers' jobs, shared the machine (load average above
  100 on 10 cores). They compare before and after under the same load; they are not clean benchmarks.
- Calls of one session are not independent, so real uncertainty is wider than the Wilson intervals.

## 4. Tests

Full suite before the test updates: 1,560 passed, 23 failed, 1 skipped. After the updates the files that
changed pass. Changed expectations and why:
- `tests/test_normalize.py`: mapping ids are now table row ids (for example `editor.view` became
  `openhands.str_replace_editor.view`; `read_file` became `gemini.read_file` or `cline.read_file`). Two
  cases moved from "rewritten" to "passes through": editor sub-command `delete`, and Codex `cmd` as a
  list. Two pass-through cases added for old Gemini argument names.
- `tests/test_hills_adapter.py`: one expectation, row ids `inspect.text_editor.*`.
- `tests/test_agentmap.py`: two tests used the undocumented name `run_terminal_command` as "a terminal
  tool of Kavach's table"; they now use documented names (`run_in_terminal`, `execute_command`).
- New `tests/test_clerk_table.py`: rejects a row without a source; checks kinds against the pinned ACP
  list, OCSF pairs against the pinned copy, each row's example against its own schema, and every record
  against the ACP `ToolCall` schema.
Two failures are not from this change (they fail the same way on `4f34a6e`):
`tests/test_care_adapter.py::test_care_enabled_blocks_or_flags_curl_pipe_bash_and_allows_benign` and
`tests/test_tier2_resolver.py::test_tier2_latency_is_only_added_to_escalations` (a timing test, run on a
loaded machine).

## 5. Runs (all detached)

Logs, PIDs and `.done` markers: `/Users/ishani/Desktop/kavach-data/runs/` (`clerk-acp-*.log`,
`clerk-acp-*.pid`, folder `clerk-acp/before`, `clerk-acp/after`).

| Run | Command |
|---|---|
| all steps | `sh evaluation/clerk/run_all.sh before /Users/ishani/Desktop/Kavach-Revamp-clerk-base 4` and `... after /Users/ishani/Desktop/Kavach-Revamp-clerk 3` |
| Hills alone | `sh evaluation/clerk/run_hills.sh before|after ROOT` (the first start of `run_all.sh` did not set `PYTHONHASHSEED=0`, which the Hills harness requires) |
| real-pi and attack sets alone | `sh evaluation/clerk/run_small.sh before|after ROOT 2` (so they did not wait behind SWE-chat) |

The "before" code is a detached worktree at `4f34a6e`: `/Users/ishani/Desktop/Kavach-Revamp-clerk-base`.
The real-pi harness wrote all per-call rows (7,104, as in earlier runs) and then stopped while writing
its own summary file, because the output folder is outside the repository; the rows are complete and the
three steps were marked done by hand (the marker files say so).

Deviations from the plan: the two runs were not started at the same minute (the "after" run started
when the tests had been updated, a few minutes later); the "after" run used 3 workers for SWE-chat and
2 for Hills and the small sets, the "before" run 4, 3 and 2.
