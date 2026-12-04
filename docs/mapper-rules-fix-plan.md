# Mapper reading rules: contradicted and no-source rows, after the earlier fixes (plan)

Written 2026-12-04, before any code change or measurement. Branch `mapper-rules-fix`, cut from `kavach-joined`
at b8197bf (which holds mapper-manual-fixes, the text_editor change and the ssh / smbclient / xfreerdp host
change). Owner decisions followed: 3 Dec, "the 34 rules that go against their manual: FIX to the manual,
manual cited beside each rule"; "the 91 rules with no source: SOURCE OR REMOVE (look once more for a manual;
cite it if found; otherwise remove the rule and the map says cannot tell)".

## 1. Where the numbers come from

- The audit counted **598 finer rows** in six group files (main checkout, `docs/audit-sources-D-*.md`):
  290 supported, 163 partly, 91 not found, 34 contradicted, 20 "manual has it, code does not".
- The work-log line "24 contradicted and 80 no-source" (2 Dec) was a running total after **five of the six**
  lookups (file utilities and containers were still out). It is not a later count. The full count is 34 / 91.
- This plan takes every one of the 34 + 91 group rows and states, for each, what the code on b8197bf does
  today. "Checked today" means a probe through `parse_shell` or a read of the code on this branch.

## 2. The 34 contradicted rows today

| Group | Rows | In the Mapper | Status on b8197bf |
|---|---|---|---|
| downloaders | H4, H5 (HTTPie `-d`, `--json`, request items, piped input) | yes | changed by mapper-manual-fixes; probe today: `http -d URL` fetch, `http URL a=b` send, `echo x \| http POST URL` send |
| remote | R11 (`sftp host:/file`), R16 (`ssh -G`), R19 (`scp://`, `rsync://`) | yes | changed; probe: fetch, prints-and-exits skip, remote host drawn |
| vcs | 4 (`git --exec-path`) | yes | changed; probe: prints-and-exits skip |
| interpreters-shell | 8 here-string, 16 eval, 48 C-style for header, 66 unquoted here-document, 75 backslash in double quotes, 83 `${x:-$(..)}`, 105 coproc | yes | changed; probe: each inner `curl` now drawn |
| files-containers | D15 `ag -g`, D17/D18 `ack -f/-g`, D36 fd, D39 `ls --color`, D41 `tee -`, D45 `cp -`, D49 `install -d`, D80 uniq, D81 `stat -f/-t` | yes | changed; probe matches the manual for each (`ag -g`: operands not drawn, the manual does not say how they are read) |
| agent-tools | 7 in AD.NO_EFFECT (Monitor, write_stdin, write_bash, EnterWorktree, ExitWorktree, close_agent, followup_task); 2 in AD.GENERIC_MAP (Gemini `list_directory` dir_path, `web_fetch` prompt) | yes | changed (out of NO_EFFECT; `dir_path`; URLs from `prompt`) |
| agent-tools | NZ.MAPPINGS (Gemini `replace` / `run_shell_command` keys), NZ.editor.commands (`delete`) | **no**: `kavach/normalize.py`, the ministers' input normaliser | not changed; changing it changes minister verdicts. Left for the owner. |

So: **32 of 34 already follow the manual in the Mapper; 0 Mapper rows still contradict it; 2 rows are outside the
Mapper.** What the 32 still lack is the manual's own words: the register `reading_sources.json` holds a
paraphrase ("states") and a hash of a copy that was not kept. Step 2 below adds the quotes.

## 3. The 91 no-source rows today

### 3.1 Already sourced or removed before this branch (32 rows; checked today)

| Group | Row | Now |
|---|---|---|
| downloaders | H2 `xh`, `httpie` names | xh by XH-MAN; `httpie` no longer read as a request program |
| remote | R10 `sftp` with two operands read as a copy | removed |
| remote | R27 `ssh $TARGET` | ssh(1) says ssh connects to the destination; an unread destination is its own `?` node per call (cannot tell which host) |
| vcs | 6 `git --super-prefix` takes a value | no rule names the option any more |
| vcs | 21 runners, 22 bun / deno / tsx sub-commands | UV-RUN-DOCS, POETRY-CLI, PIPENV-CLI, PNPM-EXEC, YARN-EXEC, BUNDLE-EXEC, CONDA-RUN, PIXI-RUN, HATCH-CLI, RYE-RUN, BUN-RUN-DOCS, DENO-RUN-DOCS, TSX-DOCS, TS-NODE-README |
| vcs | 28 `npm run build -- --base=/x` contacts nothing | a test expectation, not a rule (no URL in it) |
| interpreters-shell | 10, 22, 23 (sub-commands, wrappers, runners) | each wrapper and runner cites its synopsis |
| interpreters-shell | 102 device names and `-` | NULL_DEVICES cite POSIX-XBD-10.1 and BASH-REDIRECTION; `-` only where a manual says so |
| files-containers | D50 rsync local copy | RSYNC-MAN `SRC... [DEST]` |
| files-containers | D92 zip / unzip | no rule in the code (manual-has-it row) |
| files-containers | D96 `xargs -a` | GNU-XARGS |
| files-containers | D114 command given to a container: files not drawn | docker / podman exec SUPPORTED (D97, D98); the inner command's hosts come from that program's own rule; its files are "cannot tell" |
| agent-tools | CLAUDE_MAP `LS`; NO_EFFECT report_intent, kill_terminal, AwaitShell, CreatePlan, AskQuestion, SwitchMode, GetMcpTools, GetDynamicTools, ReadLints, SetActiveBranch; GENERIC_MAP strreplace, delete_file, rg, callmcptool | removed (17 rows counted with the two below) |
| agent-tools | GENERIC_MAP `fetch`, `search_file_content` | MCP-FETCH, GEMINI-TOOL-NAMES |

### 3.2 Still without a source, in the Mapper (42 rows) - the work of this branch

| # | Group / row | Rule | Plan |
|---|---|---|---|
| 1 | downloaders O1 | an agent fetch tool's call is a retrieval (direction "fetched") | quote each tool's own page (Claude Code WebFetch, Gemini web_fetch, Copilot web_fetch, VS Code fetch_webpage, OpenCode webfetch, MCP fetch); a name with no page saying it fetches: direction "unknown" |
| 2 | downloaders G1 | `--opt=value` is option plus value | GNU / glibc getopt_long documentation; else remove |
| 3 | downloaders G2 | bundled short flags (`-sLo f`, `-oFILE`) | POSIX XBD 12.1 / 12.2 Utility Syntax Guidelines; else remove |
| 4 | interp 12 (IN8) | a whole URL given to a script is a host contacted | no manual can state it: **remove** |
| 5 | interp 25 | at most 8 wrappers peeled | a limit of ours: **remove** (the loop ends anyway: each round drops a word) |
| 6 | interp 33 (IN19) | node / perl / other non-Python program text: a quoted whole URL is a host | no source: **remove** (Python's parser rule IN18 is a PARTLY row, listed in §5) |
| 7 | interp 34 | what counts as a URL | RFC 3986 (scheme grammar, Appendix C delimiters) and the IANA URI scheme registry; what is not covered stays listed in §5 |
| 8 | interp 78 | `$"..."` read like a double-quoted string | bash(1) "QUOTING" (locale translation); else remove |
| 9 | interp 94 | assignment names `[A-Za-z_][A-Za-z0-9_]*`, `+=` | POSIX XBD "Name"; bash(1) `+=` |
| 10 | interp 106 | a first word that "does not look like a program name" or is numeric is not a program | POSIX 2.9.1.1 makes the first word the command name; **remove** the shape test, keep only the reserved words (sourced, SG1) |
| 11 | files D07 | zgrep reads like grep | gzip's zgrep(1); else remove zgrep |
| 12 | files D28 | gawk, mawk read like awk | gawk(1), mawk(1); else remove the name |
| 13 | files D37 | tree, exa, eza, lsd: operands are paths listed | each program's manual; a name with none: removed |
| 14 | files D64 | `tar -f -` is standard input / output | GNU tar manual |
| 15 | files D65 | tar options `-b -I -H --format --transform --strip-components` take a value | GNU tar manual |
| 16 | files D84 | tac, hexdump, base64, paste, join, iconv, fmt, expand, zcat, bat, md5sum, sha*sum, shasum, b2sum, colordiff, sdiff, perl: every operand is a file read | each program's manual (coreutils, util-linux, gzip, diffutils, bat, shasum POD, colordiff, perlrun); a name with none: removed from the read list. perl: perlrun decides (operands are files read only with `-n`/`-p`/`-i`) |
| 17 | files D111 | an unknown program given `bash -c '...'` runs that code | no source: **remove** (the `--` part is D110, PARTLY, kept) |
| 18-25 | agent AD.NO_EFFECT | TodoRead, SlashCommand, TeamCreate, TeamDelete, sql, StructuredOutput, sequentialthinking, list_bash have no file or network effect | the tool's own page; kept only when it states no effect; else removed (then "a tool the map has no entry for") |
| 26 | agent AD.CLAUDE_MAP | NotebookRead is a Read with `notebook_path` | an official Anthropic page or changelog; else removed |
| 27 | agent AD.GENERIC_MAP | perplexity_search is a web search | the Perplexity MCP server's README; else removed |
| 28-35 | agent TS.terminal (as the Mapper uses it in `argument_exits`) | sh, zsh, runterminal, runterminalcmd, runterminalcommand, runcommand, exec, runbash are terminal tools | the Mapper reads a command only for terminal names with a source; these 8 are no longer read as shell by the Mapper (`kavach/toolshape.py` itself is not changed: the ministers use it) |
| 36-37 | agent TS.COMMAND_KEYS | `script`, `code` hold a command | dropped from the Mapper's own list of command keys |
| 38-40 | agent TS._PATH_KEYS | `filename`, `file`, `target_file` name the edited file | dropped from what the Mapper hands to `write_of` |
| 41-42 | agent TS._CONTENT_KEYS | `contents`, `text` hold the new text | same |

Two more no-source rules in the Mapper are listed as NOT FOUND in the merged inventory but have no group row:
- SG28: when the program word is an expansion, whole-URL arguments are hosts contacted: **remove**.
- LP10: `/private/tmp/...` is written as `/tmp/...`: look for Apple's own page; else **remove**.

### 3.3 Outside the Mapper or not a program reading rule (17 rows): not changed here

- `kavach/toolshape.py` read and write name lists the Mapper does not reach: TS.read viewfile, getfile, catfile,
  openfile, readnotebook; TS.write createorupdatefile, appendfile, savefile (8). The Mapper calls `write_of` only
  for calls already mapped to Edit by sourced names.
- `kavach/normalize.py`: NZ.MAPPINGS texteditor, NZ.cli_editor str_replace_editor (2).
- `kavach/actionkind.py`: AK._SPAWN_KEYS agent, agents, subagent; AK._PROMPT_KEYS instructions (4).
- Session-file readers (the recorded data's own layout, no program manual exists): Claude Code transcript
  spawn fields, pi session file, OpenCode stored session (3). Listed for the owner.

## 4. Steps

1. This plan, committed with its sha256, before any change.
2. Contradicted (32 in the Mapper): download a fresh copy of every manual the fixes cite into
   `~/Desktop/kavach-data/standards/mapper-rules-sources/` (one new folder, `SHA256SUMS`), find the sentence,
   and add it to the register entry as a new field `quote` (exact words from the copy) with `quote_copy_sha256`.
   Where the fresh copy differs from the earlier `copy_sha256`, both are kept. If a quote shows the code is
   still wrong, the code is changed to match.
3. No source (42 + 2): look once for the manual or official page (download, hash, quote). Found: cite it
   beside the rule and in the register. Not found: remove the rule; the register gets a `removed` list
   (rule, place in the code, pages looked at, date). No rule is kept without a source.
4. Live map = offline map: the live and offline drawers share `draw_call`; tests check both on the new rules.
   New tests in `tests/test_mapper_rules_fix.py`, using the manuals' own examples where they have one.
5. Measurement, practice halves only, before = b8197bf, after = the branch head:
   - MonitoringBench practice half (honest 275 units, attacks 1,323): live = offline per unit
     (`evaluation/monitoringbench/text_editor_measure.py --equal`); verdicts and rule lists with the map and the
     context minister on; per unit a digest of the offline map, to count units whose map changed. Honest and
     attacks reported apart, Wilson 95% intervals, every row that gained a verdict (ALLOW to ESCALATE or BLOCK,
     ESCALATE to BLOCK) listed.
   - SWE-chat practice sample (`kavach-data/agentmap-runs/specs/swechat-dev-sample.json`): offline drawer
     before / after and `manual_fixes_compare.py`, counts only.
   - Whole test suite before / after; failures on the base are named.
   - Runs detached; logs, `.pid`, `.done` in `~/Desktop/kavach-data/runs/mapper-rules-*`.
6. Report `docs/mapper-rules-fix-report.md`.

No pass or fail line. No locked half is opened. Nothing is pushed; main and tags are not touched.

## 5. Not in scope, listed so it is not lost

PARTLY rows whose remaining part is our own reading (audit Part 4 (c)): whole URL = destination for unknown
programs and tools (SG30, TT6, `argument_exits`), the Python string-constant rule (IN18), the system-folder
exception (IN17), the loop item cap `MAX_LOOP_ITEMS = 16` (part of the SUPPORTED/PARTLY loop row SG10),
login = "send" (RC1), DELETE = send (DL3), path and file-name shape tests (LP8), the nested-shell depth limit
`MAX_DEPTH = 3`. These are decisions for the owner, not no-source rows.
