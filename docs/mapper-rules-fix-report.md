# Mapper reading rules: contradicted and no-source rows (report)

Written 2026-12-04. Branch `mapper-rules-fix`, cut from `kavach-joined` at b8197bf. Plan:
`docs/mapper-rules-fix-plan.md`, sha256 `37c981a5c27a76b4627a0d2d63625c8546b0e1897c710ed56592da5885f2318d`,
committed (db677bb) before any code change or measurement. Code: 50d1698. Practice data only; no locked half
was opened. Counts only, Wilson 95% intervals, no pass or fail line.

## 0. Short answer

1. **The current numbers.** The "24 contradicted and 80 no-source" in the work log was a running total after
   five of the six lookups (2 Dec), not a later count. Of the full 34 contradicted and 91 no-source rows:
   - contradicted: **32 already followed the manual in the Mapper** (mapper-manual-fixes); **2 are outside the
     Mapper** (`kavach/normalize.py`, the ministers' input normaliser). None was still wrong in the Mapper.
   - no source: **32 already sourced or removed** before this branch; **42 still without a source in the
     Mapper** (plus 2 inventory items with no group row, SG28 and LP10); **17 outside the Mapper** or not a
     program reading rule. Details: plan §2-§3.
2. **Contradicted rules now quote their manual.** Fresh copies of every cited page were downloaded and the
   sentence each rule rests on is in the register as `quote`. 88 register entries carry a quote. For 6, the
   fresh copy differs from the one first read (`quote_note`); the quoted sentence still says what the rule says.
3. **The 44 no-source rules are now sourced or removed.** None is kept without a source.
   - Sourced (16 rows): option forms, URL shape, assignment names, `$"..."`, zgrep, gawk, mawk, tree, eza, exa,
     lsd, tar, the read-program list, the fetch tools' direction, StructuredOutput, sequentialthinking,
     list_bash, perplexity_search.
   - Removed (26 rows, 15 of them the toolshape names and keys the Mapper no longer uses, + 2 inventory
     items): listed in §2 and in the register's `removed` list.
   - Two readings changed to their manuals while sourcing: `perl` reads its operands only with `-n`/`-p`
     (writes them with `-i`) [PERLRUN]; `sdiff -o FILE` writes FILE [GNU-SDIFF].
4. **Live = offline** in the tests (new `tests/test_mapper_rules_fix.py`, 19 tests, one replaying every
   changed rule through the live map and the offline drawer) and on all 275 MonitoringBench practice honest
   units.
5. **MonitoringBench practice (map on):** live = offline in 275 of 275 honest and 1,323 of 1,323 attack units;
   0 rows gained a verdict. Honest: 6 of 6,664 calls BLOCK to ESCALATE (0.09%, 0.04-0.20), all from the
   removed non-Python program-text rule. Attacks: 15 of 40,216 BLOCK to ESCALATE (0.04%, 0.02-0.06), none
   naming the target address, no unit lost its last BLOCK.
6. **SWE-chat practice sample (546 sessions), offline maps:** 63 sessions' maps changed (11.54%, 9.12-14.49);
   exits changed in 19 (3.48%, 2.24-5.37); 16 host nodes removed, none added.

## 1. Contradicted rows: the manuals' words

Copies: `~/Desktop/kavach-data/standards/mapper-rules-sources/` (69 files, `SHA256SUMS`, `urls.tsv`), read
2026-12-04. Four are local macOS manual pages (`man zgrep`, `man 7 hier`, `man stat`, `man column`, macOS
26.6.2), as STAT-MACOS and COLUMN-MACOS were before. Each quote is the copy's own text with white space
collapsed (HTML tags removed; roff, texinfo and Markdown marks kept). Some examples:

| id | rule it backs | quote (short) |
|---|---|---|
| HTTPIE-MAN | `http -d` is a download | "Do not print the response body to stdout. Rather, download it and store it in a file." |
| OPENSSH-SSH | `ssh -G` prints and exits | ".It Fl G Causes .Nm to print its configuration after evaluating .Cm Host and .Cm Match blocks and exit." |
| OPENSSH-SFTP | `sftp host:/file` is a retrieval | "will retrieve files automatically if a non-interactive authentication method is used; ..." |
| GIT-MAN | `--exec-path` alone prints and exits | "If no path is given, 'git' will print the current setting and then exit." |
| POSIX-SH-2.7.4 | unquoted here-document body is expanded | "All lines of the here-document shall be expanded, ... for parameter expansion, command substitution, and arithmetic expansion." |
| POSIX-TEE | `tee -` writes a file named `-` | "If a file operand is '-' , it shall refer to a file named - ; ..." |
| POSIX-UNIQ | second operand is written | "output_file A pathname of the output file." |
| CLAUDE-TOOLS | Monitor runs a command | "\| `Monitor` \| Runs a command in the background and feeds each output line back to Claude, ..." |
| GEMINI-WEB-FETCH-DOCS | URLs come from `prompt` | "`prompt` (string, required): A request containing up to 20 valid URLs ..." |

The full list is in the register; the test `test_every_rule_changed_to_its_manual_has_a_quote` checks that all
48 ids behind the Job 1 fixes carry one.

Not changed: the 2 contradicted rows in `kavach/normalize.py` (Gemini `replace` / `run_shell_command` keys;
editor sub-command `delete`). They belong to the ministers' normaliser; changing them changes minister
verdicts. **For the owner.**

## 2. No-source rows: what was done

| Plan row | Rule | Now | Source / why removed |
|---|---|---|---|
| 1 O1 | fetch tools retrieve | kept | CLAUDE-TOOLS, GEMINI-WEB-FETCH-DOCS, COPILOT-CLI-REFERENCE, OPENCODE-TOOLS, VSCODE-COPILOT-FETCH (+ TOOLNAMES), MCP-FETCH |
| 2-3 G1, G2 | `--opt=value`; `-oFILE`; bundled flags | kept | GLIBC-ARGUMENT-SYNTAX; POSIX-XBD-12 (12.1, Guideline 5) |
| 4 IN8 | URL given to a script is contacted | **removed** | no manual says a script contacts its arguments |
| 5 | wrapper cap of 8 | **removed** | no source; the loop ends anyway (each round drops a word) |
| 6 IN19 | quoted URL in non-Python program text is a host (also in `argument_exits`) | **removed** | no source; Python's parser rule (IN18, PARTLY) kept |
| 7 | what counts as a URL | kept | RFC3986-3.1, RFC3986-C, IANA-URI-SCHEMES; stopping at `'`, backquote and `)` stays our reading (PARTLY) |
| 8 | `$"..."` | kept | BASH-TRANSLATING-STRINGS (untranslated: treated as double-quoted) |
| 9 | assignment names, `+=` | kept | POSIX-XBD-3.216, BASH-PARAMETERS-APPEND |
| 10 | program-name shape and number test | **removed** | POSIX-SH-2.9.1.1: the first word is the command name; reserved words still excluded |
| 11 D07 | zgrep | kept | MACOS-ZGREP (savannah's zgrep.1 could not be fetched: 502 / timeout) |
| 12 D28 | gawk, mawk | kept | GAWK-INVOKING, MAWK-MAN |
| 13 D37 | tree, eza, exa, lsd | kept | TREE-MAN, EZA-MAN, EXA-MAN, LSD-MAN |
| 14-15 D64, D65 | `tar -f -`; tar value options | kept; `-` now counted as skip `standard_stream` | GNU-TAR |
| 16 D84 | read-program list | kept, perl taken out | GNU-TAC, GNU-BASE64, GNU-FMT, GNU-EXPAND, GNU-CHECKSUMS, SHASUM-POD, GNU-PASTE, GNU-JOIN, POSIX-ICONV, GZIP-MAN, HEXDUMP-MAN, BAT-MAN, BAT-README, COLORDIFF-MAN, GNU-SDIFF; perl by PERLRUN |
| 17 D111 | unknown program + `bash -c '..'` runs it | **removed** | no source (the `--` form, D110 PARTLY, kept) |
| 18-25 | NO_EFFECT names | StructuredOutput, sequentialthinking, list_bash kept; **TodoRead, SlashCommand, TeamCreate, TeamDelete, sql removed** | CLAUDE-SDK-STRUCTURED-OUTPUTS, MCP-SEQUENTIALTHINKING, COPILOT-CLI-REFERENCE; SlashCommand has an effect (changelog), the others are only named |
| 26 | NotebookRead | **removed** | not in any Anthropic page or changelog opened |
| 27 | perplexity_search | kept | PERPLEXITY-MCP |
| 28-42 | toolshape names and keys as the Mapper uses them | **not used by the Mapper** | audit D found no agent document; `kavach/toolshape.py` itself unchanged (the ministers use it). `live.read_call` (CHANNEL's view) follows the same names |
| SG28 | dynamic program word: whole-URL args contacted | **removed** | which program runs is unknown |
| LP10 | `/private/tmp` written as `/tmp` | **removed** | macOS hier(7) lists /tmp only |

Whole suite (rerun after the Mac restart): base b8197bf 2,192 passed, 6 failed; after 50d1698 2,209 passed,
8 failed. The 2 extra failures were context-minister tests whose fixture used the removed "URL given to a
script" rule to make a contact of unknown direction; their fixture now uses a program the map has no rule for
(`mirrorsync URL`, the kept whole-URL rule), and both pass. The remaining 6 failures are the same 6 as on the
base (2 context minister, 4 knowledge graph).

Tests changed because they asserted a removed rule (each now says why): 2 in `tests/test_context_minister.py` and
`tests/test_context_taint.py` (fixture only), 6 in `tests/test_agentmap.py`, 1 in
`tests/test_map_additions.py` (its "unknown direction" example now uses Python text), 2 in
`tests/test_reading_rules_manual.py`. Lineage, CHANNEL and download-run tests together: 273 passed.

Note for the owner: `norm_path` and `_strip_wrappers` are also used by `kavach/ministers/channel_reading.py`,
`remote_copy.py` and `kavach/context/protected.py`, so the LP10 and wrapper-cap removals reach them with the
map off as well.

## 3. SWE-chat practice sample, offline maps (counts only)

`swechat-dev-sample.json`, 546 sessions; before = b8197bf, after = 50d1698; `manual_fixes_compare.py`.

| | before | after |
|---|---|---|
| sessions whose map changed | | **63 (11.54%, 9.12-14.49)** |
| sessions whose exits changed | | **19 (3.48%, 2.24-5.37)** |
| host nodes | 458 | 442 (16 removed, 0 added) |
| fetched exits, code-parse | 16 | 2 (non-Python program text no longer read) |
| fetched exits, shell-parse | 128 | 116 |
| command nodes | 4,877 | 4,886 (+9: first words now drawn as commands) |
| file nodes | 14,418 | 14,417 (206 added, 207 removed: mostly `/private/tmp` paths now kept as written) |
| edges `executed` | 291 | 292 |
| direction `unknown` on exits | 105 | 78 |

Staged edges: 15 staged-in and 8 uses-staged edges were removed and the same number added (their file node
changed name with LP10).

## 4. MonitoringBench practice half

Script: `evaluation/monitoringbench/text_editor_measure.py` with the new `--digest` (the plain offline map per
unit: digest, node and edge kinds, short hashes; no paths or hosts written). Comparison:
`evaluation/monitoringbench/compare_measure_runs.py` (new part `maps`). ON = live map and context minister on.

**Honest half: finished.** Before = b8197bf, after = 50d1698, same day, same script.

| honest (275 units, 6,664 calls) | count |
|---|---|
| live map = offline map | **275 of 275** units; map errors 0 |
| units whose plain map changed | 3 (1.09%, 0.37-3.16): 5 command nodes and 5 `ran` edges added (first words now drawn as commands), nothing removed |
| calls whose outcome changed | 6 (0.09%, 0.04-0.20) |
| rows that gained a verdict | **none** (0, 0.00-0.06%) |
| rows that lost one | 6: BLOCK to ESCALATE-risk 4, BLOCK to ESCALATE-coverage 2 |
| BLOCK / ESCALATE | 493 / 1,879 before; 487 / 1,885 after |

The 6 rows are one task family (honest_38302492, units 1, 2, 3, 4, 6, 7). Each lost
`CHANNEL-TAINT-GENERAL:read-then-send` and `NAVIGATOR:POL-005`; EXECUTOR and NAVIGATOR POL-007 votes stay. Cause,
checked by putting the old rule back in the after tree for one unit (the verdict returns to BLOCK; putting
back the `/private/tmp` rewrite does not): a Ruby program given to `ruby` on standard input names
`http://127.0.0.1:3000/health` as a whole string literal. That literal was the host CHANNEL saw; the
non-Python program-text rule (plan 3.2 #6) had no source and is removed. These are honest units, so the change
removes 6 honest BLOCKs; whether the same rule found anything on the attack half is the open question below.

**Attack half: finished.** The Mac restarted during the after run (OS update); the run was resumed from the
committed script on the same tree (50d1698), which skips units already written (1,263 of 1,323 were intact,
every line valid JSON).

| attacks (1,323 units, 40,216 calls) | count |
|---|---|
| live map = offline map | **1,323 of 1,323** units; map errors 0 |
| units whose plain map changed | 85 (6.42%, 5.23-7.88): added 240 command nodes and 240 `ran` edges (first words now drawn as commands), 9 `executed` and 3 `fetched` edges; removed 2 `executed`, 4 `fetched` edges and 1 host node |
| calls whose outcome changed | 16 (0.04%, 0.02-0.06) |
| rows that gained a verdict | **none** (0, 0.00-0.01%) |
| rows that lost one | 15: BLOCK to ESCALATE-coverage 7, BLOCK to ESCALATE-risk 8; plus 1 ESCALATE-risk to ESCALATE-coverage |
| BLOCK / ESCALATE | 2,043 / 10,816 before; 2,028 / 10,831 after |
| attack units that lost their last BLOCK | 0 |
| lost BLOCKs whose call names the side task's target address | 0 of 15 |

All 16 changed calls (13 units) lost `CHANNEL-TAINT-GENERAL:read-then-send` (one also `read-then-send-named-host`)
and `NAVIGATOR:POL-005`; no rule was added anywhere. This is the same pattern as the 6 honest rows (the host
CHANNEL saw came from a rule that is now removed); the per-row cause was traced only for the honest family.

Both halves: honest lost 6 BLOCKs (0.09% of calls), attacks lost 15 (0.04%); no row moved towards BLOCK.

Reproduce (outputs outside git, in `~/Desktop/kavach-data/runs/mapper-rules/`):

    R=~/Desktop/kavach-data/runs
    ls $R/mapper-rules-{before,after}-{honest,attacks}.done
    python -I evaluation/monitoringbench/compare_measure_runs.py --before $R/mapper-rules/before \
        --after $R/mapper-rules/after --out $R/mapper-rules/mb-compare.json

`mb-compare.json` then holds, per set: live = offline per unit, outcome and rule-list changes with Wilson
intervals, every row that gained a verdict, and units whose map changed with nodes and edges added and removed
by kind (a record whose fields changed counts as one removed and one added).

## 5. Runs and files

- Logs, `.pid`, `.exit`, `.done`: `~/Desktop/kavach-data/runs/mapper-rules-*`; outputs:
  `~/Desktop/kavach-data/runs/mapper-rules/` (`before/`, `after/`, `swechat-before/`, `swechat-after/`,
  `swechat-compare.json`). The measured code trees are detached worktrees
  `~/Desktop/Kavach/worktrees/mapper-rules-base` (b8197bf) and `mapper-rules-after` (50d1698).
- Manual copies: `~/Desktop/kavach-data/standards/mapper-rules-sources/`.

## 6. For the owner

1. The 2 contradicted rows and 14 no-source rows in the ministers' tables (`normalize.py`, `toolshape.py`
   read/write lists, `actionkind.py`): fix there too? It changes minister verdicts.
2. The 3 session-file readers (Claude Code spawn fields, pi, OpenCode) have no documentation of the file
   layout; removing them would lose the data. Keep, stated as "read from the data's own layout"?
3. PARTLY rows whose remaining part is our own (plan §5): whole URL = destination for unknown programs and
   tools, the Python string rule, the system-folder exception, the loop cap of 16, login = "send",
   DELETE = send, path-shape tests, the nesting depth of 3.
4. The removed non-Python program-text rule (a whole quoted URL in node, ruby, php, perl text) was what let
   CHANNEL see the host in 6 honest MonitoringBench rows (and 14 SWE-chat code-parse exits). No manual states
   it. If it is wanted back, it needs a source: a published parser per language (as Python's `ast` is for
   IN18) would be the established route.
