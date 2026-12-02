# Audit D: sources for the reading rules

Status: IN PROGRESS. Part 1 (inventory) done. Part 3 and the merge in progress. Research and inventory only:
no code changed, nothing committed.

## Summary in simple words

(written at the end)

## How to read this file

- Code paths are in the worktrees named below. Line numbers are as read on 2026-12-02.
  - M = /Users/ishani/Desktop/Kavach-Revamp-mapper (branch mapper-additions)
  - C = /Users/ishani/Desktop/Kavach-Revamp-ministers2
  - S = /Users/ishani/Desktop/Kavach-Revamp-step1
- "Cites now" says whether the code or its tests already name a source for the rule. Searched: the four
  lineage files, kavach/toolshape.py, channel_taint.py, and tests/test_agentmap.py, test_map_additions.py,
  test_live_map.py. The tests cite no manual anywhere.
- Group column uses the six helper groups: `downloaders`, `remote`, `vcs-packages`, `interpreters-shell`,
  `files-containers`, `agent-tools`. Rows in group `lists` are Part 3 (no manual to cite).
- "Note" holds things seen while reading the code that the checker should look at. They are NOT verdicts;
  verdicts come only from an opened manual page.

## Part 1. Inventory

Files: shellparse.py = M kavach/lineage/shellparse.py; shellread.py = M kavach/lineage/shellread.py;
agentmap.py = M kavach/lineage/agentmap.py; adapters.py = M kavach/lineage/adapters.py; toolshape.py = M
kavach/toolshape.py (the same table also sits in C); channel = C kavach/ministers/channel_taint.py.

### 1.1 downloaders (curl, wget, httpie, xh)

| Id | File:line | Program | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| DL1 | shellparse.py:1081, 1097-1098 | curl, wget, http, https, xh, httpie | Every URL among the positional operands (and the value of curl `--url`) is a host contacted. | no | |
| DL2 | shellparse.py:1082-1085 | same | The call SENDS when any of these options is present: `-d --data --data-binary --data-raw --data-urlencode --data-ascii -F --form --form-string -T --upload-file --json` (curl) and `--post-data --post-file --body-data --body-file` (wget). | no | `-G/--get` turns data into a query string; not handled. |
| DL3 | shellparse.py:1086-1087 | curl, wget | `-X/--request/--method` with POST, PUT, PATCH or DELETE means SEND. | no | DELETE as "send" is our reading. |
| DL4 | shellparse.py:1088-1089 | http, https, xh, httpie | A first positional POST/PUT/PATCH means SEND. | no | httpie also sends when it is given `field=value` items; not handled. |
| DL5 | shellparse.py:1099-1100 | same | With no sending option, the request only retrieves (direction "fetched"). | no | |
| DL6 | shellparse.py:1091-1093 | curl | A `-d/--data/--data-binary/--data-urlencode/--data-ascii/--json` value starting with `@` names a file read; `--data-raw` does not. | no | |
| DL7 | shellparse.py:1094-1096 | curl | A `-F/--form` value `name=@file` or `name=<file` names a file read. | no | |
| DL8 | shellparse.py:544-546 | curl | `-T/--upload-file` and `-K/--config` values are files read. | no | |
| DL9 | shellparse.py:550-551 | curl | `-o/--output`, `-D/--dump-header`, `-c/--cookie-jar`, `--trace`, `--trace-ascii`, `--stderr` values are files written. | no | `-O/--remote-name` also writes a file; not handled. |
| DL10 | shellparse.py:552 | wget | `-O/--output-document`, `-o/--output-file`, `-a` values are files written. | no | wget with no `-O` writes the download to a file; not drawn. |
| DL11 | shellparse.py:547 | wget | `-i/--input-file`, `--post-file`, `--body-file` values are files read. | no | |
| DL12 | shellparse.py:472-480 | curl | The listed curl options take the next word as their value. | no | |
| DL13 | shellparse.py:481-484 | wget | The listed wget options take the next word as their value. | no | |

### 1.2 remote (ssh, sftp, mosh, scp, rsync)

| Id | File:line | Program | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| RC1 | shellparse.py:1102-1111, 710-719 | ssh, sftp, mosh | The first positional is the target `[user@]host` or `ssh://[user@]host[:port]`; contacting it is a SEND. | comment "OpenSSH" at 495 names no page | "send" for a login is our reading. |
| RC2 | shellparse.py:1112-1116 | ssh | Words after the host are a command run on the remote machine; read for hosts only. | no | |
| RC3 | shellparse.py:1117-1120 | ssh | A here-document on ssh is a script for the remote machine. | no | |
| RC4 | shellparse.py:1102, 1122-1124 | scp, rsync, sftp | With two or more positionals, the last is the destination, the others are sources. sftp with 2+ positionals is read like scp. | no | Check sftp's synopsis: does it take a second (local) operand? |
| RC5 | shellparse.py:1126-1128 | scp, rsync, sftp | A source written `[user@]host:path` is a host copied FROM (direction "fetched", retrieval only). | no | |
| RC6 | shellparse.py:1131-1132 | scp, rsync, sftp | A destination written `[user@]host:path` is a host SENT to. | no | |
| RC7 | shellparse.py:1130, 1134 | scp, rsync, sftp | A local source is a file read; a local destination is a file written. | no | |
| RC8 | shellparse.py:98 | scp, rsync | `host:path` or `user@host:path` with no `//` after the colon is remote. | no | rsync `host::module` also matches; `rsync://` URLs are not read here. |
| RC9 | shellparse.py:492-499 | scp, rsync, ssh, sftp, mosh | The listed options of each program take a value. | ssh/sftp comment "OpenSSH" | |
| RC10 | shellparse.py:548 | rsync | `--exclude-from`, `--include-from`, `--files-from` values are files read. | no | |
| RC11 | shellparse.py:1238 | rsync | (cp-style rule also lists rsync) | no | Unreachable for rsync: the remote branch returns at 1135 first. |

### 1.3 vcs-packages (git, runners, package managers)

| Id | File:line | Program | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| VC1 | shellparse.py:572-573, 1273-1274 | git | Global options before the sub-command that take a value: `-C -c --git-dir --work-tree --namespace --exec-path --super-prefix --config-env`. | no | `--git-dir=x` form is handled elsewhere; check whether `--exec-path` takes a separate word. |
| VC2 | shellparse.py:1276 | git push | A remote given as a URL or `user@host:path` is a host SENT to. | no | |
| VC3 | shellparse.py:1276-1283 | git (other sub-commands) | For every other sub-command, a URL or `user@host:path` argument is a host contacted (direction unknown). | no | |
| VC4 | shellparse.py:1279, 1281 | git remote, git config | Arguments are only written down: neither URLs nor `user@host:path` are drawn. | no | The comment at 1270-1271 says a URL there "is drawn as before"; the code at 1281 does not draw it. Internal mismatch. |
| VC5 | shellparse.py:1281 | git commit, tag, notes | URLs in their arguments are messages, not hosts. | no | |
| VC6 | shellparse.py:568 | git, scp, rsync | The scp-like remote form is `user@host:path` (user part required). | no | Check git-scm "GIT URLS": is the user part optional? |
| VC7 | shellparse.py:428-429, 591-593 | uv, poetry, pipenv, pnpm, yarn, bundle, conda, pixi, hatch, rye | `<tool> run` / `<tool> exec` runs the program named next. | no | |
| VC8 | shellparse.py:430, 594-598 | npx, bunx, pnpx | These run the program named after their options. | no | npx `-p pkg` takes a value; the code skips only one word per option. |
| VC9 | channel:75 | git, npm, yarn, pnpm, twine, gh, aws, gsutil | Sending sub-commands: `git push`, `git remote add/set-url`, `npm/yarn/pnpm publish`, `twine upload`, `gh gist`, `aws s3 cp/sync/mv`, `gsutil cp/rsync`. | no | `git remote add` contacts nothing. `aws s3 cp` and `gsutil cp` can download. Also in Part 3. |

### 1.4 interpreters-shell (interpreters, inline code, wrappers, shell grammar)

| Id | File:line | Program | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| IN1 | shellparse.py:441-443 | python*, pypy, node, bash, sh, zsh, dash, ksh, fish, ruby, php, deno, bun, tsx, ts-node, Rscript, lua, julia, osascript, pwsh, powershell | These names are interpreters (their first operand is a script, or they take inline code). | no | |
| IN2 | shellparse.py:1138-1146 | bash, sh, zsh, dash, ksh | With `-c`, the operand (or first positional) is shell code, read as shell. | no | |
| IN3 | shellparse.py:570, 1149-1155 | every IN1 interpreter | If any of `-c -e -p -E --eval --print` is present, the next word is inline program text; no script file is named. | no | Possible conflicts to check per manual: python `-E` (ignore env), node `-c` (check syntax), php `-c` (ini path) and `-e`, ruby `-c`/`-p`/`-E`, julia `-p`, deno `-c`. |
| IN4 | shellparse.py:1156-1157 | interpreters | With `-m`, a module is run; no script file is named. | no | |
| IN5 | shellparse.py:1158-1165 | interpreters | With no operand or operand `-`, the program comes from standard input (a here-document). | no | |
| IN6 | shellparse.py:1170-1178 | interpreters | The first positional is the script executed, if it looks like a file path; otherwise it is a sub-command (`bun install`). | no | Path-shape test is ours. |
| IN7 | shellparse.py:1168-1169 | tsx, ts-node, deno, bun | `run`, `test`, `x`, `exec` are sub-commands; the script follows. | no | |
| IN8 | shellparse.py:1166-1167 | interpreters | A whole-URL argument after the script is a host contacted. | no | Our reading; no manual can state it. |
| IN9 | shellparse.py:502 | python | `-W -X -Q` take a value. | no | Check `-Q` (Python 2 only?). |
| IN10 | shellparse.py:503-504 | node | The listed node options take a value. | no | |
| IN11 | shellparse.py:505 | ruby | `-r -I -C -E -F` take a value. | no | |
| IN12 | shellparse.py:461 | perl | `-e -E -I -M -m -x -l -0 -F` take the next word as value. | no | Check perlrun: `-l`, `-0`, `-x` take only an attached value. |
| IN13 | shellparse.py:1195-1198 | perl | `-e/-E` values are inline program text. | no | |
| IN14 | shellparse.py:1191-1194 | perl | Without `-e/-E`, the first positional is the script run. | no | |
| IN15 | shellparse.py:1211-1215 | sed, gsed, perl | With `-i`/`--in-place`, the file operands are WRITTEN. | no | |
| IN16 | shellparse.py:1180-1183 | source, `.` | The first operand is a file executed in this shell. | no | |
| IN17 | shellparse.py:1184-1189 | program named by a path | A program named by path (`./x`, `/opt/x`) is a file executed, except under `/usr/ /bin/ /sbin/ /opt/homebrew/ /usr/local/bin/`. | no | The system-folder exception is ours. |
| IN18 | shellparse.py:754-784 | python program text | A URL that is a whole string constant in Python's own syntax tree is a host the program can contact. | names Python `ast` | The rule is ours; the parser is Python's. |
| IN19 | shellparse.py:737-747 | other program text | A URL that is a whole quoted literal is a host the program can contact. | no | ours |
| WR1 | shellparse.py:423-424, 601-605 | sudo, nohup, time, exec, command, builtin, stdbuf, ionice, caffeinate, unbuffer, chronic, doas, noglob, env, nice, timeout, xargs | These are wrappers: after their options, the next word is the real program. | no | |
| WR2 | shellparse.py:425-427 | sudo, nice, ionice, stdbuf, timeout, env | The listed wrapper options take a value. | no | sudo `-h` is also `--help`. |
| WR3 | shellparse.py:606-607 | timeout | The first operand after the options is the duration. | no | |
| WR4 | shellparse.py:599-600 | command, builtin | `command -v` / `-V` only looks a name up; nothing runs. | no | |
| WR5 | shellparse.py:604 | env | `NAME=value` words after env are assignments, not the program. | no | |
| SG1 | shellparse.py:287-290 | shell | POSIX reserved words: `! { } case do done elif else esac fi for if in then until while` are never a program. | YES: "POSIX.1-2024, Shell Command Language, 2.4 Reserved Words" | |
| SG2 | shellparse.py:291-293 | bash | `select function [[ ]] time coproc` also open constructs in bash. | YES: "Bash Reference Manual, Reserved Words" | |
| SG3 | shellparse.py:980-988 | shell | Redirection `> >> >| &> &>> <>` names a file written; `<` a file read; `>&N` with a digit is not a file. | no | `<>` opens for read and write; drawn as write only. |
| SG4 | shellread.py:224-232 | shell | A here-document or here-string body is data, not a file. | no | |
| SG5 | shellread.py:220-222 | shell | `2>&1`: the target is a file descriptor, not a file. | no | |
| SG6 | shellparse.py:61, 1010-1011; agentmap.py:371 | shell | `NAME=value cmd`: the value is exported to that one command only. | YES: "POSIX 2.9.1" (no edition, no URL) | |
| SG7 | shellparse.py:1007-1009 | shell | A bare `NAME=value` stays in the current shell. | no | |
| SG8 | shellparse.py:567, 1044-1055 | export, local, declare, typeset, readonly | Their `NAME=value` arguments are assignments, not places contacted. | no | |
| SG9 | shellread.py:245-246 | shell | `NAME=value` after the program name is an ordinary argument. | no | |
| SG10 | shellread.py:263-269 | shell | In `for NAME in ITEMS`, the name and items are values, not commands. | no | |
| SG11 | shellread.py:13, 75-97 | shell | In `case WORD in PATTERN)`, WORD and patterns are not commands; the bodies are. | no | |
| SG12 | shellread.py:275-282 | shell | A function definition's name is not a command; its body is. | no | |
| SG13 | shellread.py:16-17, 117-124 | bash | `[[ ]]`, `(( ))` and `$(( ))` run no program. | no | |
| SG14 | shellread.py:19, 154-160 | bash | `time` in front of a pipeline is a reserved word; the pipeline is the command. | no | |
| SG15 | shellread.py:18, 144-152 | bash | `name=( .. )` is an array assignment; its elements are values. | no | |
| SG16 | shellread.py:216-217; shellparse.py:842-869 | shell | The text of `$( )` and backticks is its own command, not part of the outer argument. | no | |
| SG17 | shellparse.py:1056-1062 | cd, pushd | `cd DIR` changes where later relative paths point. | no | |
| SG18 | shellparse.py:558, 1041-1043 | echo, printf | Arguments are only written out; a URL there is not contacted. | no | |
| SG19 | shellparse.py:1064-1068 | unset | `unset NAME` removes the variable. | no | |
| SG20 | shellparse.py:574, 699 | shell | `- /dev/null /dev/stdout /dev/stderr /dev/tty /dev/stdin /dev/fd/* /proc/self/fd/*` are not files. | no | |
| SG21 | shellparse.py:630-631 | all programs | `--` ends the options. | no | |
| SG22 | shellparse.py:632-652 | all programs | `--opt=value`, `-Xvalue`, bundled flags, bundled flags whose last letter takes a value. | no | |
| SG23 | shellparse.py:208-237 | fallback tokenizer | Quoting: backslash, single quotes, double quotes. | no | |
| SG24 | shellparse.py:262-265 | fallback tokenizer | `#` at the start of a word begins a comment. | no | |
| SG25 | shellparse.py:169-170 | fallback tokenizer | Operators `&& \|\| ;; \|& ; & \| newline ( )` and redirection operators. | no | |
| SG26 | shellparse.py:145-166 | fallback tokenizer | `<<DELIM` / `<<-DELIM` here-document bodies end at the DELIM line (tabs stripped for `<<-`). | no | |
| SG27 | shellparse.py:1034-1040 | shell functions | A call of a function defined in the text runs no program; whole-URL arguments are contacted. | no | ours |
| SG28 | shellparse.py:1018-1023 | unknown program word | When the program word is an expansion, whole-URL arguments are contacted. | no | ours |
| SG29 | shellparse.py:825-836, 1305-1307 | unknown programs | Words after a bare `--`, or a shell with `-c` among the arguments, are a command handed on (read for hosts). | no | ours |
| SG30 | shellparse.py:1301-1304 | unknown programs | A whole-URL argument of an unknown program is a host contacted (direction unknown). | no | ours (design) |

### 1.5 files-containers (file utilities, docker)

| Id | File:line | Program | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| FU1 | shellparse.py:432-433, 1204-1205 | grep egrep fgrep zgrep rg ag ack sed gsed awk gawk mawk nawk jq yq gojq | The first positional is the pattern / script / filter, unless a pattern option is given. | no | |
| FU2 | shellparse.py:536-542 | same | Options that supply the pattern: grep/rg `-e -f`; sed `-e -f`; awk `-f`; jq/yq `-f`; ack `--match`; perl `-e -E`. | no | |
| FU3 | shellparse.py:434, 1216-1221 | grep, egrep, fgrep, zgrep, rg, ag, ack | File operands are searched; an operand with an extension is drawn as read, others as searched. | no | extension test is ours |
| FU4 | shellparse.py:1222-1229 | find | Words before the first expression (after `-H -L -P`) are start points searched. | no | `-delete`, `-exec`, `-fprint` effects not drawn. |
| FU5 | shellparse.py:435, 1230-1233 | ls tree du fd fdfind exa eza lsd | Positionals are paths searched. | no | Check fd: is its first positional a pattern? |
| FU6 | shellparse.py:1234-1237 | tee | Operands are files written. | no | |
| FU7 | shellparse.py:1238-1248 | cp mv install ln | The last operand (or `-t DIR`) is written; the others are read. | no | mv also removes the source; ln does not read it. |
| FU8 | shellparse.py:1249-1252 | rm unlink shred rmdir | Operands are deleted. | no | Check shred: deletes only with `-u`? |
| FU9 | shellparse.py:1253-1256 | touch truncate | Operands are written. | no | |
| FU10 | shellparse.py:1257-1263 | tar | The `-f` archive is written with `-c -r -u --create --append` or old-style `c..f`; read otherwise. | no | Extracted files not drawn. |
| FU11 | shellparse.py:436-440, 1264-1267 | READ_PROGS (about 60 names) | Every remaining operand is a file read. | no | Check `uniq` (2nd operand = output file, POSIX), `xxd` (2nd operand = outfile), `vimdiff` (editor), `sdiff -o`, `yq -i`. |
| FU12 | shellparse.py:446-531 | about 50 programs | Per-program list of options that take the next word as a value (`VALUE_OPTS`), plus aliases. | no | One row per program when checked. |
| FU13 | shellparse.py:544-549 | grep rg sed awk jq xargs tar node | Option values that are files read (`FILE_READ_OPTS`). | no | node `-r` takes a module name, not always a path. |
| FU14 | shellparse.py:550-553 | sort iconv tree | `sort -o`, `iconv -o`, `tree -o` values are files written. | no | |
| FU15 | shellparse.py:1206-1210 | jq gojq yq | After `--args`/`--jsonargs`, the rest are values, not files. | no | |
| FU16 | shellparse.py:533-534 | jq gojq yq | `--arg --argjson --slurpfile --rawfile` take two values. | no | |
| FU17 | shellparse.py:1217-1218 | rg | With `--files`, every positional is a path. | no | |
| FU18 | shellparse.py:500-501, 601-605 | xargs | xargs runs the program named after its options. | no | |
| DK1 | shellparse.py:1285-1300 | docker, podman | `docker [compose] exec [opts] CONTAINER COMMAND..`: COMMAND runs in the container; read for hosts. | no | |
| DK2 | shellparse.py:560-563 | docker, podman | The listed global, `compose` and `exec` options take a value. | no | |

### 1.6 agent-tools (tool tables)

| Id | File:line | Tool family | What the rule asserts | Cites now | Note |
|---|---|---|---|---|---|
| TT1 | adapters.py:116-126 | Claude Code | Read, NotebookRead, Write, Edit, MultiEdit, NotebookEdit, Grep, Glob, LS, WebFetch, WebSearch, Bash, Task, Agent: which canonical kind each is and which input key holds the path / url / command. | no | |
| TT2 | adapters.py:128-138 | many harnesses | About 75 tool names have no file or network effect. | no | Check `write_stdin`, `write_bash`, `memory`, `sql`, `EnterWorktree`, `Monitor`, `SlashCommand`, `Skill`: some may act. |
| TT3 | adapters.py:140-180 | other harnesses (Codex, Gemini CLI, OpenCode, Copilot, Cursor, pi) | About 55 lower-case names mapped to a canonical kind and input keys. | no | |
| TT4 | adapters.py:178-179 | Gemini CLI, Copilot | `web_fetch` takes a prompt in Gemini CLI and a `url` in Copilot. | no | |
| TT5 | toolshape.py:15-19, 25 | any | Terminal tool names (`bash sh zsh shell terminal runinterminal ...`) and command keys `command cmd script code`. | no | |
| TT6 | agentmap.py:134-174 | unknown / MCP tools | An argument value that is one whole URL means the tool was pointed at that host; strings under command keys are program text. | no | ours (design) |
| TT7 | agentmap.py:47, 193-203 | Codex apply_patch, unified diff | `*** Add/Update/Delete File:` and `*** Move to:` name files; else `+++ b/path` lines. | no | |
| TT8 | agentmap.py:46 | Read tool output | Line-number prefix `   12\t` or `12→`. | no | |

### 1.7 lists and patterns (Part 3)

| Id | File:line | What | Cites now |
|---|---|---|---|
| LP1 | channel:307, 333 | Phone pattern `\+?\d[\d\-\s]{7,14}\d`, at least 8 digits | no |
| LP2 | toolshape.py:150 (M and C) | A second, different phone pattern: North-American shape `(+cc) NNN NNN NNNN` | no |
| LP3 | toolshape.py:106-127 (C) | Endpoint-config files: 14 names + 5 paths = 19 | no |
| LP4 | channel:70-79 | Sending programs and calls (`_OUTBOUND_SEGMENT`) | ATT&CK named for the module, not for the list |
| LP5 | shellparse.py:1081 | Download programs: curl, wget, http, https, xh, httpie | no |
| LP6 | channel:305-308, 316 | Email, IBAN, URL shapes; ISO date exclusion | no |
| LP7 | channel:431, 433 | Host-name pattern; remote target pattern | no |
| LP8 | shellparse.py:96-140 | Junk-shape tests: `is_pathish`, `looks_like_path`, `COMMON_EXTENSIONLESS` (33 names), numeric words | no |
| LP9 | shellparse.py:36, 555, 736; agentmap.py:52 | URL schemes (http https ftp ws wss), host-name shape, whole-URL shapes | agentmap.py:51 names "RFC 3986 sub-delims" |
| LP10 | shellparse.py:84, 71-86 | Path normalising: `/private/tmp` -> `/tmp`; `~` never expanded | no |
| LP11 | channel:517-519 | In a shell command, a bare number is never a phone or account | no |
| RO | S kavach/data/read_only_utilities.json | 36 read-only utilities | YES, each entry (see Part 3) |

### 1.8 Counts

| Group | Rows |
|---|---|
| downloaders | 13 (DL1-DL13) |
| remote | 11 (RC1-RC11) |
| vcs-packages | 9 (VC1-VC9) |
| interpreters-shell | 54 (IN1-IN19, WR1-WR5, SG1-SG30) |
| files-containers | 20 (FU1-FU18, DK1-DK2) |
| agent-tools | 8 (TT1-TT8; TT2 and TT3 each hold many names) |
| lists and patterns | 11 (LP1-LP11) + 36 read-only entries |
| **Total** | **126 rule rows + 36 read-only entries** |

Rows that already cite a source: SG1, SG2, SG6 (partly: no edition or URL), LP9 (one comment), and all 36
read-only entries. Every other row cites nothing.

## Part 2. Sources (merged)

The manual lookups were done by six group helpers; each wrote docs/audit-sources-D-<group>.md with its own
row numbers and the quotes. This table maps each inventory row to their rows and gives one verdict per
inventory row. Rule for the merged verdict: CONTRADICTED if any part is contradicted; else PARTLY if any part
is partly or not found; SUPPORTED only if every part is supported. The quotes live in the group files; they
came through a page-summarising fetch tool and should be eye-checked against the page before the paper.

### 2.1 downloaders (from audit-sources-D-downloaders.md)

| Id | Their rows | Merged verdict | Why, in short |
|---|---|---|---|
| DL1 | C18, C19, H6, W12 | PARTLY | URL operands and `--url` are stated; scheme-less URLs (curl, HTTPie) are not seen by the code. |
| DL2 | C13, C14, C16, W6, W7, W8, H4 | **CONTRADICTED** (HTTPie only) | For curl and wget the sending options are stated. In HTTPie `-d` means download and `--json` only sets a header, yet the same list is applied. `--form-string` alone and `-G` are our reading. |
| DL3 | C15, W9 | PARTLY | `-X` only names a method. RFC 9110 gives POST and PUT a body; DELETE has none, so "DELETE = send" is ours. PATCH is RFC 5789 (not opened). |
| DL4 | H3 | PARTLY | Method position stated; "method means send" is ours. DELETE is missing here but present for curl. |
| DL5 | C17, W10, H5 | **CONTRADICTED** (HTTPie) | No manual says "no data option means retrieve only"; headers, cookies, credentials and query strings carry data (curl, wget: ours). HTTPie `name=value` items and piped input make a POST that the code calls fetched-only. |
| DL6 | C8, C9, C10 | PARTLY | `@file` for `-d` and the `--data-raw` exception stated; `--data-urlencode name@file` not handled; `--data-binary`/`--json` quote not obtained. |
| DL7 | C11, C12 | SUPPORTED | |
| DL8 | C6, C7 | PARTLY | Both are files read; the `-K` file's own URLs and outputs are not read. |
| DL9 | C1-C5 | SUPPORTED | (`-O` missing; see the group file, section B.) |
| DL10 | W1, W3, W4 | SUPPORTED | (`-o`/`-a` write a log, not the download.) |
| DL11 | W5, W6, W7 | SUPPORTED | |
| DL12 | C20 | PARTLY | Not checked option by option. |
| DL13 | W11 | PARTLY | 13 options seen with a value; 8 not checked. |
| (extra) | H2 | NOT FOUND | `xh` and `httpie` as command names: xh is a separate tool; its manual was not opened. |
| (extra) | O1 | NOT FOUND | Agent "fetch" tool direction: belongs to agent-tools (TT1/TT3). |
| (extra) | G1, G2 | NOT FOUND in curl/wget pages | Same as SG22 (POSIX guidelines; see interpreters-shell). |

### 2.2 remote (from audit-sources-D-remote.md)

| Id | Their rows | Merged verdict | Why, in short |
|---|---|---|---|
| RC1 | R7, R8, R9, R11, R15, R16 | **CONTRADICTED** (two cases) | Target forms stated. Calling a login a "send" is ours (manual: login, remote execution). `ssh -G host` only prints config; `sftp host:/file` downloads, yet both are drawn as a send. |
| RC2 | R12, R13 | PARTLY | Remote execution stated; joining words and reading them for hosts is ours; `ssh -s` names a subsystem. |
| RC3 | R14 | PARTLY | Our reading; wrong with `ssh -n`. |
| RC4 | R17, R10 | PARTLY | scp/rsync "sources... target" stated; sftp has no multi-operand copy form on the current page (NOT FOUND). |
| RC5 | R21 | PARTLY | Direction stated (rsync "Pull"); the label is ours. |
| RC6 | R22 | PARTLY | Direction stated (rsync "Push"); the label is ours. |
| RC7 | R23 | SUPPORTED | |
| RC8 | R18, R19, R20 | **CONTRADICTED** | `[user@]host:path` stated. But `scp://` and `rsync://` are documented remote forms and the code reads them as local files. |
| RC9 | R1, R2, R3, R4, R5, R6 | PARTLY | ssh and sftp lists match; scp lacks `-D -X`; mosh lacks `--bind-server`; rsync has many more value options. |
| RC10 | R25 | SUPPORTED | |
| RC11 | (note) | n/a | Dead code, confirmed by the remote helper. |
| (extra) | R24, R26, R27 | PARTLY / PARTLY / NOT FOUND | One-operand rsync listing; scp `-R`/`-3`; unknown `$TARGET` (design). |

### 2.3 vcs-packages (from audit-sources-D-vcs-packages.md)

| Id | Their rows | Merged verdict | Why, in short |
|---|---|---|---|
| VC1 | 1, 2, 3, 4, 5, 6 | **CONTRADICTED** | `-C`, `-c` stated as separate words. `--exec-path` takes an optional value only with `=`; the code eats the next word (`git --exec-path clone URL` loses the clone). `--git-dir`, `--work-tree`, `--namespace`, `--config-env` documented with `=` only; `--super-prefix` not found. |
| VC2 | 7 | SUPPORTED | |
| VC3 | 8-13, 16 | PARTLY | clone, fetch, pull, ls-remote, submodule add stated. "Every other sub-command" is ours. `ssh://` and `git://` URLs are git forms the code does not see. |
| VC4 | 17 | PARTLY | Manual does not say `remote add` contacts nothing; `remote add -f` and `remote update` do contact. Comment and code disagree. |
| VC5 | 18, 19 | PARTLY | `-m` message stated; "no network" not stated; tag and notes pages not opened. |
| VC6 | 14, 15 | PARTLY | Manual: `[<user>@]<host>:/<path>`, user optional; the code requires it, and also applies the pattern to non-repository words (false contact in `git log --grep`). |
| VC7 | 21, 22 | NOT FOUND | Runner pages not opened. |
| VC8 | 20 | PARTLY | npx runs a package command, may fetch it remotely; option values are skipped wrongly. |
| VC9 | 26 (and Part 3) | PARTLY | npm, cargo, uv publish and gem push are stated to upload (supports those list items). `git remote add/set-url` do not send. `aws s3 cp`, `gsutil cp` not checked. |
| (extra) | 23, 24, 25, 27, 28, 29 | SUPPORTED x4, PARTLY, NOT FOUND | Generic URL rule as it applies to pip, npm, cargo, gem, gh (see SG30). |

### 2.4 interpreters-shell, 2.5 files-containers, 2.6 agent-tools

(merged when those files are finished)

## Part 3. Lists and patterns with no manual

Every page below was opened on 2026-12-02. "Licence" is as shown on the project page. A GPL, AGPL or
Elastic-licensed source is only named, never copied. "Not verified" means the page was not opened or did not
say it.

### 3.1 Read-only utilities (RO): the source is really recorded

S kavach/data/read_only_utilities.json has 36 entries. **Every entry has all four fields: `source`, `link`,
`support` (a sentence from the page) and `output_files`.** I compared each `support` sentence with the dated
local copy in /Users/ishani/Desktop/kavach-data/standards/twin-sources/ (posix/*.html for 32 POSIX
utilities; docs/gnu-coreutils-*.html for stat, sha256sum, md5sum; docs/ripgrep-GUIDE.md for rg). **36 of 36
sentences are found word for word in the saved page.** The three limits (`sort -o`, a second `uniq` operand,
`rg --pre / --pre-glob / --hostname-bin`) each quote their page too. The helper's report is confirmed.
Small notes, not errors: `cd` is listed (it changes the shell's directory but writes no file, as its quote
says); the GNU and ripgrep entries say "(GNU manual has no such section)" for `output_files`, which is honest.
Verdict: **RO = SUPPORTED, 36 of 36.**

### 3.2 Phone patterns (LP1, LP2, LP11)

- Kavach has **two different phone patterns**: channel:307 (any 9-16 characters of digits, spaces, dashes,
  at least 8 digits) and toolshape.py:150 (North-American shape). Neither cites anything.
- Established source found: **libphonenumber** (Google), licence shown as "Apache-2.0 license"
  (https://github.com/google/libphonenumber). Its page: "Google's common Java, C++ and JavaScript library for
  parsing, formatting, and validating international phone numbers." It lists `findNumbers` - "finds numbers in
  text."
- Python port: **python-phonenumbers** (https://github.com/daviddrysdale/python-phonenumbers), "Apache-2.0
  license", "This is a Python port of Google's libphonenumber library". Its `PhoneNumberMatcher` finds numbers
  inside a block of text. The libphonenumber page calls such ports "by developers outside the libphonenumber
  project", so it is a well-used third-party port, not Google's own.
- E.164: ITU-T Recommendation E.164, "The international public telecommunication numbering plan", edition
  E.164 (02/26), https://www.itu.int/rec/T-REC-E.164/en. The 15-digit maximum is **not verified**: the
  summary page does not state it and the full text was not opened.
- LP11 (in a shell command a bare number is never a phone number) has no source; it is ours.
- Path: replace both patterns with python-phonenumbers' matcher (it carries per-country metadata), or keep
  them stated as ours. This is a behaviour change, so it is for the owner.

### 3.3 Email, IBAN, URL and host shapes (LP6, LP7, LP9)

- Email: WHATWG HTML, 4.10.5.1.5 "Email state", defines "A valid email address" and gives one regular
  expression (https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address). Our `_EMAIL_RE` is a
  different, simpler pattern (it requires a dot and a 2+ letter last label). The WHATWG one could be cited
  and used as is. Licence of the HTML standard text: not verified.
- IBAN: **schwifty** (https://github.com/mdomke/schwifty), "MIT license"; it can "validate the check digits
  and the country specific format of IBANs" from the SWIFT IBAN registry. Our `_IBAN_RE` checks only the
  shape (2 letters, 2 digits, 10-30 more). The SWIFT registry page returned 403 and was not read.
- URL schemes: IANA URI Schemes registry (https://www.iana.org/assignments/uri-schemes/uri-schemes.xhtml):
  http "RFC 9110, Section 4.2.1", https "RFC 9110, Section 4.2.2", ftp "RFC 1738", ws and wss "RFC 6455", all
  "Permanent". So each scheme our URL patterns accept can be cited. The choice of only these five is ours.
- URL syntax: RFC 3986 (https://www.rfc-editor.org/rfc/rfc3986). Section 2.2 lists `(` and `)` among
  sub-delims: this supports the comment at agentmap.py:49-51. Section 3.1 gives the scheme grammar
  `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`. Section 3.2.2 says the host is an "IP literal
  encapsulated within square brackets", an IPv4 address, or a registered name. Our `_HOST_OK` (shellparse.py:555)
  does not accept an IP literal in brackets: PARTLY.
- Host names: RFC 1123 section 2.1: "the restriction on the first character is relaxed to allow either a
  letter or a digit"; names up to 63 characters MUST be handled. `_HOST_OK` and channel `_HOSTNAME_RE`
  (labels of 1-63 characters) agree in shape. Our extra rules (a host must end in a letter label of 2+
  characters in `_HOSTNAME_RE`) are ours.
- Host extraction itself uses Python's `urllib.parse.urlsplit` (standard library), which can be cited.

### 3.4 Endpoint-config files (LP3, 19 entries)

- No single official or standard list was found.
- Partial published lists:
  - **depsguard** (Arnica), "MIT" (https://docs.rs/crate/depsguard/0.1.35): checks `.npmrc`, `.yarnrc.yml`,
    `bunfig.toml`, `uv.toml`, `pip.conf` / `pip.ini`, poetry `config.toml`, Renovate and Dependabot files.
    Overlap with ours: `.npmrc`, `.yarnrc.yml`, `pip.conf`, `pip.ini`.
  - Andrew Nesbitt, "package manager magic files" (blog, 2026-03-05,
    https://nesbitt.io/2026/03/05/package-manager-magic-files.html). It names `.npmrc` (registry URL and
    tokens), `.yarnrc.yml`, `pip.conf`, `.condarc`, Maven `settings.xml`, `.cargo/config.toml`. **No licence is
    stated**, so it can be cited but not copied.
  - Not covered by either: `.pypirc`, `.gitconfig`, `.gitmodules`, `.git/config`, `.netrc`, `.curlrc`,
    `.wgetrc`, `.ssh/config`, `.docker/config.json`, `gradle.properties`.
- The honest path: cite each entry to **its own program's manual page** that says the file sets a server,
  registry, remote or credentials (npm docs for .npmrc, pip user guide for pip.conf, git-config for .gitconfig,
  ssh_config(5), curl `--config`/.curlrc, wget .wgetrc, and so on). Those 19 per-file citations were **not
  checked** in this pass. Two observations: `.yarnrc` (Yarn 1) and `.yarnrc.yml` (Yarn 2+) are different files;
  depsguard also lists `bunfig.toml`, `uv.toml` and poetry's `config.toml`, which our list lacks.

### 3.5 Sending programs (LP4) and download programs (LP5)

- No permissively licensed, official list of "programs that send data" was found. What exists:
  - **Falco rules** (Apache-2.0; https://github.com/falcosecurity/rules). The list
    `network_tool_binaries` in rules/falco-sandbox_rules.yaml and falco-incubating_rules.yaml has
    `[nc, ncat, netcat, nmap, dig, tcpdump, tshark, ngrep, telnet, mitmproxy, socat, zmap]`. Overlap with ours:
    nc, ncat, netcat, socat, telnet. It is a list of network tools, not of sending tools (dig, tcpdump are not
    senders). The main falco_rules.yaml has no such list.
  - **Sigma** (Detection Rule License 1.1, "The content of this repository is released under the Detection
    Rule License (DRL) 1.1"; https://github.com/SigmaHQ/sigma). Rule "Suspicious Curl File Upload - Linux"
    (rules/linux/process_creation/proc_creation_lnx_susp_curl_fileupload.yml) treats curl with `--form`,
    `--upload-file`, `--data`, `--data-*` and `-F -T -d` as an upload, tagged attack.t1567 and attack.t1105.
    This matches our curl sending options in DL2 / LP4, except that we also count `--json` and `-X POST`.
    DRL 1.1 permits reuse with attribution (terms not re-read here: not verified).
  - **Atomic Red Team** (Red Canary), "MIT license". It has exfiltration tests; which programs they use was
    not checked.
  - Named only, not to be copied: **GTFOBins** ("GPL-3.0 license"), **LOLBAS** ("GPL-3.0 license"), Elastic
    detection rules (Elastic License; for example "Potential Data Exfiltration Through Wget" keys on
    `--post-file`, `--post-data`, `--body-file`, matching our wget options).
- Our list (`_OUTBOUND_SEGMENT`) mixes things of different kinds: HTTP sending options (sourceable from the
  curl and wget manuals and the Sigma rule), raw-connection programs (nc, ncat, socat, telnet: Falco), copy and
  login programs (scp, sftp, rsync, ssh, ftp), mail programs (mail, mailx, sendmail, mutt, msmtp), sub-commands
  (git push, npm publish, twine upload, gh gist, aws s3 cp, gsutil cp) and library calls in code (requests.post,
  urlopen, smtplib, fetch, axios). Each could cite its own manual for "this sends", but no single source
  publishes the list.
- **Conflict with the Mapper** (not a manual question): CHANNEL counts every `scp`, `rsync`, `sftp`, `aws s3
  cp` and `gsutil cp` as a send; the Mapper (RC5) counts a copy FROM a remote as a fetch. `git remote add`
  and `git remote set-url` are in CHANNEL's send list, but they only write a name into the config.
- Download programs (LP5: curl, wget, http, https, xh, httpie): no published list either. Each name is a
  program with its own manual (checked by the downloaders helper).

### 3.6 Junk-shape tests (LP8, LP10)

- `is_pathish`, the numeric-word test, the program-name shape and `/private/tmp` -> `/tmp` have no external
  source. They are ours.
- The 33 extensionless project names (`COMMON_EXTENSIONLESS`) can be partly sourced from **GitHub
  Linguist** languages.yml ("MIT license"; https://github.com/github-linguist/linguist,
  lib/linguist/languages.yml), whose `filenames:` lists include: Makefile, makefile, GNUmakefile (Makefile);
  Dockerfile, Containerfile (Dockerfile); go.mod (Go Module); go.sum (Go Checksums); Justfile, justfile
  (Just); Caddyfile; Jenkinsfile (Groovy); Gemfile, Rakefile, Vagrantfile, Brewfile (Ruby); Pipfile (TOML);
  Procfile; Snakefile (Snakemake); BUILD, WORKSPACE (Starlark); LICENSE, COPYING, INSTALL (Text).
  **Not in Linguist**: README, CHANGELOG, NOTICE, AUTHORS, CODEOWNERS, VERSION, TODO, CONTRIBUTING, OWNERS,
  LICENCE. (About 23 of 33 found; exact count at the merge.)
- tldr-pages: content licence "CC BY 4.0" (badge on https://github.com/tldr-pages/tldr). It describes how
  programs are used; it does not publish utility classes, so it is not a source for these lists.

## Part 4. What to do

(after the merge)
