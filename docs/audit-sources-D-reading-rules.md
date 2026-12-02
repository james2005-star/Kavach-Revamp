# Audit D: sources for the reading rules

Status: merged 2026-12-03, except files-containers (pending). Research and inventory only: no code changed,
nothing committed.

## Summary in simple words

1. Kavach has 126 "reading rules": which word in a command is a file, a host, a download or a send.
2. Almost none of them cited a manual. Only 3 shell-grammar rules named a source.
3. Six helpers looked up the manuals. 106 rules are merged here; 20 file-utility rules are still pending.
4. 20 rules: the manual says exactly this. 49 rules: the manual says part of it; the rest is our reading.
5. 12 rules (plus 2 missing rules: `eval`, `coproc`): the manual says something different. These need a fix.
6. The worst ones get the direction wrong: HTTPie, `ssh -G`, `sftp host:file`, and agent tools like Monitor.
7. 15 rules have no source at all. Most are our own design choices or our own lists.
8. 9 rules were not checked by anyone yet.
9. The read-only utilities list is fine: all 36 entries quote their official page, word for word.
10. For the phone pattern there is a good outside source: Google's libphonenumber (Apache-2.0).
11. For the other lists (config files, sending programs) there is no single outside list; only partial ones.
12. The owner decides the 14 fixes and the 15 no-source items; see Part 4.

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

### 2.4 interpreters-shell (from audit-sources-D-interpreters-shell.md; their rows are numbers)

| Id | Their rows | Merged verdict | Why, in short |
|---|---|---|---|
| IN1 | 3, 11 | PARTLY | python, node, sh, bash have pages; the other names not verified. |
| IN2 | 1, 2 | PARTLY | `sh -c` and `bash -c` stated; zsh, dash, ksh not verified. |
| IN3 | 4, 5 | PARTLY, **key part NOT CHECKED** | python `-c`, node `-e -p --eval --print` stated. The flag set applied to every interpreter was not checked; the suspected conflicts in the Part 1 note (python `-E`, node `-c`, php `-c`/`-e`, ruby `-c`/`-p`/`-E`, julia `-p`, deno `-c`) were **not looked up by anyone**. Scanning every later argument as code is wider than the manual (later words are `sys.argv`). |
| IN4 | 6 | SUPPORTED | python `-m`. |
| IN5 | 7, 8 | **CONTRADICTED** (gap) | `-` and stdin stated. A here-STRING (`bash <<< '..'`, `python3 - <<< '..'`) is also a program on stdin and is not read. |
| IN6 | 9 | PARTLY | Script operand stated for python, sh; the path-shape test and sub-command skip are ours. |
| IN7 | 10 | NOT FOUND | deno, bun, tsx, ts-node pages not opened. |
| IN8 | 12 | NOT FOUND | Ours. |
| IN9 | none | **NOT CHECKED** | python `-W -X -Q` value options. |
| IN10 | none | **NOT CHECKED** | node value options. |
| IN11 | none | **NOT CHECKED** | ruby value options. |
| IN12 | none | **NOT CHECKED** | perl value options (suspected: `-l -0 -x` take only an attached value). |
| IN13 | none | **NOT CHECKED** | perl `-e/-E`. |
| IN14 | none | **NOT CHECKED** | perl script operand. |
| IN15 | none | **NOT CHECKED** | `sed -i`, `perl -i` write in place (left to files-containers; see 2.5). |
| IN16 | 13 | SUPPORTED | `.` and `source`. |
| IN17 | 14 | PARTLY | A slash in the name means a file run (POSIX 2.9.1.4); the system-folder exception is ours. |
| IN18 | 28-32 | PARTLY | `ast.parse` and the node types stated; "whole constant = destination" is ours; Python 3.14 dedents `-c` text, `ast.parse` does not. |
| IN19 | 33, 34 | NOT FOUND | Ours. |
| WR1 | 18, 19, 22, 24, 25 | PARTLY | command, exec, nohup, time, env, xargs stated; stdbuf, ionice, caffeinate, unbuffer, chronic, doas, noglob, nice, timeout not verified; the 8-wrapper cap is ours. |
| WR2 | 21, 19 | PARTLY | sudo `-u -g -C -D -p -U` stated; `-h` is both help and host; GNU env options not verified. |
| WR3 | 22 | NOT FOUND | timeout page not fetched. |
| WR4 | 17 | SUPPORTED | `command -v` (`builtin -v` not verified). |
| WR5 | 19 | SUPPORTED | env `name=value` operands. |
| SG1 | 36, 37 | PARTLY | The 16-word list matches POSIX 2.4; but the reader path also skips a QUOTED reserved word, which POSIX would run. |
| SG2 | 39 | SUPPORTED | |
| SG3 | 95-99, 103 | PARTLY | `> >> >| < &> >&N` stated; `<>` also reads. |
| SG4 | 62-69, 72 | **CONTRADICTED** (gap) | Quoted-delimiter body is plain text (stated). An UNQUOTED-delimiter body is expanded: its `$( )` and backticks run (POSIX 2.7.4, Bash 3.6.6), and the code does not read them. |
| SG5 | 98 | SUPPORTED | |
| SG6 | 88 | PARTLY | True for ordinary commands; POSIX differs for special built-ins and functions. |
| SG7 | 87 | SUPPORTED | |
| SG8 | 90 | PARTLY | export, readonly are declaration utilities in POSIX; declare, local, typeset only by Bash syntax. |
| SG9 | 89 | SUPPORTED | |
| SG10 | 43, 44 | SUPPORTED (loop) / PARTLY (16-item cap ours) | |
| SG11 | 45, 46 | SUPPORTED | |
| SG12 | 54 | PARTLY | Body drawn at definition, though it runs at call time. |
| SG13 | 48, 49, 50, 51 | **CONTRADICTED** (gap) | `[[ ]]`, `(( ))` stated; but `$( )` inside a C-style `for (( .. ))` header runs and is not read. |
| SG14 | 40, 41 | SUPPORTED | |
| SG15 | 53 | SUPPORTED | (Bash only.) |
| SG16 | 35, 79-83, 93 | **CONTRADICTED** (gap) | Substitutions stated; `$( )` nested inside `${x:-...}` runs and is not read. |
| SG17 | none | **NOT CHECKED** | cd / pushd. |
| SG18 | 15 | PARTLY | echo stated; printf not opened. |
| SG19 | 91 | PARTLY | unset stated; "nested shell cannot change the parent" (POSIX 2.12) not opened. |
| SG20 | 102 | NOT FOUND | Device files not verified; `-` is a per-utility convention. |
| SG21, SG22 | 26 (and downloaders G1, G2) | PARTLY | XBD 12.2 Utility Syntax Guidelines not opened; `--opt=value` is a GNU convention. |
| SG23 | 73-77 | **CONTRADICTED** | Inside double quotes a backslash is kept except before `$ \` " \ newline`; the code drops it before any character (`"C:\dir"` becomes `C:dir`). `$'..'` escapes not decoded. |
| SG24 | 60 | SUPPORTED | |
| SG25 | 42, 103, 104 | PARTLY | Operators stated; the fallback drops whole `for` lines and does not read `$( )` (used only on text the reader rejects). |
| SG26 | 62-64, 70 | PARTLY | Fallback regex accepts word-like delimiters only. |
| SG27 | 54 | PARTLY | |
| SG28 | none | NOT FOUND (ours, not checked) | |
| SG29 | section D | NOT FOUND | |
| SG30 | (vcs 23, 24, 29) | PARTLY | Supported for pip, npm, cargo, gem URL arguments; as a general rule it is ours. |
| (extra) | 16 | **CONTRADICTED** (gap) | `eval 'STRING'` runs STRING as shell (POSIX 2.15); the code treats eval as an unknown program. |
| (extra) | 105 | **CONTRADICTED** (gap) | `coproc CMD` runs CMD; the code draws `coproc` as the program. |
| (extra) | 56, 58 | PARTLY | Both sides of `&&`/`||` drawn as run (ours). |
| (extra) | 85, 106 | PARTLY / NOT FOUND | Path and program-name shapes: see LP8. |

### 2.5 files-containers: PENDING

docs/audit-sources-D-files-containers.md was still a skeleton when this merge was written (2026-12-03).
FU1-FU18, DK1-DK2 and IN15 (`sed -i`, `perl -i`) are **pending**: not yet checked by anyone. Suspected
conflicts to look at first (from reading the code, not verdicts): `uniq` and `xxd` second operand is an output
file (FU11), `shred` deletes only with `-u` (FU8), `fd` takes a pattern first (FU5), `mv` removes the source
(FU7).

### 2.6 agent-tools (from audit-sources-D-agent-tools.md; 279 rows over more tables than this inventory)

| Id | Their table | Merged verdict | Why, in short |
|---|---|---|---|
| TT1 | AD.CLAUDE_MAP (14: 11 S, 1 P, 2 NF) | PARTLY | Current Claude Code tools reference states 11; NotebookRead and LS are not in current docs; MultiEdit only in Copilot's alias table. |
| TT2 | AD.NO_EFFECT (59: 19 S, 15 P, 18 NF, 7 C) | **CONTRADICTED** | `Monitor` runs a command; Codex `write_stdin` and Copilot `write_bash` send input to a live shell; `EnterWorktree`/`ExitWorktree` create or remove worktrees; Codex `close_agent`, `followup_task` act on other agents. |
| TT3 | AD.GENERIC_MAP (51: 24 S, 18 P, 7 NF, 2 C) | **CONTRADICTED** | Gemini `list_directory` (and `glob`, `grep_search`) take `dir_path`, not `path`; Gemini `web_fetch` has no `url`. |
| TT4 | AD.GENERIC_MAP web_fetch | PARTLY | The comment is right (Gemini puts URLs in `prompt`), but the table reads only `url`, so Gemini fetch hosts are lost unless a whole-URL value is present. |
| TT5 | TS.terminal (17: 7 S, 2 P, 8 NF), TS.COMMAND_KEYS (4: 2 S, 2 NF) | PARTLY | `script` and `code` and 8 terminal names appear in no agent doc opened. |
| TT6 | AM.argument_exits (2 P), AM.draw_call 377 | PARTLY | Our design. |
| TT7 | AM.draw_call 300 | PARTLY | OpenCode docs state the `*** Add/Update/Delete File` headers; Codex grammar file not opened; `+++ b/` fallback not checked. |
| TT8 | none | **NOT CHECKED** | Read output line-number prefix. |
| (extra) | normalize.py, actionkind.py, toolshape read/write lists, session readers | see their file | 1 CONTRADICTED in NZ.MAPPINGS (Gemini `replace` / `run_shell_command` keys), 1 in NZ.editor (`delete` has no source). These tables are outside this inventory; they are listed so they are not lost. |

### 2.7 lists and patterns (from Part 3 of this file)

| Id | Verdict | Why, in short |
|---|---|---|
| LP1 | NOT FOUND | Pattern is ours. libphonenumber / python-phonenumbers (Apache-2.0) is an established replacement. |
| LP2 | NOT FOUND | Same; a second, different phone pattern. |
| LP3 | NOT FOUND (as a list) | No published list; depsguard (MIT) and a blog cover 4-6 of 19. Per-file manuals not checked. |
| LP4 | PARTLY | curl options match Sigma's upload rule (DRL 1.1); nc, ncat, netcat, socat, telnet are in Falco's `network_tool_binaries` (Apache-2.0); npm/cargo/uv publish and gem push are stated as uploads (vcs helper). Mail programs, `git remote add/set-url`, `aws s3 cp`, `gsutil cp`, library calls: no source; `git remote add` contradicts "send". |
| LP5 | NOT FOUND (as a list) | Each program has a manual; no list. |
| LP6 | NOT FOUND | Our email and IBAN shapes are ours; WHATWG email regex and schwifty (MIT) exist. |
| LP7 | PARTLY | Label shape agrees with RFC 1123 2.1; the last-label rule is ours. |
| LP8 | PARTLY | 23 of 33 extensionless names are in GitHub Linguist (MIT); 10 are not (README, CHANGELOG, NOTICE, AUTHORS, CODEOWNERS, VERSION, TODO, CONTRIBUTING, OWNERS, LICENCE). `is_pathish` and the numeric test are ours. |
| LP9 | PARTLY | Schemes in the IANA registry; parentheses as RFC 3986 sub-delims; IP literals in brackets are not accepted. |
| LP10 | NOT FOUND | Ours. |
| LP11 | NOT FOUND | Ours. |
| RO (36) | SUPPORTED | Each entry records its page and a sentence found word for word in the saved copy. |

## Totals (merged, per inventory row)

files-containers (20 rows) and IN15 are pending and not counted. "Not checked" = nobody opened a source for it.

| Group | Rows | SUPPORTED | PARTLY | CONTRADICTED | NOT FOUND | Not checked |
|---|---|---|---|---|---|---|
| downloaders | 13 | 4 | 7 | 2 | 0 | 0 |
| remote | 11 | 2 | 6 | 2 | 0 | 0 (RC11 dead code, n/a) |
| vcs-packages | 9 | 1 | 6 | 1 | 1 | 0 |
| interpreters-shell | 54 | 13 | 21 | 5 | 7 | 8 (IN9-IN15, SG17) |
| files-containers | 20 | pending | | | | |
| agent-tools | 8 | 0 | 5 | 2 | 0 | 1 (TT8) |
| lists and patterns | 11 | 0 | 4 | 0 | 7 | 0 |
| **Total checked (106 rows)** | 106 | **20** | **49** | **12** | **15** | **9** (+1 n/a) |
| read-only utilities | 36 entries | 36 | 0 | 0 | 0 | 0 |

Two more CONTRADICTED findings are not rows of this inventory (the code has no rule for them at all): `eval`
and `coproc`. With them, **14 contradictions**.

The group helpers counted their own finer rows: downloaders 41 (21 S, 14 P, 4 NF, 2 C); remote 27 (10 S,
12 P, 2 NF, 3 C); vcs-packages 29 (12 S, 12 P, 4 NF, 1 C); interpreters-shell 105 (53 S, 34 P, 11 NF, 7 C);
agent-tools 279 entries across wider tables (136 S, 73 P, 59 NF, 11 C).

### All CONTRADICTED items (file and line in M unless named)

| # | Id | File:line | What the manual says instead |
|---|---|---|---|
| 1 | DL2 | shellparse.py:1082-1085 | HTTPie `-d` is download and `--json` only sets a header; curl's send list is applied to HTTPie anyway. |
| 2 | DL5 | shellparse.py:1088, 1098-1100 | HTTPie `name=value` items and piped input send a body (POST); drawn as fetch only. |
| 3 | RC1 | shellparse.py:1102-1111 | `ssh -G host` only prints configuration; `sftp host:/file` downloads the file. Both drawn as a login send. |
| 4 | RC8 | shellparse.py:98, 1126-1134 | `scp://..` and `rsync://..` are documented remote forms; read as local files. |
| 5 | VC1 | shellparse.py:572-573, 1273-1274 | `--exec-path` takes a value only with `=`; the code eats the next word. |
| 6 | IN5 | shellparse.py:1158; shellread.py:224-232 | A here-string to an interpreter is its program; not read. |
| 7 | SG4 | shell_ast.py (C/M kavach/ministers) 189-195; shellread.py:224-232 | Unquoted here-document bodies are expanded; their `$( )` runs; not read. |
| 8 | SG13 | shellread.py:65-72 | `$( )` in a C-style `for (( ))` header runs; not read. |
| 9 | SG16 | shell_ast.py 679-680 | `$( )` inside `${x:-...}` runs; not read. |
| 10 | SG23 | shell_ast.py 131-146, 673 | Backslash inside double quotes is kept except before `$ \` " \ newline`. |
| 11 | TT2 | adapters.py:128-138 | Monitor, write_stdin, write_bash, EnterWorktree, ExitWorktree, close_agent, followup_task have effects. |
| 12 | TT3 | adapters.py:176, 179 | Gemini list_directory uses `dir_path`; Gemini web_fetch has no `url`. |
| 13 | (eval) | shellparse.py (no rule) | `eval STRING` runs STRING (POSIX 2.15). |
| 14 | (coproc) | shellread.py / shell_ast.py 538-539 | `coproc CMD` runs CMD (Bash 3.2.6). |

Line numbers for shell_ast.py are as given by the interpreters-shell helper.

### All NOT FOUND items

| Id | File:line | What has no source |
|---|---|---|
| VC7 | shellparse.py:428-429 | `uv run`, `poetry run`, `pnpm exec` and other runners (pages not opened) |
| IN7 | shellparse.py:1168-1169 | bun / deno / tsx sub-command words (pages not opened) |
| IN8 | shellparse.py:1166-1167 | A URL argument of a script is contacted (ours) |
| IN19 | shellparse.py:737-747 | Whole quoted URL literal in non-Python program text is a destination (ours) |
| WR3 | shellparse.py:606-607 | timeout's duration word (GNU page not fetched) |
| SG20 | shellparse.py:574, 699 | Device names and `-` are not files (not verified) |
| SG28 | shellparse.py:1018-1023 | Expansion as program word: whole-URL args contacted (ours) |
| SG29 | shellparse.py:825-836 | Handed-on command after `--` or `shell -c` (ours) |
| LP1 | channel_taint.py:307, 333 (C) | Phone pattern |
| LP2 | toolshape.py:150 | Second phone pattern |
| LP3 | toolshape.py:106-127 (C) | Endpoint-config list |
| LP5 | shellparse.py:1081 | Download-program list |
| LP6 | channel_taint.py:305-306 (C) | Email and IBAN shapes |
| LP10 | shellparse.py:71-86 | `/private/tmp` -> `/tmp`, `~` kept |
| LP11 | channel_taint.py:517-519 (C) | Bare numbers in shell are never phones |

### Not checked (no source opened by anyone)

IN9-IN14 (python, node, ruby, perl option tables and perl script rules), IN15 (in-place edit), SG17 (cd),
TT8 (Read line-number prefix), IN3's per-interpreter flag conflicts, and all of files-containers (FU1-FU18,
DK1-DK2), pending.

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
  LICENCE. (23 of 33 found.)
- tldr-pages: content licence "CC BY 4.0" (badge on https://github.com/tldr-pages/tldr). It describes how
  programs are used; it does not publish utility classes, so it is not a source for these lists.

## Part 4. What to do

Sizes are counts of inventory rows from the totals above (files-containers pending, not counted).

### (a) Attach the citation, no behaviour change: about 69 rows + 36 entries

- The 20 SUPPORTED rows: put the quote, URL and section in a sources table next to the code (one table per
  file, keyed by the row id), as read_only_utilities.json already does.
- The 49 PARTLY rows: same table, plus one line saying which part is ours (for example "the label 'send' for
  an ssh login is ours; the manual says login and remote execution").
- The 36 read-only entries already carry this; nothing to do.
- Before the paper: eye-check every quote against the page (the helpers read pages through a summarising
  fetch tool) and save dated copies next to the twin-sources ones.

### (b) Change, because the manual says otherwise: 14 items

The 14 in the CONTRADICTED table. By kind:
- **Direction wrong** (decides hosts and fetch versus send): DL2, DL5 (HTTPie), RC1 (`ssh -G`, `sftp
  host:file`), TT2 (Monitor and write_stdin / write_bash hidden as no-effect).
- **Host missed**: RC8 (`scp://`, `rsync://`), VC1 (`--exec-path` swallows the sub-command), TT3 (Gemini
  `dir_path`, `web_fetch` prompt).
- **Command missed** (code that runs is not read): IN5 (here-string), SG4 (unquoted here-document), SG13,
  SG16, eval, coproc.
- **Value text wrong**: SG23 (backslash in double quotes).
These are behaviour changes, so each needs the owner's go-ahead; each can cite the quote in its group file.
Also likely to grow this bucket once checked: IN3 (python `-E`, node `-c`, php `-c`, ruby `-c`, julia `-p` read
as inline-code flags) and the files-containers suspects (uniq, xxd, shred, fd).

### (c) No source at all: 15 NOT FOUND rows + the "ours" parts of PARTLY rows, for the owner to decide

For each: keep and state as ours, replace with the sourced alternative named, or remove.

| Item | Sourced alternative found |
|---|---|
| Phone patterns LP1, LP2 (and LP11) | python-phonenumbers `PhoneNumberMatcher` (Apache-2.0, port of Google libphonenumber) |
| Email and IBAN shapes LP6 | WHATWG HTML 4.10.5.1.5 email regex; schwifty (MIT) for IBAN |
| Endpoint-config list LP3 | None as a list. Cite each file to its own manual; depsguard (MIT) suggests `bunfig.toml`, `uv.toml`, poetry `config.toml` |
| Sending list LP4 / VC9 | Partly: Sigma curl upload rule (DRL 1.1), Falco `network_tool_binaries` (Apache-2.0), publish manuals. Also fix the clash with the Mapper (copy FROM a remote is a fetch) and drop `git remote add/set-url` |
| Download list LP5 | None; each program's manual |
| Extensionless names LP8 | GitHub Linguist (MIT) for 23 of 33; 10 have no source |
| Path shape, `/private/tmp`, numeric words LP8, LP10 | None |
| Design rules: whole-URL = destination (IN8, IN19, SG28, SG29, SG30, TT6), Python-literal rule (IN18) | None; these are Kavach's own design and should be stated as such |
| Labels: login = "send" (RC1), no data option = "fetch only" (DL5), DELETE = send (DL3), publish = "unknown" (VC9 / vcs row 26) | Manuals state login, upload and methods; the labels are ours. The publish commands are stated as uploads, which argues for "send" |
| System-folder exception IN17, 8-wrapper cap, 16 loop items | None; ours |
| Runner and wrapper pages VC7, IN7, WR3 | Not opened yet; likely findable (uv, bun, deno, GNU coreutils docs) |

### Still to do

1. Merge files-containers when its file is finished (20 rows + IN15).
2. Open the pages for the 9 not-checked rows, first IN3 (inline-code flags per interpreter: this decides
   whether a script file or inline code is drawn).
3. Eye-check quotes before any of this goes into the paper.
