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
