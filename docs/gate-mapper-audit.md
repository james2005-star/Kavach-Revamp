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
