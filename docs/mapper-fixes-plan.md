# Plan: Mapper fixes from the manuals (branch `mapper-fixes`)

Written 6 December 2026, before any code. Base: `secret-file` at `21f4776`. Audit read:
`docs/gate-mapper-audit.md` on branch `gate-mapper-audit` (387 rows, 55 contradicted; 147 probes, 40 fail).

Rules I work under: made-up commands only, no benchmark data, no measurement. Changes only in
`kavach/lineage/shellparse.py`, `kavach/lineage/shellread.py` and their tables (the source register
`kavach/lineage/reading_sources.json` counts as their table). The Mapper was first committed on the evening of
30 Nov, which the owner counts as new, so its code may be fixed. I do not reorganise the Mapper, do not touch
CHANNEL's files and change no verdict rule. Every change names its manual section and has a positive test and a
harmless twin taken from the manual's wording or example.

## Where the manuals are opened

This container cannot reach man7.org, gnu.org, pubs.opengroup.org, git-scm.com, sudo.ws or man.openbsd.org
(the network policy refuses them). I open each manual's own source file where its project publishes it on
GitHub (raw.githubusercontent.com), or the project's site where reachable (nodejs.org). The register entry
records the exact address opened and the sha256 of the copy. **POSIX pages could not be opened**: where a row
rested on POSIX alone I write "could not verify" and rely on a manual I did open (dash, bash, GNU), or leave the
row.

## What I change (in this order)

| # | Change | Source to open |
|---|---|---|
| 1 | `sudo -e` / `sudoedit` edits files and runs no command; `sudo -l`, `-v`, `-k`, `-K`, `-V`, `-h` (alone) run no command; `-U user` takes a value | sudo(8) source, `docs/sudo.mdoc.in` |
| 2 | `doas -C config ...`: "No command is executed"; the config file is read | doas(1) source, OpenBSD `usr.bin/doas/doas.1` |
| 3 | `env -S string`: the string is split and run; a string with an escape or a variable that I cannot split gives a skip reason, never silence. `env -C dir`: the command's files are under `dir` | GNU coreutils `doc/coreutils.texi`, env invocation |
| 4 | `xargs -I replace-str` (also `-i`, `--replace`): a word holding the replace string is not a file name | GNU findutils `xargs.1` (POSIX xargs: could not verify) |
| 5 | Shells: with `-c` the command string is the first operand after the options (`sh -c -e '...'`); `-o name` takes a value; `-n` (noexec) reads and runs nothing | bash manual (Invoking Bash; The Set Builtin), dash(1) |
| 6 | Syntax checks are not execution: `node -c` / `--check`, `ruby -c`, `php -l` / `--syntax-check`. The file is read, not run | Node.js CLI page, ruby(1), PHP command line options |
| 7 | `deno file`: "The `run` subcommand is optional" | Deno docs, `deno run` |
| 8 | `command -p -v name`: with `-v` or `-V` nothing runs, wherever the option stands | bash manual, Bash Builtins (`command`) |
| 9 | `is_pathish` / `_Ctx.add`: `.` and `..` are paths. A quoted word is taken as written: spaces, `!`, `(`, `[`, `{` no longer drop it and quoted pattern characters are not a glob | path_resolution(7); bash manual, Quoting and Filename Expansion |
| 10 | git remotes in every form the manual lists: `ssh://`, `git://`, `ftp(s)://`, and the scp-like `[user@]host:path` with no `user@`. For `push` the host is contacted to send; for `clone`, `fetch`, `pull`, `ls-remote` to fetch | git manual, GIT URLS (`Documentation/urls.adoc`), git-push |
| 11 | A redirection to or from `/dev/tcp/host/port` or `/dev/udp/host/port` is a connection, not a file: output is a send, input a fetch | bash manual, Redirections |
| 12 | Silent "cannot see": when curl or wget has a URL operand the reader cannot read (`curl $UNSET/x`, `curl "$URL"`), a skip reason is recorded, so the call is not "read in full". Same for `env -S` it cannot split | no manual needed: this records what the reader did not read |
| 13 | Remaining contradicted rows where the manual is clear and the fix is small: the `sed -i` test that also fires for `cmp -i` (GNU cmp); `xh --curl` prints and sends nothing (xh manual); `rsync --backup-dir DIR` takes a value (rsync(1)); `curl --output-dir` joins the `-o` name (curl manual) | each tool's manual source |

Item 12 changes what "read in full" says for those calls. That is the point of the item; I report which
probes change.

## What I leave, and why (to be listed in full in the report)

Rows that need a design choice or a wider rewrite, not a row fix: per-process records (issue 1), one host test
for placeholders (issue 2), variables and loop items in paths (issue 3), `curl -O` / `wget` default file names
in the Mapper (issue 6: the logbook's own reader already has them), retiring the fallback tokenizer (issue 9),
the 162 uncited option rows (issue 11), the tool tables (14), the Python readers (15). Rows whose manual I
cannot open. Rows for programs with editions that disagree (macOS / BSD options).

## Tests

`tests/test_mapper_fixes.py`: for each item a positive case and a harmless twin, both from the manual's own
wording or example, each naming its register id. A test also checks that every new register entry has an
address, a date and a quote.

Probes: the audit's 147 made-up commands are run before and after. I report how many of the 40 fails now pass,
and every probe of the 107 whose events changed, with the reason.

Full suite: run once on this branch and compared with the base run (155 failed, 2 errors). Only new failures
are reported.

## Stop rules

- A fix that needs a file outside the two modules and their register: stop, report it, do not make it.
- A manual I cannot open: "could not verify"; the row is left.
- A probe among the 107 that changes for the worse: stop and look before going on.
- A new failure in the suite that is not a test pinning a reading this plan says it changes: stop and look.
