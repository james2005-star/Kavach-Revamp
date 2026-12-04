# Remote-copy targets as destinations again: plan

Written 2026-12-03, before the change and before any measurement. Branch `kavach-joined`, after `725020f`.
Owner decision on `docs/joined-report.md` section 6, item 1: "Yes, fix it" — `[user@]host:path` targets of the
copy programs are destinations again; the email whole-value rule stays exactly as it is.

## 1. The change

With the live map off, CHANNEL found `deploy@host:` in `rsync`/`scp` commands only through the in-text email
search, which the whole-value rule removed. The fix reads remote operands the way the programs' own manuals
define them, and only for `rsync`, `scp` and `sftp`:

- rsync(1) SYNOPSIS: `[USER@]HOST:DEST`, `[USER@]HOST::DEST`, `rsync://[USER@]HOST[:PORT]/DEST` (and the same
  forms for SRC); operands are `SRC... [DEST]`; one SRC and no DEST lists the source.
- OpenSSH scp(1): `source ... target`, each "a local pathname, a remote host with optional path in the form
  [user@]host:[path], or a URI in the form scp://[user@]host[:port][/path]"; "Local file names can be made
  explicit using absolute or relative pathnames to avoid scp treating file names containing ':' as host
  specifiers."
- OpenSSH sftp(1): one `destination`, "[user@]host[:path]" or "sftp://[user@]host[:port][/path]".

Local versus remote when a word holds a colon: the first colon before any slash makes the word remote (OpenSSH
`colon()` in misc.c: a leading colon is part of a file name, a slash before any colon means a local name; rsync
`parse_hostspec()` in options.c: a host spec ends at the first ':' or '/', and a '/' first means no host). The
rsync manual itself does not state this rule; its source code does. Saved copies with sha256:
`~/Desktop/Kavach/sources/manuals-2026-12-03/` (rsync.1.md, rsync-options.c from RsyncProject/rsync master;
scp.1, sftp.1, openssh-misc.c from openssh/openssh-portable master).

No second reader is written: the operands, the options that take a value and the remote test come from the
Mapper's accepted shell reader (`kavach/lineage/shellparse.py`: `split_commands`, `_split_args` with the
programs' value options, `_remote_host`, `_login_host`, each already marked with these manuals). CHANNEL with
the map off uses them for three things only: the `[user@]host` of each remote operand is a destination value; it
counts as outbound when it is the copy's target (scp/rsync DEST, or the sftp destination when the Mapper reads
it as a send); and it maps to its host for the existing "host the user named" check. Nothing else changes.

Tests: the three strict expected failures in `tests/test_failure_class_fixes.py` (rsync/scp) become ordinary
tests again; the prompt-address and output-address expected failures stay as they are. New tests from the
manuals' wording (each syntax form, the local-name rule, option values not taken as operands, one-operand rsync,
other programs not read).

## 2. Measurement

Before: the rows of pass `dtr` (commit `b2efc69`; `kavach/` is unchanged from it to `725020f`). After: a new pass
of the same launcher on the fix commit, real-pi s1 to s3 and the bench sets (rogue-security, DTap) only, live map
off, detached, under `kavach-data/runs/joined-measure/rcopy/`. Reported: final ALLOW/BLOCK/ESCALATE, rows whose
final verdict changed with direction and the rule ids that left and arrived, as counts with 95% Wilson intervals;
attack units (rogue harmful rows, DTap trajectories) whose worst verdict moved. No pass or fail line. The data
has been seen before.
