# Mapper clean-up: new command reader, junk removed. Marks written BEFORE the change (2026-12-01)

User instruction (chat, 2026-12-01): "do it" for (1) clean the junk out of the session map and
(2) connect the Mapper to the new command reader.

## What changes
The Mapper today is the offline drawer in `evaluation/lineage/` (branch `multiagent-groundwork`). It
reads shell commands with the old GPL reader (bashlex). On real maps it puts things that are not
files or programs on the map, for example loop words (`for`, `do`, `done`) as commands and search
patterns as files.

1. The Mapper moves onto the accepted new reader (tree-sitter-bash through
   `kavach/ministers/shell_ast.py`, tag `step1-L-accepted`, commit `e20f4ee`). New branch
   `mapper-clean` from that tag, new worktree. `evaluation/lineage/` and its tests are brought over
   from `multiagent-groundwork`.
2. Junk is removed by using the reader's own structure (which word is a program, which is an
   argument, which is a loop keyword, which is a pattern), not by lists of words to hide.

Not in this step: the live map inside `kavach/` (old branch `lineage-v1`), exits, map size limits,
the Overseer. No minister or rule is touched.

## Baseline (old Mapper, saved run `kavach-data/agentmap-runs/round4-full/report.json`)
9,901 sessions (practice halves only), 0 crashes, 9,901 identical on a second run, median 0.0113 s
per session. File nodes 249,163. Junk-shaped file nodes: 3,874 (1.55%); by the strict first
definition 9,424 (3.78%). Shell commands 514,675; reader failed on 62; fallback used on 4,519.
Spawn calls linked to a child: 93.07%.

**Junk command nodes are not counted in that report.** Before any code change, the helper counts
them on the saved drawings of that run (old Mapper output), with this fixed definition: a command
node whose name is a POSIX shell reserved word (POSIX.1-2024, Shell Command Language, section 2.4:
`!` `{` `}` `case` `do` `done` `elif` `else` `esac` `fi` `for` `if` `in` `then` `until` `while`) or
is only digits. That count is baseline J0 and is written into the report before the change is made.
`[` is a real program and is not junk.

## Marks
All on data we have looked at before; exploratory. Same session list as the baseline. Sealed halves
are never opened. Real session content stays outside git; counts only.

### P1. New reader only
No import of `bashlex` anywhere under `evaluation/lineage/`. PASS or FAIL.

### P2. Still solid
0 crashes; every session identical on two runs. PASS only at 9,901 of 9,901 (or all sessions run, if
some source files are no longer on disk; then the number is stated).

### P3. Junk file nodes do not get worse
Junk-shaped file nodes at or below 3,874, and the strict count at or below 9,424. FAIL if either
rises. The size of any fall is reported.

### P4. Junk command nodes go away
Against baseline J0 on the same drawn sessions:
- **PASS:** 90% or more removed.
- **UNCLEAR:** 50% to under 90% removed.
- **FAIL:** under 50% removed.
(These three lines are our own choice, fixed here.)

### P5. Nothing real is lost
- Spawn links: 93.07% or higher.
- Host nodes (sent to or fetched from): count not lower than the baseline's count on the same
  sessions (measured from the saved drawings before the change, like J0).
- File nodes whose edge basis is exact (`log-field`, `path-match`, `content-hash`): count unchanged.
PASS only if all three hold. Any fall is listed with its cause.

### P6. Speed
Median seconds per session reported. PASS at 0.025 s or less.

### P7. Tests and method
The lineage tests and the full suite pass. Every fix is general (by program and argument role) with
a unit test; no dataset strings, no per-case patches. Test commands are built so that no
token-shaped string is stored.

## Decision
- **GO** if P1, P2, P3, P5 and P7 pass and P4 is PASS or UNCLEAR.
- **STOP** if any of P1, P2, P3, P5, P7 fails or P4 is FAIL. A failed mark is not moved.
