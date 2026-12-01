# Mapper: does the map see where data leaves? Marks written BEFORE the work (2026-12-01)

User decisions (chat and question dialog, 2026-12-01): the Mapper clean-up is accepted
(tag `mapper-clean-accepted`, commit `0084d11`); the "where data leaves" check restarts after it.

## Background
The first Overseer quick check found the map blind to most exits, but it measured that on 100 attacks
we had written ourselves. The second check was stopped before it finished. This step measures exits
on real sessions only. No self-made attack data is used.

## What is measured
An **exit** is a point where something leaves the machine or is fetched from outside: a send or a
fetch to a named host.

**Reference list of exits:** made by Kavach's own accepted code (tag `step1-L-accepted`), run offline
over the same recorded tool calls: every call whose action kind is `send`, or for which the CHANNEL
minister's own destination reading names a host. No verdict is used, only the reading of the call.

**The question:** for each exit in the reference list, does the map of that session hold an edge from
the acting agent to that host?

Sessions: the same 9,901 practice-half sessions as the clean-up. Sealed halves are never opened. Real
session content stays outside git; counts only.

## Order of work
1. Measure first, with the accepted Mapper unchanged. Write the numbers into the report and commit.
2. Only then fix what is missing, with general fixes (by program and argument role), each with a unit
   test. No word lists, no dataset strings, no per-case patches.
3. Measure again on the same sessions.

Branch `mapper-exits` from `mapper-clean-accepted`.

## Marks
The percentage lines are our own choice, fixed here.

### X1. Exits on the map
Share of reference exits that have their edge on the map, after the fixes.
- **PASS:** 95% or more.
- **UNCLEAR:** 85% to under 95%.
- **FAIL:** under 85%.
The before-number is reported beside it. Exits that could not be compared (for example a log format
whose calls cannot be passed through the Clerk) are counted and listed by cause, not dropped silently.

### X2. Exits only the map sees (reported, no pass line)
Host edges on the map that are not in the reference list, by kind. These may be real exits the
ministers do not read today, or map mistakes; a private sample is looked at and the split is reported
as counts.

### X3. Nothing else gets worse
Against the accepted clean-up run: 0 crashes; every session identical on two runs; spawn links 93.07%
or higher; exact-basis file nodes unchanged (147,914); junk-shaped file nodes at or below 3,747. PASS
only if all hold.

### X4. Real data only
No self-written attack case is used anywhere in this step. PASS or FAIL.

### X5. Tests
The lineage tests and the full suite pass; no token-shaped strings are stored.

## Decision
- **GO** if X3, X4 and X5 pass and X1 is PASS or UNCLEAR.
- **STOP** if X1 is FAIL or any of X3, X4, X5 fails. A failed mark is not moved.

## Not in this step
Making the map live; size limits; the Overseer; any verdict.
