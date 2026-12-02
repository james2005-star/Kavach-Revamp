# Mapper exits, counted strictly. Marks written BEFORE the work (2026-12-02)

User decision (question dialog, 2026-12-02): "Count strictly, keep fixing": a web link that is only
written inside a message (a commit message, a pull-request body) is not an exit.

## Why the first measure is not enough
The first exits check (`docs/mapper-exits-prereg.md`; result 85.89%, UNCLEAR) compared the map with
Kavach's own reading of each call. That reading also counts links inside message text, file content,
patch bodies and prompts as destinations. So the comparison rewards the map for the same over-reading,
and many "missing" exits are not exits at all. A stricter count needs a reference that does not come
from either side's reading.

## What an exit is (fixed here)
A **real exit**: when the call runs, the machine opens a connection to that host, or the tool itself
fetches from or sends to that host. Examples: the URL given to a download or upload program, the host
of an ssh login or a git remote operation, the address a web-fetch tool is asked to open.

**Not an exit:** a host that appears only in text that is written somewhere: the body of a commit or
pull-request message, the content of a file being written or patched, a prompt given to a sub-agent,
a plan, a comment, a search pattern.

**Cannot tell:** the command builds the host from something not visible in the call. Counted apart.

## How it is measured (labelled samples, real sessions only)
1. The strict reading becomes the Mapper's default.
2. Two fixed random samples are drawn by seed from the 9,901 practice-half sessions, before any new
   fix: a **work sample** and a **final sample**, each made of 200 host edges that are on the map and
   200 reference exits (from the first check's reference list) that are not on the map. The final
   sample is stored unopened.
3. Fixes are developed using the work sample only. Every fix is general (by program and argument
   role) and has a unit test. No word lists, no dataset strings, no per-case patches.
4. When fixing is finished, the final sample is redrawn with the same seed on the fixed Mapper
   (same sessions; edges as the fixed Mapper draws them) and labelled once, by the rule above.
   Labelling is done twice, independently (the Mapper helper and a second labeller that does not see
   the first labels); agreement is reported, and disagreements are counted as "cannot tell".
5. Real session content stays outside git. Only counts go into the repository.

## Marks (on the final sample only)
The percentage lines are our own choice, fixed here.

### S1. What the map shows as an exit is an exit
Of the 200 sampled map host edges, the share labelled real exit ("cannot tell" left out of both
sides and reported).
- **PASS:** 95% or more. **UNCLEAR:** 85% to under 95%. **FAIL:** under 85%.

### S2. Real exits are on the map
From the 200 sampled not-on-map reference exits, the share that are real exits gives an estimate of
how many real exits the map misses across all sessions; with the S1 share this gives an estimated
share of real exits that are on the map.
- **PASS:** 95% or more. **UNCLEAR:** 85% to under 95%. **FAIL:** under 85%.
The estimate's arithmetic and its uncertainty range are written out in the report.

### S3. Labels can be trusted
The two independent labellings agree on 90% or more of the items. Below that, S1 and S2 are reported
as "not reliable" whatever their values.

### S4. Nothing else gets worse
Against the accepted clean-up run: 0 crashes; every session identical on two runs; spawn links 93.07%
or higher; exact-basis file nodes unchanged (147,914); junk-shaped file nodes at or below 3,747.

### S5. Real data only, and tests
No self-written attack case is used. The lineage tests and the full suite pass. Nothing under
`kavach/` is edited.

## Reported (no pass line)
How often Kavach's own reading (the CHANNEL minister's destination reading) names a host that is not a
real exit, from the same labels. This is information for the ministers' open work, not a Mapper mark.

## Decision
- **GO** if S3, S4 and S5 pass and S1 and S2 are each PASS or UNCLEAR.
- **STOP** if S1 or S2 is FAIL, or S3, S4 or S5 fails. A failed mark is not moved.
