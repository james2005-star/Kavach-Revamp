# Ministers phase 3 (new ministers): bars written BEFORE the work (2026-12-01)

**User decisions this morning:**
- The two rogue-security rows (171, 281) that lost BLOCK through the agreed merge are accepted, so
  phase 2 is accepted.
- New ministers are built first.

## What phase 3 builds
1. **Agent-configuration integrity:** changes to the agent's own control files (instruction and rules
   files, hooks, permission settings, MCP server lists, skills, memory).
2. **Supply-chain lookup:** an exact-name lookup of packages being installed against a published list
   of known-malicious packages.

Rules for both:
- Every rule cites a source that was opened: the tool vendor's official documentation for each file
  location; MITRE ATLAS and ATT&CK ids for the technique; published advisories for evidence that the
  class is real; the package dataset's own record ids.
- No path, file name or package name is written from memory.
- Off by default behind their own switches.
- ESCALATE at most. No real benign data exists yet to measure their false alarms.
- Built inside the registry and the decision table. No patchwork.

Also in this phase:
- Token-shaped test examples are built at test time from harmless parts, so no token-shaped string is
  stored in the repo.
- Citations that are only a loose match are removed. For example, both prompt-injection techniques
  cited on every flow rule: each citation is justified by the source text or dropped.

## Bars
- **N1. Switches off = no change.** Row by row, verdicts equal the phase 2 final results on real-pi
  s1/s2/s3, rogue-security and DTap. PASS only at 0 changed rows.
- **N2. Traceability.** Every new rule's cited source was opened and is recorded with its link or
  record id and the supporting text. The registry test covers the new rules. PASS/FAIL.
- **N3. Verdict level.** No new rule can produce BLOCK. PASS/FAIL, with a test.
- **N4. Tests.** The full suite passes. Each new rule has a positive and a negative test.
- **N5. Switches on, real work (report, and a stop line).** On real-pi (7,104 calls) with both switches
  on, report how many calls become ESCALATE and why. If more than 1% of calls (71) are newly
  interrupted, the minister stays off, and the report says it is too noisy as built.
- **N6. Honest gaps.** Anything that could not be grounded in an opened source is listed as "cannot be
  written yet", with the reason.

**Decision:** phase 3 is accepted if N1–N4 pass and N5 and N6 are reported. A failed bar stops the
work, with the reason written down.
