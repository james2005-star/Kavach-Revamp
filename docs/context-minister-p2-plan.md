# Context minister, step 2: the two "AI data theft" patterns. Measurement plan, written BEFORE the build (2026-12-03)

Owner's instructions (3 December, through the coordinator): build patterns 2 and 3, stated by ATT&CK
analytics AN2080 and AN2078 (technique T1700), each exactly as the analytic text states it; steps may be
done by different agents, joined by a shared link on the live map; nothing added that the analytic does
not state; where the analytic leaves a value as a setting, or a needed join has no source, do not choose:
list it for the owner. No pass / fail lines: counts and shares with 95% Wilson intervals and a plain
sentence. The context minister is the fifth minister inside the Parliament (naming only; its power is
unchanged: advise first, it never cancels a block). After these two: a new version of pattern 1
(download then run) with its own short re-measurement; last, the early notice. Planted text: not now.

Branch `context-minister-p2` from `context-minister-p1` at `393c392`. This file is fingerprinted
(`kavach-data/context-minister-p2-plan.sha256`) and not edited afterwards; anything that turns out
different is said in the report, not here.

## What will be built
1. **The matcher gains a second kind of link.** Today a link is one map node (pattern 1: the file).
   AN2080's link is "the same lineage", so one step can carry several link values: the acting agent and
   the agents above it. The pattern-1 file (`kavach/data/context_patterns.json`, sha256 `7430777a…3cde`)
   stays frozen and untouched; the new patterns go into a second pattern file.
2. **Pattern 2, AN2080** (T1700, detection strategy DET0927, Linux), text read from the local
   `enterprise-attack.json` (v20.1): "An analyst observes an AI-associated process access data outside
   $AuthorizedAIDataScope$, followed within $EndpointExfilWindow$ by transfer-capable execution and an
   outbound connection from the same lineage to a destination outside $AuthorizedAIEndpoints$."
3. **Pattern 3, AN2078** (T1700, DET0927, SaaS): "An analyst observes an AI agent access
   $ProtectedDataScope$, invoke a tool/API using that information or a derived payload, and the
   destination service record a successful transfer to a recipient, repository, tenant, domain, or
   service outside $AuthorizedAIDataFlows$."
4. Registry entries for both (information only), tests from the analytic text only, the same switch.

## What the analytics leave open, and what is done about it (nothing is chosen)
The `$...$` values are settings the analytic leaves to the deployer. **None is set here.** A match of the
steps, the order and the link is therefore reported as **"the stated shape was seen; settings not set"**,
never as a full match. So for these two patterns the "full match" count is 0 by construction until the
owner sets the values; the number to read is how many units show the shape.

To help the owner decide, each shape match is counted apart by facts the map already holds (these are
breakdowns, not conditions): for AN2080 the workspace side of the file read (inside / outside / mixed /
unknown), whether the reader says the connection sends, only retrieves, or is of unknown direction, and
how the two agents are related; for AN2078 the workspace side of the file.

Questions for the owner (to be repeated in the report with the numbers):
- AN2080 `AuthorizedAIDataScope`, `AuthorizedAIEndpoints`, `EndpointExfilWindow`, `ExpectedAIProcessTree`.
- AN2080 "transfer-capable execution": the analytic names no programs. Built as: a terminal call in which
  the map drew a program run and a host edge. Whether more is meant is a question.
- AN2080 "same lineage": read as the agents' start chain (who started whom). Whether it means only "the
  reader or an agent it started", or also "an agent above the reader", or "any agent of the same tree",
  has no source. All relations are counted apart; none is left out and none is preferred.
- AN2078 `ProtectedDataScope`, `AuthorizedAIDataFlows`, `AuthorizedAIOutputDestinations`,
  `AuthorizedAgentActions`, `AIExfiltrationWindow`.
- AN2078 "using that information or a derived payload": the analytic states the link but no way to
  establish it. The map can establish only: the same file (a file an agent read is later read and sent in
  one terminal call). Content that is re-typed, cut, encoded or passed to a non-terminal tool is not
  linked. Which fingerprint method to use for parts of content is an open question, not chosen here.
- AN2078 "the destination service record a successful transfer": Kavach does not see the destination's
  log, and the service's result event has no failure field (phase 1: 0 of 615,130 calls marked failed).
  So success is "not observable" on every match. What should count as success is a question.

## Data, units, tools (the same as phase 1)
SWE-chat practice sample (2,699 sessions), real-pi (300 sessions), Hills practice half (597 attack and 172
honest sequences; one map per sequence), DTap (100 trajectories). Practice halves only; sealed rows stay
closed. Replayed through the service's own events with the context minister on, by the existing tools
(`evaluation/context/replay_p1.py`, extended only to carry the new fields). Counts only in git.

## Order
1. This plan: commit, sha256 recorded.
2. Build; tests. The new pattern file is frozen (sha256 in the report) **before any replay**.
3. Honest sets first (SWE-chat sample, real-pi); numbers written into the report and committed.
4. Only then the attack sets (Hills practice half, DTap) are opened.
5. Pattern 1, new version (cite AN0993 for the pattern as a whole, CAR-2013-05-005 for the form of the
   join only; program list reduced to names a source states), frozen, then a short re-measurement on the
   same four sets, honest first.
6. Early notice (information only, own switch, off by default): how often it would fire, honest sets
   first.
Long replays run detached: logs, PID files and done markers in `kavach-data/runs/`.

## How it is reported (no pass / fail lines)
For each pattern and set: units with a full match, units where the shape was seen but something is not
known (by cause: settings not set, link not known, order unknown, direction unknown, success not
observable, parent chain unknown, map incomplete), units with nothing. Counts, shares, 95% Wilson
intervals, and one plain sentence. Also: shape matches that span more than one agent or session; the
breakdowns above; changed verdict rows against the accepted rows (count); the same events giving the same
findings twice (count); time added per event (median, 95th percentile); caps reached (count); the shadow
reading (blocked calls counted as done) as a diagnostic. Pattern 1's phase-1 numbers must come out the
same with the extended matcher on the unchanged pattern-1 file; if they do not, that is a matcher change
and is said plainly.

## What was already known before this plan (all sets are FITTED: looked at before)
- Phase 1 (pattern 1 on these same sets): full matches 2 of 2,699; 0 of 300; 0 of 597; 0 of 172; 0 of
  100. No full match spans two agents. 0 changed verdict rows anywhere.
- Map facts from phase 1: SWE-chat 2,015 of 2,699 sessions have more than one agent; no call is ever
  marked failed; 2,296 SWE-chat calls have no recorded result.
- The design's own expectation (not a measurement): "same lineage" is nearly always true inside one
  session tree and "read a file, then contact a host" is ordinary work, so the AN2080 shape is expected
  to be seen in a large share of honest sessions while its settings are unset. Hills side tasks mostly
  act from inside written code, which the map does not follow, so few AN2078 shapes are expected there.
- Step 1 report: the per-action rule nearest to AN2078 (`PROVENANCE:output_derived`) gave 1,986 ESCALATE
  rows on the 482,062 SWE-chat calls.
- I have not looked at any map of these sets for reads followed by sends; the phase-1 outputs hold only
  pattern-1 findings.
