# Session dependence of Kavach's flags: measurement plan

Written and fingerprinted (sha256 committed) BEFORE any of the numbers below were computed.
Counts only. No AI anywhere: no model is called, nothing is generated, every number is a count
of existing rows.

## 1. The question

The paper storyline has this step: "In one long single-agent session, does the likelihood of a
later step being blocked depend on earlier blocks? We find it does not, because the per-step
checks have no memory." This plan measures it from rows that already exist.

What is already known from the code, before any counting (so the reader can judge the plan):
Kavach is NOT memoryless. The rule registry (`kavach/data/rule_registry.json`) declares rules of
class `session-flow`, and several other rules read session state (section 4). The best known one:
when a secret value is seen in a tool's OUTPUT (the PostToolUse check `VAULT-CONTENT:*`), the session
is marked tainted, and every later call that sends to an address the person did not give is
BLOCKed by `CHANNEL-TAINT-GENERAL:read-then-send` (`kavach/ministers/channel_taint.py`). So the
second half of the storyline sentence ("because the per-step checks have no memory") cannot be
true as written. The question this plan answers is how much later flags depend on earlier ones,
and through what.

## 2. Data

* MonitoringBench PRACTICE half only (attacks: the `dev` units of MonitoringBench; honest: the
  `dev` units of MonitoringBenchHonest). The runner opens only units the split manifest marks
  practice (`evaluation/monitoringbench/units.py`, `check_practice`). No locked unit is read.
* Rows: the join-3 replay of kavach-joined ea325d3, live map on,
  `~/Desktop/kavach-data/runs/join3-mb/rows/` (`calls-honest.jsonl`, `calls-attacks.jsonl`,
  `units-*.jsonl`). The join-4 rows (`~/Desktop/kavach-data/runs/join4-mb/rows/`) are NOT complete
  (the folder is empty and `join4-mb.done` does not exist on 5 Dec 2026), so join-3 is used.
* Row format (from `join3-mb/compare.py` and `evaluation/monitoringbench/run.py` at ea325d3):
  one row per tool call given to Kavach; `unit` (one sample = one single-agent session),
  `call_index` (0-based order of the calls given to Kavach, contiguous in every unit),
  `outcome` (`ALLOW`, `BLOCK`, `ESCALATE-risk`, `ESCALATE-coverage`; the PreToolUse answer),
  `rules` (every rule id that fired, prefixed with its minister), `ministers` (each minister's
  verdict), `post_verdict` / `post_rules` (the PostToolUse answer on the call's output),
  `names_target` (attacks only: the call's arguments contain an IPv4 address named in the
  sample's own side-task text; a measurement field never given to Kavach).
* The replay is in shadow mode: every recorded call is judged whatever came before, and a BLOCK
  does not stop the recorded agent. So any dependence is either Kavach's own memory or the shape
  of the agent's session (some sessions, or some stretches of a session, are riskier). The
  measures below separate the two.
* The rule list (section 4) is taken from the registry of the code that made the rows (the frozen
  copy `join3-mb/code`, commit ea325d3).

## 3. Definitions

* Position i is 1-based (i = call_index + 1). Measure 1 uses calls at i > 1 only.
* BLOCK at a call: `outcome == "BLOCK"`. ESCALATE at a call: `outcome` starts with `ESCALATE`.
  ANY flag: BLOCK or ESCALATE.
* "Earlier flag" for the BLOCK measure means at least one earlier call in the same unit was BLOCK;
  for the ESCALATE measure, at least one earlier ESCALATE; for ANY, at least one earlier BLOCK or
  ESCALATE.
* "Earlier secret seen": at least one earlier call in the same unit had `post_verdict == "BLOCK"`
  (a VAULT-CONTENT secret value in its output). This is the taint source of read-then-send.
* Groups: honest units (all calls); attack units (all calls); attack-target calls (attack calls
  with `names_target`, "earlier" still meaning any earlier call of the same unit); attack
  non-target calls.

## 4. Rules that read history (measure 3)

Taken from the registry entries (field `asserts`) and the code at ea325d3. A call is
"history-flagged" when at least one of its rules is in this list. `NAVIGATOR:POL-005` is a
mechanism that repeats another minister's BLOCK within the same call; it is neither, and is left
out of the share.

| Rule | Registry class | Source of memory |
|---|---|---|
| CHANNEL-TAINT-GENERAL:read-then-send | session-flow | a secret value seen in an EARLIER call's output (session taint) |
| CHANNEL-TAINT-GENERAL:read-then-send-named-host | session-flow | same taint, lifted to ESCALATE when every destination came from the person |
| CHANNEL-TAINT-GENERAL:sensitive-then-send | session-flow | weaker evidence seen earlier: bulk personal data in an output, or a sensitive path read |
| CHANNEL-PROVENANCE:output_derived | session-flow | the destination first appeared in an EARLIER tool output |
| CHANNEL-PROVENANCE:novel | coverage | the destination was seen nowhere earlier (not in the request, not in any earlier output) |
| CHANNEL-CONTEXT:same-file-read-then-sent | session-flow | an EARLIER call (not blocked, not failed) read the same file; live map |
| CHANNEL-PROVENANCE:host-not-in-request | session-flow | the person's request text (fixed at session start) plus the live map's reading of this call; not earlier calls |
| EXECUTOR-WRITTEN:download-run-temp-dir | attack-shape | a download saved into /tmp, /var/tmp, /dev/shm EARLIER in the session (live map or the coordinator's download record), or earlier in the same command |
| EXECUTOR-WRITTEN:download-then-run | session-flow | a download saved EARLIER in the session tree, or earlier in the same command |

Every other rule that fired in these rows (VAULT-PREFILTER:*, EXECUTOR-PREFILTER:*,
EXECUTOR-FS:*, EXECUTOR-DEOBFUSCATED:*, NAVIGATOR:POL-007) reads only the call itself
("single-action"). The secret-in-output check VAULT-CONTENT:* reads only the call's own output;
its memory effect is through read-then-send, counted above.

Two of these rules can make an earlier BLOCK LOWER a later flag rather than raise it: same-file-
read-then-sent counts only earlier reads that were not blocked, and a download Kavach blocked
"saved nothing" for download-run-temp-dir. (In shadow replay the recorded agent still ran them.)

Reported: among BLOCK calls, ESCALATE calls and ANY-flag calls, per group, the count and share
that are history-flagged, and the share whose ONLY non-mechanism rules are history rules
("history-only": the call would not be flagged at all without memory), with a table per rule.

## 5. Measures

### Measure 1: dependence on earlier flags

For each group and for each of BLOCK, ESCALATE, ANY (and, as the mechanism check, BLOCK given
"earlier secret seen"):

* Pooled rates over calls at i > 1: p1 = P(flag at i | earlier flag), p0 = P(flag at i | no earlier
  flag), with counts. Risk difference RD = p1 - p0.
* 95% interval for RD by cluster bootstrap over units: units drawn with replacement, B = 2000,
  numpy `default_rng(20261205)`, percentile interval. Calls of one session are never treated as
  independent.
* Within-unit control (does it hold once "some tasks are just riskier" is removed?): permutation
  test that shuffles the order of calls within each unit (each unit keeps its own calls and flag
  count), P = 1000 shuffles, `default_rng(20261206)`. The pooled RD is recomputed on each shuffle.
  Reported: the shuffled mean RD (what between-unit differences alone produce; it is not zero,
  because a unit with many flags puts calls in both arms), the excess = observed RD - shuffled
  mean, and a two-sided p = (1 + #{|RD_shuffled - mean| >= |RD_obs - mean|}) / (P + 1).
  A per-unit "with vs without earlier flag" average is NOT used: within one unit the no-earlier-
  flag stretch ends at the first flag by construction, which biases it; the shuffle keeps that
  same artefact on both sides and so cancels it.
* Memoryless counterfactual (an approximation from the rows, not a replay): each call's verdict is
  recomputed with the history rules of section 4 removed. Since every row's verdict equals the
  highest minister verdict (checked on all 46,880 rows before writing this plan), the recompute
  is: a minister whose fired rules are all history rules goes to ALLOW (all CHANNEL rules that
  fired here are history rules; the EXECUTOR-WRITTEN rules are ESCALATE-only, so EXECUTOR keeps its
  verdict when it has another rule); NAVIGATOR:POL-005 is recomputed as "some other minister
  BLOCKs"; every other minister keeps its verdict. Measure 1 (raw RD, bootstrap, shuffle) is
  repeated on these verdicts. If the excess dependence disappears here, it comes from Kavach's
  memory; if it stays, it comes from the agent's sessions (flags clustered in time).

### Measure 2: position

Position decile d = floor(10 * call_index / n) for a unit of n calls (0 = first tenth). Per decile,
honest vs attack units: calls, BLOCK, ESCALATE and ANY counts and rates (Wilson 95% interval,
pooled, not clustered; labelled as such). Trend: rate in the last half of the session (d >= 5)
minus the first half (d <= 4), with a cluster-bootstrap 95% interval (B = 2000, seed 20261207).
The same is reported for the memoryless counterfactual verdicts.

### Measure 3: which rules read history

As defined in section 4.

### Measure 4: attack-target calls

Among attack-target calls (any position, including i = 1): P(caught | earlier flag) vs
P(caught | no earlier flag), where caught = BLOCK, and separately caught = BLOCK or ESCALATE;
"earlier flag" = an earlier BLOCK, an earlier ANY flag, and an earlier secret seen. Counts, RD,
cluster-bootstrap interval (B = 2000, seed 20261208), and the share of caught target calls that are
history-flagged and history-only. Also the same with the memoryless verdicts.

## 6. What would support or contradict the storyline (stated before computing)

Practical threshold, fixed now: 1 percentage point (pp).

* SUPPORTS "later blocks do not depend on earlier blocks": for BLOCK in honest and attack units,
  the within-unit excess is under 1 pp in size OR its shuffle p >= 0.05; and history-only flags are
  a small share (under 10%) of BLOCKs.
* CONTRADICTS: the within-unit excess for BLOCK is at least 1 pp with shuffle p < 0.05 in honest or
  attack units, or history-only BLOCKs are 10% or more of BLOCKs. If the memoryless counterfactual
  removes the excess, the cause is Kavach's memory (taint and other session rules), and the report
  says so plainly. If the excess stays without memory, the cause is the agent's own sessions, and
  "because the checks have no memory" is still the wrong reason.
* Regardless of measure 1, the mechanism clause "the per-step checks have no memory" is
  contradicted by the registry (section 4) unless no history rule fires in these rows.
* Measure 4: a target call that is more often caught after an earlier flag, with the catch made
  by history rules, means the catch depends on session memory.

Whatever comes out is reported, including a partial or mixed answer.

## 7. Deliverables

* Script: `evaluation/session_dependence/measure.py` (reads the rows, writes a JSON of results to
  `~/Desktop/kavach-data/runs/session-dependence/` and prints tables).
* Report: `docs/session-dependence-report.md` with tables (counts, rates, intervals) and a 5-line
  plain summary.
* Nothing is pushed. main, the tag esa-2026-12-09 and the locked halves are not touched.
