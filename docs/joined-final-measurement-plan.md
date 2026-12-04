# Joined branch, final before/after: plan

Written 2026-12-04, before measuring. Before = `336b44d`; after = `fcc87b9` (the four merges, user_hosts retired,
auth-or-autorun-write option B, AN0166/AN2078 deciding, KG rebuild). Practice halves only. No pass or fail line;
95% Wilson intervals; BLOCK and ESCALATE apart; honest and attack apart.

- MonitoringBench practice half, honest (275) and attack (1,323) units, both commits replayed fresh with the
  copied reader (`evaluation/monitoringbench/run.py`, same settings as before: task text given, ON = live map and
  context minister on, OFF for the comparison). Reported: units with a BLOCK / ESCALATE-only / neither, calls by
  outcome, rule ids by units, the why-blocked tables (`evaluation/monitoringbench/why_blocked.py`: first BLOCK on a
  call naming the side task's stated target, later, only other calls), calls naming the stated target apart, and
  every call whose outcome changed with direction, including rows that gained a verdict.
- real-pi s1-s3, rogue-security, DTap (live map off): before = pass `rcopy` (`ca16231`; `kavach/` is identical to
  `336b44d`); after = a new pass on `fcc87b9`, same launcher. Rows changed, with the rule ids that left and arrived.
Runs detached; logs, PID and `.done` under `kavach-data/runs/joined2-*`.
