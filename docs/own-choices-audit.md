# Audit: everything we wrote or chose ourselves (started 2026-12-02)

The user's rule: nothing made up, nothing written on our own where a source should be found. On
2 December 2026 the user said this rule had not been taken seriously enough. This file lists every
in-house choice found so far, so each can be sourced, approved by the user, or removed. It was built
by searching the marks files and designs for the words "our own choice" and from the work log. It may
not be complete; new finds are added here.

Status words: NEEDS SOURCE (research first), SOURCE FOUND AFTER (we wrote it, a matching source was
found later), FLAGGED EARLIER (already reported to the user, not yet fixed), USER DECIDED (the user
chose it in chat).

## A. Pass and fail lines in the marks files (all chosen by us)

| Where | The line we chose | Status |
|---|---|---|
| mapper-cleanup, mapper-exits, mapper-exits-strict, mapper-additions, map-reading test | 95% pass, 85% unclear, below that fail | NEEDS SOURCE |
| mapper-exits-strict, mapper-additions, channel-destinations, direction label rule | two labellers must agree on 90% or more | NEEDS SOURCE (published agreement statistics and their interpretation exist; none was used) |
| knowledge-graph trial, context minister phase 1 | honest work matches on 5% of sessions or fewer; over 20% fails | NEEDS SOURCE |
| knowledge-graph trial, context minister phase 1 | attacks must match 20 points more often than honest runs | NEEDS SOURCE |
| mapper-live, mapper-additions, context minister | added time: median 1 ms, 95th percentile 5 ms | NEEDS SOURCE |
| mapper-live, mapper-additions | live equals offline: 100% pass, 99% unclear | NEEDS SOURCE |
| mapper-live | map size limit 5,000 nodes and 20,000 edges | NEEDS SOURCE |
| mapper-additions, channel-fix design | at most 16 staged hosts per file | NEEDS SOURCE |
| sample sizes | 200 items per labelled sample; 500 sessions and 5 cut points | NEEDS SOURCE |
| briefing card marks (earlier) | 40% pass, 60% fail | NEEDS SOURCE |
| fake-key marks | "only the intended change" wording | ours |

## B. Definitions and instructions written by us

| What | Where | Status |
|---|---|---|
| "A real exit" (connection or tool fetch/send; text only written is not an exit) | mapper-exits-strict marks | SOURCE FOUND AFTER (matches ATT&CK analytics, CaMeL, the agent sandboxes; see channel-destination-reading-research.md). It was written before that research. |
| Direction labels, version 1 (sent / fetched / other / cannot tell) | mapper-additions marks | ours; failed on labeller agreement |
| Direction labels, version 2 draft | mapper-direction-label-rule-v2-DRAFT.md | main labels now tied to RFC 9110, RFC 4254 and MITRE; three tie-breakers are ours. NOT USED. On hold. |
| "Junk command" = a POSIX reserved word, or only digits | mapper-cleanup marks | reserved words: POSIX (sourced). "only digits": ours. |
| "Junk-shaped file node" | the Mapper's quality tool (earlier work) | ours |
| "Match at k", "covered step" | knowledge-graph trial and gap view | ours (a counting convention) |
| "Flow edge" and the 2-step "slice" | map-reading test | ours |
| Twin = nearest harmless look-alike with one separating fact | twin ledger | the practice is sourced (Semgrep tests, Sigma filters); 37 twins were hand-written by us: FLAGGED EARLIER, awaiting team review |

## C. Design choices in the two designs (not built into verdicts yet)

| What | Status |
|---|---|
| Joining ATT&CK AN0166 with MITRE CAR-2013-05-005 for "download then run" (CAR only says its join "can possibly extend" to other copy protocols) | NEEDS SOURCE or user decision. **Already being built** (context minister phase 1). |
| The list of download programs (curl, wget, scp, rsync, sftp, httpie) | partly sourced (the analytic names curl, wget, scp, rsync); the rest come from our reader |
| Steps of one pattern may be done by different agents | ours; this is the new contribution, but it is our design, not a source's |
| Reading "same lineage" as the agent spawn chain; "current task" in place of a time window | ours |
| Recipient role: the whole-value rule for emails and numbers; the table of mail programs | ours |
| Which later calls count as "using" a staged file or variable (five rows) | ours |
| Fallback: with the map off or incomplete, behave as today | ours (a safety choice) |
| Phase 2 gates (1% of honest sessions; at most 1 of 300) | ours |

## D. Already in Kavach's code from before, with no source

| What | Status |
|---|---|
| Bearer-token rule numbers (24 characters, 3 character kinds, 3.5 randomness) | FLAGGED EARLIER; research done (use gitleaks' own rule); not yet changed |
| CHANNEL counts any email, link, phone-shaped or bank-shaped string anywhere as a destination | FLAGGED EARLIER; research done; USER DECIDED the full fix |
| CHANNEL's phone pattern, its list of 19 endpoint-config files, its list of sending programs | NEEDS SOURCE |
| The code's source tags for CHANNEL (T1041, T1567) differ from the registry's (T1700, AML.T0086, CWE-359, CWE-636) | to fix |
| The Clerk's tables of tool names and argument shapes | research done: no published table exists; stays data, each row should cite a source |
| **The Mapper's reading rules**: which argument of which program is a file, a host, a download target (about 30 general rules written by helpers across three steps) | NEEDS SOURCE. They were written from how the programs behave, with unit tests, but **no rule cites the program's manual**. This is the largest in-house body of rules. |
| The read-only utilities list | helper reported each has its official page; not re-checked by us |

## E. How checks were done (to be stated plainly everywhere)

- **"Two independent checkers" were two AI helpers, not people.** Each labelled without seeing the
  other's labels. No human has labelled any sample. Reports and the paper must say "two independent
  automated labellers" unless people do it.
- Spot-checks "by us" were done by the main AI session reading result files or re-opening sources.
- The 37 hand-written twins were reviewed by another AI, not yet by the team.

## What is on hold because of this audit
- The direction labelling guide, version 2: not used.
- No new marks file is written with self-chosen lines until the user decides how lines are to be set.

## Open question for the user
For the items marked NEEDS SOURCE: research each for an established source first. Where none exists,
the user decides: keep it stated as ours, change it, or drop the thing that needs it.

## User decisions, 2026-12-02 (after the sources research; see docs/audit-sources-*.md)
- Section A (pass lines, limits, sample sizes): no published source gives such numbers. DECIDED: report each result with its error range, no pass or fail line; earlier results are restated.
- Section E (labellers): DECIDED: the team labels a sample by hand as well; human and AI agreement reported apart.
- Direction labels (section B): DECIDED: dropped. The map records the facts the standards define, each with its source.
- Small no-source items (sections B, C): DECIDED: remove or replace each with the nearest sourced thing; changes listed for the user first.
- Still open: the reading rules and tool tables the manuals contradict or do not support (section D); the items in section C marked "ours" (steps by different agents, lineage as the spawn chain, recipient argument, the five-row "use" table).
