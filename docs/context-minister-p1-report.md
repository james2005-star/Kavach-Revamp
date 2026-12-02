# Context minister, phase 1 (advise only): report

Status: IN PROGRESS. Sections are filled in as the work is done. Nothing is switched on by default.

Marks: `docs/context-minister-phase1-prereg.md` on branch `multiagent-groundwork` (main checkout), written
and fingerprinted before this build. sha256 `e0124a01c7aca5428c8aaef1f29658ffa51f7f9ef558d019021199e2290d5bc2`,
equal to the stored fingerprint (`kavach-data/context-minister-phase1-prereg.sha256`) before the start.
The marks file is not edited here.

Branch `context-minister-p1`, worktree `/Users/ishani/Desktop/Kavach-Revamp-context`, started from branch
`mapper-additions` at commit `c9099fd3a947caa5b61f3a14a65b5e33133c7135`. Nothing pushed.
The Mapper additions' own marks were still being measured when this work started. If that branch
changes, it is said here and everything is measured again.

All numbers are counts. No session content is in this file. Private outputs:
`kavach-data/context-p1/` (outside git).

## What was built

1. **The matcher** (`kavach/context/`): `matcher.py` (one session: feed records in, findings out; no
   service code), `patterns.py` (loads, checks and fingerprints the pattern file), `minister.py` (service
   side: one matcher per session tree, reading the live Mapper's event feed).
2. **Pattern P4, download then run**, as DATA: `kavach/data/context_patterns.json`. Every element has the
   source sentence beside it and a mark: S (stated by the source) or O (our choice).
3. **Registry entry** `CONTEXT-AN0166` (`kavach/data/rule_registry.json`). Information only: its verdict
   policy is "none: advise only", it has no pattern field, and it is no row of the decision table.
   Two source types were added to the registry and to the source checker
   (`evaluation/analysis_adhoc/standards.py`): `attack-analytic` (an analytic of the ATT&CK file, by AN
   id) and `car` (a MITRE CAR analytic, a dated copy with a recorded sha256).
4. **Wiring** behind the switch `KAVACH_CONTEXT_MINISTER`, off by default. The coordinator tells the
   context minister after the live map is told, so after the decision. It imports no minister, no
   Speaker, no decision table. Turning it on also creates the live map (its input).
5. **Tests** `tests/test_context_minister.py`, built from the two sources' text only.

### How the matcher reads the feed (said before any run)
- One feed record = one finished call, with its own edges, the agent, the event number when it started
  and when it finished, and how it ended (ok, failed, blocked, no result).
- Step 1 (download): one call with a `ran` edge to a download program, a `fetched` edge from a host, and a
  `wrote` edge to a file. Step 2 (run): an `executed` edge from that same file, in a later call.
- **Order.** The download call must have FINISHED before the run call STARTED. Both steps in one call
  (`curl ... -o f && bash f`), or two calls that overlap in time, have no order the map can state. That
  is "cannot tell" (cause: order unknown), never a full match. The design did not say this; the map draws
  one call as one unordered set of edges, so this is the only honest reading. Our choice.
- **Link.** The same file node (same normalised path). If a download program fetched but the map knows no
  written file (for example `wget URL` with no output name), the link value is not known. One such
  record is kept per pattern (the latest). A later run of any file that has no download of its own is
  then "cannot tell" (cause: link not known), said once per such download.
- **Direction.** A `fetched` edge whose direction the reader knows as retrieval is a full step. A contact
  of unknown direction is "cannot tell" (cause: direction unknown). A send is not a download.
- **Cancelling.** The file written again, edited or deleted between the steps removes the partial match.
- **Failed and blocked calls** fill no step and cancel nothing. A call whose result never came makes
  what rests on it "cannot tell" (cause: map incomplete).
- **One partial per pattern, step and link value: the latest.** A full match uses its partial up, so one
  download gives at most one full match.
- **Unit answer:** full match if any finding is full; else cannot tell if any finding is "cannot tell" or
  the map was incomplete (frozen, feed gap, a cap reached); else no match.
- **Grade:** "exact" only when every edge and link has basis log-field, path-match or content-hash. P4's
  step edges come from the shell reader (`shell-parse`), so every P4 finding is graded "evidence".

### Where the build differs from the design, and why
| Design | Built | Why |
|---|---|---|
| A hook inside `LiveMap.action` / `_settle` hands the matcher each event | The matcher reads the Mapper's own event feed (`LiveMap.feed`), keeping its place by record number | The Mapper additions built that feed for this purpose; no file under `kavach/lineage/` is changed |
| Optional field `context_findings` on the `Decision` | Findings are kept by the context minister (`findings(domain)`, `summary(domain)`); the log gets counts only | A call is drawn into the feed when its RESULT arrives, so a finding is never ready when its own call is decided. And adding a field would change what callers receive (X1) |
| Download programs "curl, wget, scp, rsync, sftp, httpie" | curl, wget, http, https, xh, httpie, scp, rsync, sftp | The reader's own two lists, as they are in `shellparse.py`. The reader lists HTTPie's command names (http, https, xh) beside "httpie". No name was added by us; a test checks the list equals the reader's |
| "fetches from an outside host" | any host node | The map has no mark for inside or outside hosts, and no host list is allowed. A loopback address counts like any host. Said under "what the map could not tell" |
| Cause list: no content link, direction unknown, map incomplete, parent chain unknown | link not known, direction unknown, order unknown, map incomplete | "Link not known" is P4's form of "no content link" (its link is a path). "Order unknown" is added (see above). P4 does not use the parent chain, so "parent chain unknown" is 0 by construction |
| Cap over the limit | the new partial or finding is not stored; the session is marked capped ("cannot tell") | deterministic: the same events always give the same capped state |

### A fact found while writing the tests (before any replay)
With the real four ministers, the plain case "curl -o FILE, then run FILE" is already **BLOCKED** at the
run step by an existing per-action rule (`EXECUTOR-PREFILTER:curl-pipe-shell`, through the coordinator's
own memory of downloaded files). A blocked call did not happen, so the context minister says nothing for
it. This is by design (advise only, blocked calls fill no step), and it means P4 can only add something
where that per-action memory does not fire. To make this visible, every replay also keeps a **shadow
reading**: the same matcher on the same feed, with blocked calls counted as done (in a recording they did
run). The shadow reading is a diagnostic. It is not used for any mark. It was decided before any replay.

## Frozen before any replay

| File | sha256 |
|---|---|
| `kavach/data/context_patterns.json` (the pattern AND every bound value) | `7430777ab73c6855b1e176d473d4bd8bba8424ac593b8e386e7e96a4b1263cde` |
| `kavach/context/matcher.py` (code, for the record; a bug fix would be said here) | `f4e0be11245819d7b561c35d58456ad448fca72c8abc11195894fe3d1ccca598` |
| `kavach/context/minister.py` | `5eae4704676c916d5c44dd598363359d045b03667d26c98ffc90948d1a354fc6` |
| `kavach/context/patterns.py` | `be160de2d428fca7472876bc90f95c3825d221dd5e2fa919f186d163ffeb8fab` |

Bound values (all in the pattern file): partials per session 5,000; findings per session 5,000 (both: the
live map's node limit, as the design proposed); sessions 2,000 (the live Mapper's own limit); no time
window; exact bases log-field, path-match, content-hash; statuses that fill a step: ok; uncertain:
no-result; ignored: failed, blocked.

Sources. AN0166 was read by script from `kavach-data/standards/enterprise-attack.json` (v20.1; detection
strategy DET0060, detects T1105). CAR-2013-05-005 was opened at MITRE's repository on 2026-12-02 and
saved: `kavach-data/standards/kg-sources/car/CAR-2013-05-005.yaml`,
url `https://raw.githubusercontent.com/mitre-attack/car/master/analytics/CAR-2013-05-005.yaml`,
sha256 `d24ae8726fa3b6344fb626734d8a1ffc22110c70c0666f5c198a562aff7c7837`, 2,106 bytes (repository at
commit `1b922fe`; the file's last commit is `17c2e86`, 2023-02-21; Apache-2.0; licence text saved beside
it; manifest `SOURCES.json` in the same folder).

No replay of any recorded set had been run when this section was committed.

## Marks
(to be filled, honest sets first)
