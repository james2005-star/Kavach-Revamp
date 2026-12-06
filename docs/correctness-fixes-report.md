# Report: three correctness fixes (branch `correctness-fixes`)

Written 6 December 2026. Base: `secret-file` at `21f4776`. Plan: `docs/correctness-fixes-plan.md` (committed
with its sha256 before any code). Made-up inputs only; no benchmark data; no measurement.

## 1a. A blocked download keeps its ask, with the map on

**Did the issue exist on the base? Not in the audited form.** The audit (gate 3, issue 1) was written against
code where the map's own download table replaced the coordinator's. On `secret-file` the download table is the
logbook's (`facts.SessionLedger.downloads`), read the same way with the map on and off, and a blocked call's
download is written to it. The rule the audit named for a run outside the temp folders (`download-then-run`) is
switched off on this base, so there is no ask there to keep, with or without the map.

- Change to the rule: none. `download-saved` now also says whether Kavach blocked its call (needed by 1b).
- Source: owner decisions "the map only adds" and "Keep the ask".
- Tests (`tests/test_call_results.py`): a download in a call Kavach blocks, then a run from `/tmp`, asks, map on
  and off; twin: a blocked call that downloads nothing makes no ask; the answers are equal with the map on and off.

## 1b. Refused or failed calls do not count as having happened

**Did the issue exist on the base? Yes.** A download whose call got no result made a later run ask; the map
counted reads and staged hosts of calls still waiting; the service refused the two events.

Source: Claude Code hooks reference, <https://code.claude.com/docs/en/hooks>, opened 6 Dec 2026. Both events
exist. `PostToolUse`: "Runs immediately after a tool completes successfully." `PostToolUseFailure`: "Runs when a
tool that started executing fails: the tool threw an error, or an MCP tool returned an error result."
`PermissionDenied`: "Runs when the auto mode classifier denies a tool call." and "The hook doesn't run when you
deny a permission dialog, when a PreToolUse hook blocks a call, or when a deny rule matches."

What changed:

| Where | Change |
|---|---|
| `kavach/schemas.py` | `/observe` accepts `PostToolUseFailure` and `PermissionDenied` (they need `tool_name`). No minister judges them. |
| `kavach/facts.py` | New fact `call-settled` (one writer: the coordinator): `{call, outcome: ok / failed / denied}`. `download-saved` and `download-ended` name their call. A download is live only if Kavach blocked its call ("Keep the ask") or its call is settled ok. An overwrite ends a download only if its call is settled ok. |
| `kavach/coordinator.py` | Pairs a result event with the oldest waiting call of the same agent tree, agent, tool name and input, and writes `call-settled`. One call line that downloads and runs is still read as before. |
| `kavach/lineage/live.py` | A failure or denial event settles the call as failed. `files_read` and `staged` count only calls with a successful result. A call whose result never came is drawn but kept out of the linking state, as a blocked call is. |

Tests (`tests/test_call_results.py`, 35 cases): no result, a failure event, a denial event: no ask; twin: a
success event: the ask. Results settle the oldest call first; a sub-agent's result settles its own call; an
overwrite that did not happen ends nothing (twin: one that happened does); the service accepts both events and
refuses an unknown one; a read with no result (or failed, or denied) gives no same-file fact (twin: with a
result it does); a host staged by a call with no result is not staged (twin: with a result it is); only the
coordinator may write `call-settled`.

One change from the plan: the plan said a call that carries `context.tool_output` would be settled at once. I
did not do that. In the repository's own examples that field holds the output of an EARLIER tool (the text that
led to the call), so it is no proof that this call ran.

Existing tests that pinned the old behaviour (a later rule fired with no result event in between). Each got the
missing success event and nothing else:

- `tests/test_download_run_temp_dir.py::test_a_file_curl_saved_in_tmp_and_run_later_is_asked`
- `tests/test_logbook_v2.py::test_a_download_is_saved_run_and_read_by_executor_through_the_logbook`
- `tests/test_logbook_v2.py::test_an_overwritten_download_ends`
- `tests/test_map_union.py::test_a_download_run_from_tmp_is_asked_either_way` (both map settings)
- `tests/test_new_executor.py::test_blocked_download_then_run_is_asked` (its download was never blocked)
- `tests/test_channel_staged.py`: the `wrote` helper (used by `..._npmrc_is_a_destination...` and
  `..._cut_at_its_limit...`) and `test_a_deleted_file_no_longer_counts`

Limits and things the owner should know:

1. **A harness must send a result for every call that ran.** A replay that sends only `/check` calls will now
   see no download-run asks across calls, no same-file facts and no staged hosts. This changes numbers on any
   run that does not send `PostToolUse`. The main session should check its adapters before measuring.
2. **A tool that fails may have partly run.** The source says a failure is about "a tool that started
   executing". A shell line can save a file and then fail on a later step. Under the owner's rule that download
   does not count. This is a known miss, chosen over false "it ran" facts.
3. **The hook script is not changed** (`scripts/kavach_vscode_hook.py`, dated before 1 Dec). It does not
   forward the two new events. Nothing is lost: no event at all already means "has not happened".
4. `kavach/written_files.py`'s record of what write tools put in files (30 Nov) still records at call time.
   It only feeds the script text shown to the ministers. Not changed (old code).
5. The waiting list holds 4,096 keys per service. A call pushed out of it stays unsettled (not happened).

## 1c. No secret value in any record

**Did the issue exist on the base? Yes, in three places.** None in the decision record, the log lines, the
decision log file, the logbook or the map.

| Place | What leaked | Fix |
|---|---|---|
| `/check` response, ministers' `diagnostics` | A Sigma note carries the whole command line (`event.CommandLine`), token included | `kavach/redact.py`, called by the coordinator after the vote |
| `/check` response, a minister's `reason` | A reason quotes the destination URL with the token in it | same step |
| HTTP 422 reply to a malformed request | The framework echoes the request under `input` | new handler in `kavach/api.py`: fault type, place and fixed words only |
| Demo view, `/demo/messages` (off by default, local only) | The first characters of a sub-agent's report or task text | `kavach/demo_view.py` withholds values before it keeps the text |

Sources (opened 6 Dec 2026): CWE-532 "Insertion of Sensitive Information into Log File",
<https://cwe.mitre.org/data/definitions/532.html>; CWE-209 "Generation of Error Message Containing Sensitive
Information", <https://cwe.mitre.org/data/definitions/209.html>.

How the step works: the values are the gitleaks findings (default config, through
`kavach/ministers/secret_seen.py`) in every string of the call as sent, of the call as shown to the ministers
(with a run script's content), of its context, or of the observed text. Each is replaced by `[secret withheld]`
in every reason, diagnostics entry, Tier 2 note and summary. A piece of a value of 12 characters or more is
withheld too, because reason builders cut their quotes. The verdict, who decided, the rule ids and the caller's
own ids are put back untouched. The old reason builders and CHANNEL's files are not edited.

Tests (`tests/test_no_secret_in_records.py`): one end-to-end run through the real service, map on and off, demo
view on, decision log file on. Five made-up secrets in gitleaks shapes, built at run time (a first test checks
gitleaks really finds each). They are sent in a header, a URL, an export, a git remote, a written file that is
then run, a web fetch, an MCP argument, the context, a tool output, a failure event, a sub-agent report, the
final answer, a prompt, and six malformed requests. No value and no 12-character piece of one appears in any of
38 places (35 with the map off): every response, the decision records, the decision log file, all log lines, the logbook, the map's
snapshot, feed and logbook copy, the demo pages, the session summary. Twins: an answer with no secret is the
same object and still shows a harmless word of the command; with the step switched off the same call gives the
same verdict, decider and rule ids (and does leak); a short piece is not withheld; a malformed request still
says what is wrong.

Limits: a secret that the gitleaks default config does not find is not known to be one and is not withheld
(for example a plain password in a URL). The hook script's own log is old code and was not checked by a test.
Cost on two made-up calls in this container: about 0.1 to 0.4 ms for the finder (a rough figure, not a
measurement).

## Full test suite

Run once on the base and on this branch, same container, same command.

| | failed | passed | errors |
|---|---|---|---|
| base `secret-file` 21f4776 | 155 | 2364 | 2 |
| `correctness-fixes` | 155 | 2406 | 2 |

**New failures: 0.** The failing tests are the same 155 (and the same 2 collection errors) as on the base. A first
run showed 9 new failures; all 9 were the tests listed under 1b, which pinned the removed behaviour.
