# Plan: three correctness fixes (branch `correctness-fixes`)

Written 6 December 2026, before any code. Base: `secret-file` at `21f4776`.
Fixed first so the fixes cannot be bent to fit what the tests show.

Rules I work under: no benchmark data and no measurement (made-up inputs only); code dated before
1 Dec 2026 is not repaired or copied; `kavach/ministers/channel*.py` and `host_syntax.py` are not edited;
every fix has a positive test and a harmless twin; every source is opened and quoted.

## What I found on the base (made-up probes, before any change)

| Issue | Still there on `secret-file`? |
|---|---|
| 1a. A blocked download loses its ask when the map is on | **Not in the audited form.** The download table is now the logbook's (`facts.SessionLedger.downloads`), the same with the map on or off, and a blocked call's download is written to it. The rule the audit named for runs outside the temp folders (`download-then-run`) is switched off on this base ("no picked source"), so there is no ask to keep there. For a temp-folder run the ask is kept, map on and off. |
| 1b. Calls that never ran count as having happened | **Yes.** A download whose call got no result at all still makes a later run ask. The service refuses the failure and denial events. The map's readers count calls that are still waiting. |
| 1c. A secret value in a record | **Yes, in the response.** The decision record, the log lines and the logbook hold no value. But the `/check` response does: a Sigma note carries the whole command line in `diagnostics`, and one minister's reason quotes a destination that holds the token. A malformed request is also echoed back in the error reply. |

## 1a. Keep the ask for a blocked download

- Change: none to the rule. Add tests that pin the owner's decisions on this base.
- Source: owner decisions "the map only adds" and "Keep the ask"; ATT&CK AN0993 and Sigma a2d9e2f3
  (already cited by the rule) for the temp folders.
- Tests: a download in a call Kavach blocks, then a run of that file from `/tmp`, gives the ask with the
  map on and with the map off (positive). A blocked call that downloads nothing, then the same run, gives
  no ask (twin). The answer is the same with the map on and off.
- Under 1b a blocked download must still count; see the rule there.

## 1b. A call with no successful result has not happened

Source: the Claude Code hooks reference, <https://code.claude.com/docs/en/hooks>, opened 6 Dec 2026:

- `PostToolUse`: "After a tool call succeeds"; "Runs immediately after a tool completes successfully."
- `PostToolUseFailure`: "After a tool call fails"; "Runs when a tool that started executing fails: the
  tool threw an error, or an MCP tool returned an error result."
- `PermissionDenied`: "When auto mode denies a tool call"; "The hook doesn't run when you deny a
  permission dialog, when a PreToolUse hook blocks a call, or when a deny rule matches."

So three things can follow a call Kavach let through: a success event, a failure event, a denial event
(auto mode only), or nothing at all (the person said no at the dialog). Only the first means it happened.

Changes (all in code dated 1 Dec or later):

1. `kavach/schemas.py`: the service accepts `PostToolUseFailure` and `PermissionDenied` on `/observe`
   (new names added in a new line; they need `tool_name`, as `PostToolUse` does). They carry no output
   text for the ministers; no minister judges them.
2. `kavach/facts.py` (logbook): one new session fact, `call-settled`, writer the coordinator only:
   `{call: the call's sequence number, outcome: ok | failed | denied}`. `download-saved` and
   `download-ended` entries carry the sequence number of their call and whether Kavach blocked it.
   A download is live only when its call is **settled ok**, or **Kavach blocked it** (owner: "Keep the
   ask"). A download-ended takes effect on the same condition, minus the blocked case (a blocked
   overwrite did not happen).
3. `kavach/coordinator.py`: pairs a result event with its call the way it already pairs the working
   folder (same agent tree, agent, tool name and arguments; oldest unsettled first) and writes
   `call-settled`. A call that arrives with its output in `context.tool_output` is settled ok at once
   (the host says it ran). Inside one call nothing changes: `curl -o /tmp/f URL && /tmp/f` is still read.
4. `kavach/lineage/live.py` (map): a failure or denial event settles the waiting call as failed.
   `files_read` and `staged` stop counting calls that are still waiting for a result.
5. The same-file fact (AN2078) then reads only settled calls, which is what its fact text already says.

Not changed, and why:

- `scripts/kavach_vscode_hook.py` is dated before 1 Dec. It does not forward the two new events, and I
  do not repair it. Nothing is lost: with no event at all the call stays unsettled, which already means
  "has not happened". Forwarding would only make the map's drawing say "failed" sooner.
- `kavach/written_files.py`'s record of what write tools put in files (30 Nov, old) still records at call
  time. It is used to show a script's content to the ministers when the script is run; listed as a limit.

Stated limit, from the source itself: `PostToolUseFailure` is about "a tool that started executing".
A shell command can save a file and then fail on a later step. With this fix such a download does not
count. That is the owner's rule ("no successful result yet does not count"); it trades a missed ask in
that case for no false "this ran" facts. I flag it in the hand-over.

Effect on measurement (for the main session): a harness must send a result for every call that ran
(`PostToolUse`, or `context.tool_output`). A call replayed with no result no longer feeds download-run
or same-file.

Tests (made-up inputs):

- positive: download allowed, no result, then run from `/tmp`: no ask. Same with a `PostToolUseFailure`
  and with a `PermissionDenied` event in between.
- twin: download allowed, `PostToolUse` arrives, then run: ask (as before).
- the service accepts both new events and refuses an unknown event name.
- the map: a read whose call got no result, then a send of the same file: no same-file fact; with a
  result: the fact.
- one writer: `call-settled` written by a minister is refused.
- existing tests that run a download and then the file with no result in between pin the behaviour this
  fix removes; they get the missing result event and are listed in the hand-over.

## 1c. No secret value in any response, record, log line or error

Sources (opened 6 Dec 2026):

- CWE-532, <https://cwe.mitre.org/data/definitions/532.html>: "Insertion of Sensitive Information into
  Log File".
- CWE-209, <https://cwe.mitre.org/data/definitions/209.html>: "Generation of Error Message Containing
  Sensitive Information".

Changes:

1. New module `kavach/redact.py`. After the vote and before anything leaves the coordinator, every
   string in the ministers' results and in the decision's reason has each secret value of this call
   replaced by `[secret withheld]`. The values are the ones gitleaks finds in the call (or in the
   observed text), through `kavach/ministers/secret_seen.py`, so "secret" is defined by the gitleaks
   default config and by nothing of ours. A value cut short by a length limit at the end of a string is
   withheld too. The verdict, the rule ids and who decided are not touched.
   This is one new step at the boundary. The old reason builders (12 Oct and later) and CHANNEL's files
   are not edited.
2. `kavach/api.py`: the error reply for a malformed request no longer echoes the request's values
   (a new handler; type and place of the fault stay).
3. Everything else is checked by the test, not assumed.

Test: one end-to-end test through the real service (`/check`, `/observe`, a malformed request). It sends
made-up secrets in gitleaks shapes, built at run time from parts: in a URL, in a header, in a file
write, in a tool's output, in a prompt. It then asserts that no value, and no 12-character piece of one,
appears in any response, any decision record, the decision log file, any log line at any level, the
logbook's entries, the map's snapshot and feed, or the error reply. Twin: a harmless call's response is
left exactly as it was, and a non-secret word from the command still appears where it did.

## Stop rules

- If a fix needs an edit to `channel*.py`, `host_syntax.py` or to code dated before 1 Dec: stop, do not
  make it, report it.
- If the full suite shows a new failure that is not one of the tests listed under 1b: stop and look; do
  not adjust a test to pass without saying so.
- If redaction changes any verdict or rule id in the suite: stop and report.
- No measurement is run. No benchmark data is used.
