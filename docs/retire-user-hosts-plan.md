# Retire the first-instruction `user_hosts` path: plan

Written 2026-12-04, before the change. Branch `kavach-joined` after the four merges (`914ae0f`). Owner decision
(4 Dec): "Retire it". Design 1 (named host = ESCALATE) replaces it.

## What it is

`kavach/ministers/channel_taint.py`, `check_provenance`: on the first call, `state.user_hosts =
_instruction_hosts(user_instruction)` (our own hostname pattern `_HOSTNAME_RE` over the first instruction only).
Later, a NOVEL destination whose remote-copy or login host is in that set becomes `USER_SUPPLIED`; with every value
USER_SUPPLIED, `lifts_block` turns a read-then-send BLOCK into ALLOW.

## History (quoted)

- Introduced in `791dbf8` (2026-11-30), commit message: "scp/rsync fetch rules are direction-aware; CHANNEL matches
  remote-copy hosts to user-named hosts"; its notes: "(b) CHANNEL compares the *host* of a remote-copy or login
  target (`user@host:path`, `ssh user@host`) with hostnames written in the user's instruction." Its basis there is
  two papers' false-positive reports (CARE §VI, AgentTrust §6.5), not a rule source.
- Registry `CHANNEL-TAINT-GENERAL:read-then-send` (the BLOCK this path lifts): `"kind": "origin-not-recorded"`,
  note "Rewritten on branch ministers-rework (P1) ...". No registry entry names the `user_hosts` lift.
- Registry `CHANNEL-TAINT-GENERAL:read-then-send-named-host` (design 1, provenance-v1): `"kind":
  "external-source"`, note "... Answer is ESCALATE, not ALLOW: MITRE ATLAS AML.M0030 'For high consequence
  actions, consider always requiring user confirmation.' ... 'Named' = exact-match taint inference, R. Sekar NDSS
  2009 ...".
- `docs/provenance-v1-report.md` item 4: the path "still lifts such sends to ALLOW ... it disagrees with item A's
  'never ALLOW' and has no external source".

## Change

Delete `user_hosts` (the field, the first-call assignment, the NOVEL -> USER_SUPPLIED lift). `_instruction_hosts`
and `_HOSTNAME_RE` go if nothing else uses them. A send to a host the person named then meets design 1
(`named_host_escalation`, ESCALATE) instead of ALLOW; a send to any other host stays BLOCK. The registry history
of `read-then-send-named-host` gains a line recording the retirement; nothing is deleted from the registry.

Tests that assert the old ALLOW are changed to the design-1 ESCALATE, with the reason. Measured in the final
before/after (step 6 of the owner's list), not separately.
