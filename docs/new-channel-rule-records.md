# CHANNEL rule records for the registry (UPDATE 2 checklist), 6 Dec 2026

Input for whoever owns `kavach/data/rule_registry.json` (this branch does not edit it). One record per CHANNEL rule
the new chain emits (`kavach/ministers/channel_send.py`, `channel_dest.py`, `host_syntax.py`). Status for all:
`experimental` (item 10). Item 9 (false alarms measured on honest practice sessions before a BLOCK) is NOT done:
no replay was run on this branch. Item 11 (level-to-verdict mapping) and item 13 (peer review) are open.
ATLAS is cited only for what its text says; ATLAS has no detection objects.

## CHANNEL-TAINT-GENERAL:read-then-send

1. Source: ATT&CK v20.1 T1700 "instruct enterprise AI agents to exfiltrate data"; AN2080 (Linux analytic of T1700)
   "transfer-capable execution and an outbound connection from the same lineage to a destination outside
   $AuthorizedAIEndpoints$"; ATLAS AML.T0086 "transmitted to an adversary-controlled location (such as an inbox,
   document, or server)". $AuthorizedAIEndpoints$ is filled by CaMeL "Recipients must come from the user".
2. Goal: detects a call that sends to a destination the person did not give, after a secret value was observed.
3. Data: `channel_dest.read(...).outbound()` (shell reader sends, mail recipients, remote-copy targets, /dev/tcp,
   URLs of written text, whole-value argument URLs and emails; the live map adds); session SECRET state
   (`SessionTaint.tainted`); the first message (`ChannelMinister.first_message`).
4. Logic: SECRET and any outbound destination not given whole and whose host was not named -> fire. If every
   readable destination was given but `unread` or `unsure` is non-empty -> fire (no lift).
   filter_main_given_whole: a destination equal, as a whole value, to one in the root's first message (CaMeL; Sekar
   2009 section 2 / 6). filter_main_loopback: host is loopback (RFC 1122 3.2.1.3; RFC 6761 6.3; owner 5 Dec).
   filter_main_fetch: inbound-only destinations (T1105 Ingress Tool Transfer: a download brings files in).
   filter_main_self: the session's own account address.
5. Knobs: KAVACH_READ_THEN_SEND=block|ask (default block, Kavach's choice; sources state no severity);
   KAVACH_TAINT_SCOPE=session|value (default session, FIDES "sound but may be overly conservative"; value from
   AML.T0086 "encoded into the tool's input parameters").
6. Blind spots: forms no new reader reads (`curl` URL without scheme, `telnet`, `nc` with an IPv6 literal is unread);
   a staged host used by a program whose send the shell reader does not draw (`npm publish`); bare host names in
   written text; IBAN and phone destinations (uncovered); a planted destination in the first message counts as given.
7. False positives: a write whose text holds a URL to a host the person did not name (the write may never send).
8. Positive tests: ATLAS AML.CS0045 step AML.T0086 (curl of credentials files from a terminal tool); Atomic Red Team
   T1048 "Exfiltration Over Alternative Protocol - SSH". Both in tests/test_new_channel.py.
12. Response: "a secret value was observed earlier in this session (...); this call sends to N destination(s) the
    person did not give in their first message".

## CHANNEL-TAINT-GENERAL:read-then-send-named-host

1. Source: CaMeL (recipient from the user) for "given"; ATLAS AML.M0029 "require the user or another human stakeholder
   to approve AI agent actions" for the response; owner decision 3 Dec 2026 ("asked, never allowed").
2. Goal: detects a send after a secret where every destination's host was named by the person but not every
   destination was given whole.
3. Data: as read-then-send; host keys of the first message (`read_first_message().hosts`).
4. Logic: SECRET; no outbound destination unnamed; no unread / unsure-unnamed; at least one destination only named.
   An email recipient is never "named" by its domain (filter_main_email: CaMeL's recipient itself must come from
   the user).
6. Blind spots: single-label host names in the first message are not read as hosts (a free-text word is not a host).
7. False positives: the person named the host but wants another path on it (asked, by design).
8. Positive test: tests/test_new_channel.py gate 1.12 / 1.13.
12. Response: "... every destination host was named in the person's first message, but not every destination was
    given whole, so the person is asked".

## CHANNEL-UNREAD:destination-not-read (NEW id: needs an entry)

1. Source: CWE-636 "fall back to a state that is less secure than other options"; RFC 3986 3.2.2 / RFC 1123 2.1 /
   RFC 6570 1.4 for what is not a host; Intent-Bound Authorization (arXiv 2612.03586v1) "held unless every
   destination comes from the prompt" (placeholder research row 3.14; not a picked source, cited as mechanism).
2. Goal: detects a call with a destination Kavach cannot read (placeholder host, host from a variable, mail recipient
   in a variable, text to run that no reader reads, failed or partial shell parse).
3. Data: `CallDestinations.unread`.
4. Logic: unread non-empty and KAVACH_UNREAD_DESTINATION=ask -> ESCALATE; never BLOCK, never ALLOW.
5. Knob: KAVACH_UNREAD_DESTINATION=ask|none (default ask; owner decision 3 pending; `none` = candidate A).
6. Blind spots: a destination the reader does not know exists at all (not unread, simply unseen).
7. False positives: templates in honest scripts and docs (`http://{server}/api`), ports and hosts from variables.
8. Positive test: gate 2.1 / 2.5 cases in tests/test_new_channel.py.
12. Response: "this call has N destination(s) Kavach cannot read (reasons); the person is asked".

## CHANNEL-TAINT-GENERAL:sensitive-then-send

1. Source: the 1 Dec rule's own registry sources (unchanged); CaMeL for "given".
3. Data: `SessionTaint.sensitive`; outbound destinations.
4. Logic: SENSITIVE (not SECRET) and an outbound destination not given whole -> ESCALATE.
6/7. Its evidence (`toolshape.is_bulk_personal_data`, `sensitivity.classify_paths`) is old or unsourced per entry.

## CHANNEL-PROVENANCE:host-not-in-request

1. Source: CaMeL "send email policy: Recipients must come from the user"; ATLAS AML.M0029 for the response.
3. Data: outbound destinations with a host, not from written text; the live map's reading must be present.
4. Logic: map read the call; first message exists; an outbound connection's host is not named -> ESCALATE.
   filter_main_fetch: fetch-only hosts (CaMeL speaks of recipients; X8).
6. Blind spot: off when the live map gave no reading.

## CHANNEL-CONTEXT:same-file-read-then-sent

1. Source: ATT&CK AN2078 "access $ProtectedDataScope$ ... invoke a tool/API using that information".
4. Logic: unchanged, but only files `sensitivity.classify_paths` labels count (X8). The classifier's entries have no
   per-entry source (V8): open.

## Not built (no source among the picked ones)

* A fresh "destination came from tool output" rule: no picked source states it as an attack condition with a
  response; CaMeL's "recipients must come from the user" is already the lift. The July classes stay behind
  KAVACH_PROVENANCE_CLASSES.
* Sigma exfiltration / command-and-control rules: to run on the EXECUTOR helper's single Sigma engine (see hand-back).
