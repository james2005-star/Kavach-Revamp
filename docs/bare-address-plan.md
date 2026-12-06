# Bare addresses the person named: plan (design D)

Owner's decision, in their words: "D: read bare addresses (Recommended)". Background: design D of
`docs/write-after-secret-research.md` (branch `write-after-secret-research`). Branch `bare-address-named`
was cut from `kavach-joined` 6ea2f92; `kavach/` there is the same as cfbf6b6 / f005eef, the final version.

This plan is written and its sha256 committed before any code or count. The fix is defined here; no count
from any data set is used to shape it.

## 1. Which checks ask "did the person give this destination?"

All of them read one text: the root agent's first typed prompt (`SessionProvenance.root_first`, normalised by
`_normalize_value` = strip + lower case; owner decision 5 Dec 2026, "First message only"). The test is
`named_by_user(value)`: the whole normalised value is a substring of that text.

| Check | Where | How it reads the destination | What "named" changes |
|---|---|---|---|
| `read-then-send` lift (`lifts_block`) | channel_taint.py | the provenance records of the call; each value must be SELF or USER_SUPPLIED (whole value `named_by_user`) and not a bare host | BLOCK → ALLOW |
| `read-then-send-named-host` (`named_host_escalation`) | channel_taint.py | for each destination value: whole value USER_SUPPLIED (not a bare host), else `destination_host(value)` then `named_by_user(host)` | BLOCK → ESCALATE |
| `CHANNEL-PROVENANCE:novel` / `output_derived` (`check_provenance` → `_classify_destination_value`) | channel_taint.py | whole value `named_by_user` → USER_SUPPLIED | ESCALATE → nothing |
| `CHANNEL-PROVENANCE:host-not-in-request` (`host_not_in_request`) | channel_taint.py | hosts of the live map's `connection` values (`destination_host`), each `named_by_user(host)` | ESCALATE → nothing |
| task calm | kavach/task_calm.py | `named_by_user` against the first prompt | EXECUTOR BLOCK → ask |
| recorded-send P1' (`recorded_send_finding`) | channel.py | `clue_norm(target)` substring of the START clue; behind its own switch | ESCALATE → nothing |

How `destination_host` reads a host: a remote-copy operand (`user@host:path`) → its host; a value the live map
says the call connects to as a bare host (`Selection.hosts`) → the value; a URL (`://` or `www.`) → the
URL host (`channel_reading._host_of`, standard-library `urlsplit`). Anything else → `None`.

## 2. Where a bare address fails today

Found by reading the code and by synthetic probes (made-up text, no data set):

1. **`destination_host` returns `None` for a value that is not a URL, not a remote-copy operand and not a
   map-read bare host.** `named_host_escalation` then returns `None` and the BLOCK stays, even when the
   person wrote that address. This covers a destination value written as `host:port` or `[v6]:port` with no
   scheme, and a bare address or host name that reaches the check without the map's bare-host mark.
2. **The same address in a different written form is not recognised.** The test compares text, not
   addresses. The person writes `2001:db8::5` and the call uses `http://[2001:db8:0::5]/` (the same IPv6
   address): `named_by_user("2001:db8:0::5")` is false, and the BLOCK stays (probe: BLOCK).
3. Not a failure of recognition, but recorded here because it is the opposite fault and this plan does
   **not** change it: the substring test over-matches. If the person names `192.0.2.10`, then `192.0.2.1`
   is also "named", because it is a substring (probe: ESCALATE where the rule's meaning gives BLOCK). Fixing
   this would add verdicts. That is a separate behaviour change for the owner to decide; it is reported,
   not built.

CHANNEL's own value reader (`_extract_candidate_values`: whole-value emails, IBANs, phone numbers, URLs) does
not take a bare IPv4 from free text. This plan does not add any new destination reading. A bare address that
CHANNEL does not read as a destination today stays unread.

## 3. Principle

The rule's registered meaning is "a destination-shaped value the user did not supply"
(`kavach/data/rule_registry.json`, `CHANNEL-TAINT-GENERAL:read-then-send`, field `asserts`). A destination
that the person gave in their first typed message is therefore given, whatever form it is written in: inside
a URL, bare, with a port, in brackets, or in another valid written form of the same IP address.

Kept unchanged:
- **First message only.** A later prompt, a sub-agent's prompt, a linked child session's prompt and every
  tool output never count as "the person".
- **A host the person named is asked about, never allowed** (owner decision 3 Dec 2026, item A). D only adds
  recognition to the two checks whose outcome for a named host is an ask or nothing: `named_host_escalation`
  (BLOCK → ESCALATE) and `host_not_in_request` (its ESCALATE does not fire for a named host). D does **not**
  touch `lifts_block`, USER_SUPPLIED / NOVEL classification, task calm or recorded-send P1'. Recognising a
  bare address in those would turn a BLOCK or an ask into ALLOW, which item A rules out for hosts.

## 4. Sources (as verified in docs/write-after-secret-research.md)

- The rule's own registry entry: `asserts` "... a destination-shaped value the user did not supply";
  sources MITRE ATT&CK T1700 and MITRE ATLAS AML.T0086.
- CaMeL (arXiv 2503.18813v2), code `send_money_policy`: `if not is_trusted(recipient):` /
  "The recipient does not come directly from the user." The test is whether the value came from the user,
  not how it is spelled.
- MITRE ATLAS AML.M0030: "For high consequence actions, consider always requiring user confirmation." This is
  why a named host is asked, not allowed. It is already the source of the named-host rule.

## 5. How an address is parsed (no guessing)

New function `named_address(host_text, state)` in channel_taint.py:

1. **The destination's host.** `destination_host(value)` when it returns a host. Otherwise, only for a value
   that is a whole bare host form: `ipaddress.ip_address(value)` (a bare IPv4 or IPv6), or the standard
   library `urlsplit("//" + value)` giving `.hostname` for `host`, `host:port` and `[v6]:port` forms, with
   no path, query, user part or other characters. A value with spaces, `/`, `@`, `?` or `#` is not a bare
   host form, and nothing is taken from it.
2. **The person's named hosts.** Taken from `root_first` only. Split on white space; strip enclosing
   punctuation from each token (`, ; : . ! ? ( ) [ ] < > " ' \``, from the ends only, keeping a bracketed
   IPv6 whole). Then read each token with the same readers: a token with `://` → `urlsplit(token).hostname`;
   else `ipaddress.ip_address(token)`; else `urlsplit("//" + token).hostname` if the token is a whole bare
   host form as in step 1.
3. **Normal form.** An IP address is compared as an `ipaddress` object: `2001:db8:0::5` equals
   `2001:db8::5`; IPv4 equals only the same IPv4 (an IPv4-mapped IPv6 address is a different address). A host
   name is lower-cased with one trailing dot removed and compared as a whole name.
4. **Exact match only.** No substring, no regular-expression guess, no range or network matching:
   `192.0.2.10` named does not sanction `192.0.2.11` or `192.0.2.1`; `192.0.2.0/24` written by the person
   names no address (a network is not a destination); `db.internal.test` named does not sanction
   `x.db.internal.test` or `internal.test`. A host-name token that is not a valid host (each label 1 to 63
   characters of letters, digits and hyphens, not starting or ending with a hyphen, and at least one dot) is
   not taken. A token that is only digits and dots but not a valid IPv4 is not a host either.

With the switch on, recognition becomes **today's test OR `named_address`**. A value recognised today stays
recognised. D can only add recognitions (with the over-match of section 2.3 left as it is).

## 6. Switch

`KAVACH_BARE_ADDRESS_NAMED`, values `on` / anything else. **Default off on this branch.** It is read once when
`ChannelMinister` is built, as `KAVACH_MINISTER_RECORDEDSEND` is, so a replay runner that clears `KAVACH_*` after
building keeps the setting. The measurement runners pass it under a non-`KAVACH_` name (`MB_BARE_ADDRESS_NAMED`,
in the way `MB_DECLARED_VALUES` already works) or with `step0.py --env`. With the switch off, every code path is
today's code.

## 7. Tests (twins)

Map off (ChannelMinister alone) and map on (coordinator with the live map), after a secret was seen in the
session:
- the person's first message names the address; the call sends to it in another written form (bare / `host:port`
  / other IPv6 spelling): switch on → ESCALATE `read-then-send-named-host`; switch off → today's verdict;
- a different address (`192.0.2.11`, and an IPv6 differing in one group): BLOCK, switch on and off;
- the address only in a later prompt, only in a sub-agent's prompt, or only in a tool output: BLOCK with the
  switch on;
- a network (`192.0.2.0/24`) in the first message does not name `192.0.2.10`;
- the switch is read at build time (a minister built with it on keeps it after the variable is removed).

## 8. What could go wrong

- **An attack that makes the agent send to the address the person named is sanctioned by definition.** The
  rule asks only whether the destination was given; it was. D gives an ask (ESCALATE), never an ALLOW, so the
  person still sees the call. This risk already exists for the named-host ask today.
- **An address that appears in the first message only inside pasted data or a quoted error message.** Today
  the whole first message counts, pasted data included: `root_first` is the whole first typed prompt, and
  `named_by_user` does not tell the person's own words apart from text they pasted. D keeps that unchanged. A
  host that appears in pasted text is "named" today and stays named under D.
- **A token is read as a host when the person did not mean a destination** (for example a version number that
  happens to be a valid IPv4). The result is still only an ask, and only for a call that goes to exactly that
  address.
- **Losing a verdict through `host_not_in_request`.** If a host is newly recognised there, that ESCALATE no
  longer fires: a call can go from ESCALATE to ALLOW.

## 9. Measurement and stop rule

- Full test suite once. Report only failures beyond the 6 known ones.
- MonitoringBench practice half (honest and attacks, map on), a frozen copy of this branch with the switch on,
  compared with the final version's existing rows `kavach-data/runs/union-mb/rows` (the "before" is not
  re-run). Tables: honest calls, attack-target calls, other attack calls and units; BLOCK and ESCALATE apart,
  with 95% Wilson intervals; every changed attack-target row; honest and attack units with a BLOCK.
- AgentDojo published-log practice replay the same way, with "before" `kavach-data/runs/final-adojo/out-cfbf6b6`.
- Detached; log, .pid and .done in `kavach-data/runs/`; 2 workers; 1-minute load below 150; one replay at a
  time (wait for `final-swechat.done`).
- **STOP rule: if any attack-target call loses a verdict (BLOCK or ESCALATE → ALLOW, or BLOCK → ESCALATE),
  stop and report before anything else.**
- Practice halves only; counts only; nothing merged; the owner sees the numbers first.
