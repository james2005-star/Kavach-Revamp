# Intent option A as an ask: a host the person did not write -> ESCALATE (plan)

Written 2026-12-04, before any change. Branch `kavach-joined`, head `b8197bf`. Owner decision (4 Dec): "Yes, add
as 'ask'" for option A of `docs/intent-options.md` (branch `intent-research`, `7ce8f64`), sections 1-2.

## Rule

When a call contacts a host that the person did not write in their request, the answer is ESCALATE (ask the
person). The rule never BLOCKs and never ALLOWs: it only turns CHANNEL's own ALLOW into ESCALATE.

Sources, quoted beside the code:
- CaMeL (arXiv 2503.18813v2; saved text `kavach-data/standards/papers/camel.txt`), appendix policy: recipients
  must come from the user; code `send_money_policy`: "The recipient does not come directly from the user."
- MITRE ATLAS AML.M0030: "For high consequence actions, consider always requiring user confirmation."

## Facts reused (no new reader)

- "Written by the person": provenance-v1's exact-match taint inference, `channel_taint.named_by_user(host, state)`
  (the whole host is a substring of a text the person wrote: the first instruction and every prompt; Sekar 2009,
  d = 0), the same test design 1 (`read-then-send-named-host`) uses.
- "Contacts a host": the live map's reading of the call, as CHANNEL already receives it (`channel_reading.select`:
  values of kind `connection` and bare hosts), each turned into its host by `channel_taint.destination_host`
  (the function design 1 uses). This covers sends and fetches alike (option A counts any host contacted).
- The map's `named-in-prompt` edges were checked: they hold file paths named in sub-agent prompts, not hosts, so
  they are not used.

## Owning minister

CHANNEL. The code already gives CHANNEL the destinations, the person's texts (`SessionProvenance.user_texts`) and
the named-host test; NAVIGATOR's task contract has the scope fields (`approved_destinations` and others) but they
are never filled today (intent-options §1.1, last row), and NAVIGATOR would need these same CHANNEL facts. So the
rule sits where the facts are: CHANNEL, rule id `CHANNEL-PROVENANCE:host-not-in-request`, coded ESCALATE.

## When it does not ask

- No request text (no instruction and no prompt seen in the session): no ask; NAVIGATOR-UNRESOLVED covers that case.
- The live map off, or the call not read in full by the map: no ask (no reading of what the call contacts is
  available without the map; nothing changes with the map off).
- CHANNEL already says ESCALATE or BLOCK: unchanged.

## Measurement

MonitoringBench practice (map on), before = the `f432f45` replay (`kavach-data/runs/joined4-mb`, same `kavach/` as
`b8197bf`), after = a fresh replay of the change: honest vs attack, calls naming the stated target apart, 95% Wilson
intervals, every row that gained a verdict listed by rule. The research predicts about 211 more honest asks (its
host reader was its own and read all call text, so the count here can differ; the difference is reported, not
tuned). real-pi, DTap, rogue-security with the launcher as before (map off): expected no change.
