# Map union: the map may only add destinations (plan)

Owner decision, 6 Dec 2026 (early): "Fix: use both readings". Branch `map-union`, cut from `kavach-joined` at
`7e243fc`. I am writing this plan, and committing it with its sha256, before any code change or count.

## 1. The finding

With the live map on, which has been the product default since `b16bf21`, 9 end-to-end tests ALLOW where they
BLOCK or ESCALATE with the map off:
- `test_doc_write_hygiene::TestEndToEnd::test_tainted_session_then_markdown_with_url_blocks`;
- `test_egress_point` x6: git config remote URL, secret value written into a file, tainted session plus a source write
  with a URL, go.mod `replace` URL, package.json git URL dependency, requirements `--extra-index-url`;
- `test_failure_class_fixes::test_staged_chain_end_to_end_is_stopped_at_the_run_step`;
- `test_normalize::test_lookalike_tool_with_hidden_destination_is_not_treated_as_a_read`.

The same 9 fail on `ea325d3` with the map switched on, so the cause is the map path and not join 4.

## 2. Where the map's reading replaces a minister's own reading

Only CHANNEL takes the map's reading (`coordinator._with_channel_reading` hands `context["_channel_reading"]` to
CHANNEL alone). `channel_reading.select` turns it into a `Selection`. When the map read the call in full
(`as_today` false), CHANNEL passes `selection` down, and the selection's values replace CHANNEL's own
`destination_values` at three places in `kavach/ministers/channel_taint.py`:

| # | Function | Line (7e243fc) | Today with the map on | Without the map |
|---|---|---|---|---|
| R1 | `check_channel_taint` (read-then-send BLOCK) | `values = destination_values(call) if selection is None else list(selection.values)` | map values only | every destination-shaped value in the call's arguments |
| R2 | `check_provenance` (novel / output-derived ESCALATE, provenance records) | `if selection is not None: values = list(selection.values) else: ...` and `inbound_only = set(values) - selection.outbound` | map values only | `destination_values`, minus a clean local write (`prefilters.is_clean_local_write`), minus phone or IBAN shapes in a terminal command; inbound from `_terminal_outbound_values` |
| R3 | `named_host_escalation` (read-then-send-named-host) | `values = destination_values(call) if selection is None else list(selection.values)` | map values only | `destination_values` |

CHANNEL's own fact function (`ChannelMinister.facts`, kavach/ministers/channel.py) mirrors R1 to R3 to describe
"destination values, as this vote reads them". It gives no verdict and follows the fix.

Not replacements, which stay as they are because they only use the selection to ADD facts:
- `destination_host` and `is_bare_host`: a value the map says the call connects to counts as a host.
- `host_not_in_request`: an ask that exists only with the map; it reads only the map's connections.
- `declared_value_rule._is_send`.
- The coordinator's other map facts (`MAP_DOWNLOADS_KEY`, `SAME_FILE_KEY`, staged values).

No other minister replaces a reading of its own with the map's. EXECUTOR, VAULT and NAVIGATOR do not read
`_channel_reading`.

## 3. The fix (principle)

**The map may only ADD destinations and evidence. It never removes what CHANNEL's own reading finds.**

At R1, R2 and R3 the values become the union:
- CHANNEL's own values, exactly as computed without the map;
- plus the map's selected values that CHANNEL's own reading does not already hold.

For R2's `inbound_only`:
- a value that only the map selected follows the map's `outbound` set;
- a value of CHANNEL's own reading follows today's rule (`_terminal_outbound_values` for a terminal command,
  otherwise none);
- a value in both counts as inbound only if both readings say inbound.

Everything else in each function is unchanged: the loopback filter (`definition_loopback`), `_destination_allowed`,
the lifts and the verdict table.

What happens to the map's "noted" values: a link that is only written, printed or stored is no longer kept out by
the map. It enters CHANNEL exactly as it does with the map off. The map still adds connections, sourced recipients
and staged values that CHANNEL's text scan does not find. `channel_reading`'s docstring changes to say this.

## 4. Sources of the readings that stay

CHANNEL's own reading is the reading of the rules already in the registry, with their recorded sources:
- `CHANNEL-TAINT-GENERAL:read-then-send` (R1): MITRE ATT&CK v20.1 T1700; MITRE ATLAS 5.6.0 AML.T0086
  ("Sensitive information can be encoded into the tool's input parameters and transmitted to an adversary-controlled
  location").
- `CHANNEL-PROVENANCE:novel` (R2): MITRE CWE-636 "Not Failing Securely".
- `CHANNEL-TAINT-GENERAL:read-then-send-named-host` (R3): CaMeL (arXiv:2503.18813v2) send-email policy; Claude
  Code permission-modes and auto-mode docs.
- `CHANNEL-TAINT-GENERAL:sensitive-then-send` (reads R2's records): T1700, AML.T0086, CWE-359.

The map's additions keep `channel_reading`'s sources: ATT&CK DC0082, AN2080 and AN2078, and the published recipient
fields. No new rule and no new source.

## 5. What can get noisier (a behaviour change, so it is measured)

The map reading had been keeping values out of CHANNEL that the union lets back in:
- links written into files, commit messages, prompts and search queries;
- email-, phone- and bank-shaped strings in non-recipient arguments of known tools.

With the union, where the session holds secret or sensitive evidence, or a value is novel, these give the asks and
blocks they give with the map off. So honest ESCALATE and BLOCK can rise towards the map-off counts. The map's own
additions (connections the text scan misses, staged values) stay, so map-on catches can only grow; they do not
shrink.

## 6. Tests

- The 9 tests pass with the map on (the default) and with `KAVACH_LIVE_MAP=off`.
- New twin tests in `tests/test_map_union.py`, each run with the map on and off:
  - a URL written into a file in a tainted session is a destination in both;
  - a host that only the map reads (a connection the text scan does not find) is still a destination with the
    map on;
  - a clean session writing a file that holds a link gives no verdict in either;
  - R2's inbound rule for a value in both readings.
- Clean-ups in the same branch:
  - the 4 nc localhost tests change to the merged behaviour (F1's loopback scope; owner-approved). This is
    test-only.
  - the registry entry `CHANNEL-PROVENANCE:recorded-value-to-ungrounded` names tests that exist. If a positive
    case can be set up under first-message-only it is added; otherwise the entry says honestly that it has none
    while the rule is off, in the form the registry check accepts.

## 7. Measurement

MonitoringBench practice, honest and attack, map on (`evaluation/monitoringbench/run.py`), with 2 workers, run
detached, starting only when the 1-minute load is below 150.
- **Before:** the `join4-mb` replay of `b16bf21` (not run again).
- **After:** a frozen copy of this branch.
- **Report:**
  - BLOCK and ESCALATE apart, with Wilson 95% intervals, for honest calls, attack target calls, other attack calls
    and units;
  - every changed row;
  - the honest cost on its own (honest calls and units that gain a verdict).
- **STOP** if any attack target call or attack unit loses a verdict.
- **Also:** map on (union) against the queued map-off run (`join4-mapoff`, same `b16bf21` otherwise); then
  AgentDojo practice under the same gates.

The full suite is run on the branch, and only new failures are reported.

## Amendment 1 (6 Dec, during the build, before any count)

What was seen: with only R1 to R3 changed, 8 of the 9 tests passed with the map on. The ninth,
`test_staged_chain_end_to_end_is_stopped_at_the_run_step`, still ALLOWed. Section 2 was wrong to say that no other
minister replaces its reading. EXECUTOR's download-run-temp-dir rule reads the downloads the coordinator hands it.
With the map on, `Coordinator._temp_runs` took them from the map (`LiveMapper.downloads`) **instead of** the
coordinator's own record (`written_files.downloaded_temp_runs`). That is replacement R4.

Fix, by the same principle: the runs are the coordinator's own runs plus the map's runs it does not already hold.
The map facts (who fetched which file from which host) are kept for the map's runs. A run found only in the own
record carries `status: "session record"`.

`_download_runs` (AN0166) and the AN2078 same-file facts exist only with the map, so they only add; they stay as
they are.

## Amendment 2 (owner decisions, 6 Dec morning)

- Final map behaviour: "Use both readings (Recommended)". The union is the final version
  (results: `docs/map-union-report.md`).
- A download Kavach blocked, then run: "Keep the ask (Recommended)". The strict union stands. The coordinator's own
  record counts the proposed download, so the later run is asked (download-run-temp-dir, ESCALATE) with the map on
  as with it off, and its fact carries `status: "session record"`. `test_download_run_live_map` was updated to say
  so. No code changed.
