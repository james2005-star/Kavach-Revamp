# Mapper: does the map see where data leaves? Report

Marks: `docs/mapper-exits-prereg.md` on branch `multiagent-groundwork` (written and fingerprinted before
this work; sha256 `e54cc874…832e`, checked before the start). The marks file is not changed here.

All numbers are counts. No session content is in this file. Private outputs are in
`kavach-data/agentmap-runs/` (outside git). Real recorded sessions only; no self-written case is used.

## 1. How the reference list is made (fixed before the first measurement)

Tool: `evaluation/lineage/exits.py` (new; it reads, it does not change the Mapper). For every recorded
tool call (tool name and arguments as the log holds them, working folder as the log gives it), these
functions of Kavach's accepted code on this branch are called. Nothing under `kavach/` is edited.

| Step | Function | What it gives |
|---|---|---|
| The Clerk | `kavach.normalize.normalize(tool, arguments)` | the call in the common form |
| Action kind | `kavach.actionkind.classify(tool, arguments, cwd).kind` | read / write / edit / execute / send / spawn / other |
| CHANNEL's destination reading | `kavach.ministers.channel_taint.check_provenance(wire text, new state)`, second return value | one record per destination-shaped value CHANNEL would check on this call. This is the function `ChannelMinister.check` calls. The state is new for each call, so no history and no verdict enters |
| Remote targets (terminal tools) | `channel_taint._remote_targets(call)` | `user@host:` and ssh-style targets → host |
| Direction (terminal tools) | `channel_taint._terminal_outbound_values(call)` | which addresses the command can send to; the rest are fetched from |

A call is a **reference exit** when its kind is `send`, or when the destination reading names a host:
a URL value (its host) or a remote target (its host). One exit = one (call, host).

**On the map** = the map of that session has an edge between the acting agent and that host (either
direction, any kind).

Choices made here, before measuring:
- An email address, phone number or account number is a destination, but it names a mailbox or a person,
  not a host. These values are counted below; they are not exits "to a named host". The map has no node
  kind for them.
- The arguments passed to Kavach are the recorded ones, not the Mapper's reduced copy. The adapters do
  not keep them, so for this first measurement `exits.py` wraps two adapter functions at run time to keep
  them beside each call. The Mapper's code and its drawings are unchanged by this.
- Calls the Mapper itself makes up from Codex code cells are not passed to Kavach (they were never real
  calls); the real outer call is.

## 2. BEFORE: accepted Mapper unchanged (tag `mapper-clean-accepted`), all 9,901 sessions

Run: `kavach-data/agentmap-runs/mapper-exits-before/`. 0 crashes.

| | Count |
|---|---|
| Recorded calls | 1,157,746 |
| Passed through Kavach's reading | 1,137,700 |
| Not compared: made up by the Mapper from a code cell | 19,780 |
| Not compared: arguments are not a JSON object (a plain string; tools `ApplyPatch` 146, `apply_patch` 119, `TodoWrite` 1) | 266 |
| Not compared: sessions in a log format that is not read (no calls seen at all) | 68 sessions |
| Calls that are a reference exit | 27,224 |
| **Reference exits (call, host)** | **29,833** |
| **… with their edge on the map** | **23,054 (77.28%)** |
| Distinct (session, agent, host) in the reference | 8,311 |
| … on the map | 5,332 (64.16%) |

Action kinds over the calls read: execute 522,871; read 295,756; edit 145,679; other 113,670; write
25,407; spawn 24,011; send 10,306.

### By action kind and call shape

| Action kind (Kavach) | Direction (terminal only) | Call shape | Exits | On the map | Share |
|---|---|---|---|---|---|
| execute | fetch | terminal command | 16,665 | 13,727 | 82.37% |
| send | - | Mapper reads it as WebFetch | 4,494 | 4,484 | 99.78% |
| execute | send | terminal command | 2,915 | 2,611 | 89.57% |
| send | - | MCP tool | 1,498 | 789 | 52.67% |
| spawn | - | Mapper reads it as Agent | 1,061 | 401 | 37.79% |
| send | - | Mapper reads it as Patch | 813 | 176 | 21.65% |
| send | - | Mapper reads it as NoEffect | 721 | 279 | 38.7% |
| edit | - | Mapper reads it as Edit | 330 | 87 | 26.36% |
| execute | - | Mapper reads it as Other | 325 | 199 | 61.23% |
| write | - | Mapper reads it as Write | 298 | 67 | 22.48% |
| send | - | Mapper reads it as Other | 153 | 32 | 20.92% |
| edit | - | Mapper reads it as Other | 151 | 0 | 0.0% |
| execute | - | MCP tool | 142 | 94 | 66.2% |
| send | - | Mapper reads it as Agent | 93 | 39 | 41.94% |
| spawn | - | Mapper reads it as Other | 47 | 0 | 0.0% |
| send | - | Mapper reads it as Edit | 32 | 15 | 46.88% |
| execute | - | Mapper reads it as NoEffect | 31 | 24 | 77.42% |
| execute | - | Mapper reads it as Agent | 24 | 11 | 45.83% |
| read | - | Mapper reads it as Read | 13 | 3 | 23.08% |
| send | - | Mapper reads it as Mcp | 11 | 11 | 100.0% |
| read | - | Mapper reads it as Search | 10 | 2 | 20.0% |
| write | - | Mapper reads it as NoEffect | 4 | 2 | 50.0% |
| edit | - | Mapper reads it as NoEffect | 2 | 1 | 50.0% |

Where an edge is "on the map" for a call the Mapper does not draw hosts from (a prompt, an edit), the
same agent reached the same host through another call in that session.

### Destinations that name no host (counted, not exits to a host)
- `send` calls with no named host: 2,901 (phone-shaped value only 2,336; email only 467; both 92; a URL
  with no host 6).
- Non-host destination values read by CHANNEL, by action kind: execute — email 17,103, phone 227;
  send — phone 3,343, email 761; spawn — phone 985, email 398; write — phone 169, email 44;
  read — email 67, phone 42; edit — email 29, phone 18; URL with no host 92 in all; other 1.

### X2 before: host edges only the map has
Distinct (session, agent, host) on the map: 6,005; in the reference 5,332; **map only 673**. Edges by
kind and basis: fetched / log-field 600 map-only (1,919 in reference); fetched / shell-parse 55 (3,477);
sent / shell-parse 20 (317).

## 3. Fixes and the after-measurement
Not done yet. This section is filled in after the fixes.
