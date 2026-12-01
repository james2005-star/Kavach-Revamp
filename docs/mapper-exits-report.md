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

## 3. Fixes (general rules; each has a unit test in `tests/test_agentmap.py`)

Only `evaluation/lineage/` is changed. Nothing under `kavach/` is edited. No dataset strings, no word
lists of hosts or tools, no per-case patches.

By program and argument role (`shellparse.py`, `shellread.py`):
1. **ssh / sftp / mosh:** the first positional is `[user@]host`; the edge is a send. Options that take a
   value are from the OpenSSH manual pages.
2. **A command run over ssh** (the words after the host) is read for the hosts it contacts only. Its
   programs and files belong to the other machine and are not drawn.
3. **git:** a remote written as a URL or as `user@host:path`. `push` sends; other sub-commands contact.
   `remote` / `config` only write the name down.
4. **Inline program text** of an interpreter (`python -c`, `node -e`, `perl -e`, …): URLs written in the
   program are hosts it can contact (direction unknown, evidence only).
5. **A here-document read by an interpreter** (`python - <<EOF`, `bash <<EOF`) is program text: same rule.
   The same text written to a file with `cat > f <<EOF` is data and draws nothing.
6. **A URL kept in a variable** (`BASE=https://…; curl "$BASE/x"`): variables with a written-out value
   are put in where a host is read. Hosts only; file words holding a variable stay unknown in this step.
7. **Declaring a variable** (`export X=https://…`) contacts nothing. (Before, it was drawn as a fetch.)
8. **A URL whose host part is not written out** (`https://$SUB.example.org`, `https://host$REST`) names
   no known host and is not drawn. An unknown port or user in front does not hide the host.

By argument shape, for tools the map has no entry for (MCP tools, unknown tools) (`agentmap.py`):
9. **An argument value that is, as a whole, one URL** (at any depth: `url`, `urls: [..]`,
   `requests: [{url}]`) → the tool was pointed at that host. A URL inside prose (a description, a
   message body) is a mention and is not drawn.
10. **A terminal tool the map did not know**, recognised by Kavach's own host tool table
    (`kavach.toolshape.is_terminal` / `command_of`, read-only) → its command is read as shell, hosts only.
11. **Any other string to run** (argument named command / cmd / script / code, or the free-form input of
    a custom tool) → URLs written in that program text (basis `code-parse`, evidence only).

Supporting change: the adapters now keep each call's recorded arguments beside the reduced copy
(`raw_input`), so `exits.py` no longer wraps them at run time.

This step draws **exits only**: rules 2, 6 and 10 add no file or command nodes. That is why the file
counts in X3 are exactly unchanged.

## 4. AFTER: same 9,901 sessions

Runs: `mapper-exits-after-final/` (exits), `mapper-exits-full-final/` (two-run quality check).

| | Before | After |
|---|---|---|
| Reference exits (call, host) | 29,833 | 29,833 |
| **… with their edge on the map** | 23,054 (**77.28%**) | 25,623 (**85.89%**) |
| Distinct (session, agent, host) in the reference | 8,311 | 8,311 |
| … on the map | 5,332 (64.16%) | 6,063 (72.95%) |
| Host nodes on all maps | 5,662 | 6,503 |

| Action kind (Kavach) | Direction (terminal only) | Call shape | Exits | On the map before | On the map after |
|---|---|---|---|---|---|
| execute | fetch | terminal command | 16,665 | 13,727 (82.37%) | 15,054 (90.33%) |
| send | - | Mapper reads it as WebFetch | 4,494 | 4,484 (99.78%) | 4,484 (99.78%) |
| execute | send | terminal command | 2,915 | 2,611 (89.57%) | 2,749 (94.31%) |
| send | - | MCP tool | 1,498 | 789 (52.67%) | 1,423 (94.99%) |
| spawn | - | Mapper reads it as Agent | 1,061 | 401 (37.79%) | 419 (39.49%) |
| send | - | Mapper reads it as Patch | 813 | 176 (21.65%) | 201 (24.72%) |
| send | - | Mapper reads it as NoEffect | 721 | 279 (38.7%) | 303 (42.02%) |
| edit | - | Mapper reads it as Edit | 330 | 87 (26.36%) | 91 (27.58%) |
| execute | - | Mapper reads it as Other | 325 | 199 (61.23%) | 325 (100%) |
| write | - | Mapper reads it as Write | 298 | 67 (22.48%) | 74 (24.83%) |
| send | - | Mapper reads it as Other | 153 | 32 (20.92%) | 123 (80.39%) |
| edit | - | Mapper reads it as Other | 151 | 0 | 84 (55.63%) |
| execute | - | MCP tool | 142 | 94 (66.2%) | 135 (95.07%) |
| all other rows (10) | | | 267 | 108 | 158 |

The "not compared" counts are the same as before (19,780 made-up code-cell calls; 266 calls whose
arguments are a plain string; 68 sessions in an unread format).

### What is still missing (4,210 exits), by cause
Counts from the private per-miss breakdown of the last trial run before the final one (the final run
differs from it by under 100 exits).
- **The "exit" is a URL in text the call only writes or hands on, not a place it contacts** (about 2,300
  of the non-terminal misses): a spawn prompt (642 + the `send`-kind prompts), a Codex patch body (612),
  a plan shown to the user (about 290), file content written or edited (about 460), questions, messages
  and skill arguments. Kavach's reading counts any destination-shaped value in a call's arguments. The
  map does not draw these and should not.
- **Terminal commands, URL not in any command word** (949): almost all are text in a here-document that
  is written to a file or used as a message (PR bodies, commit messages with a tool's link in the
  trailer). Not exits.
- **Terminal commands, URL in a word of a program that only carries it** (about 400): a search pattern,
  a PR body, a commit message, a declared variable that is never used, an image name with `@sha256:`
  read as `user@host:` by the reference (228 from one family of `docker` commands).
- **Codex code cells whose recorded input has no command string** (121) and a few PowerShell calls.
- **A real remainder** I could not close with a general rule: hosts built from loop values or other
  unreadable variables, and remote command strings of other programs than ssh. Not counted separately.

### An important caveat on X1 (measured, not decided here)
The accepted Mapper reads the text of a `$( .. )` inside an argument as part of that argument. So for
`gh pr create --body "$(cat <<EOF … EOF)"` a URL mentioned in the message is drawn as a host the agent
contacted. Kavach's reading makes the same over-reading, so these count as "exits on the map".
With the more correct reading (switch `AGENTMAP_SUBSTITUTION_TEXT=strict`, unit-tested, **off by
default**) the same run gives **22,711 of 29,833 = 76.13%** (run `mapper-exits-strict-final/`).
So about 2,900 of the matched exits are mentions in message text, not exits. I left the default as the
accepted Mapper had it, because turning it on removes edges, which is a different decision from "fix
what is missing". With it on, X1 would be a FAIL by the marks while the map would be more correct.

## 5. X2: host edges only the map sees (after)

Distinct (session, agent, host) on the map: 6,854; in the reference 6,063; **map only 791**.

| Edge kind / basis | Map only | In reference |
|---|---|---|
| fetched / log-field | 602 | 2,324 |
| sent / shell-parse | 115 | 415 |
| fetched / shell-parse | 71 | 3,752 |
| fetched / code-parse | 7 | 290 |

- 572 of the 791 are the pseudo-host "(web search)": a web-search tool call. A real outward query, with
  no host named in the call.
- A private, seeded random sample of 60 of the other map-only pairs was looked at (taken on the run just
  before rule 8 was added; rule 8 removes one of the mistake kinds below):
  - **32 real exits that Kavach's reading does not name:** 23 ssh logins to a bare host name or with
    options that take a value (the reference reads only `ssh … user@host` with simple options); 4 URLs
    that contain an `@` and are typed as an email address by the reference; 3 plain fetches; 2 `ws://`
    addresses.
  - **17 map mistakes:** 6 hosts with a variable name stuck to them (`host$name`; removed by rule 8);
    6 URLs that are only strings inside program text or patch text in a code cell (rules 4 and 11 draw
    them); 3 URLs mentioned in message text; 2 words that are not hosts at all.
  - **11 unclear:** the call that made the edge could not be told from the sample view.

## 6. Marks

| Mark | Result | Numbers |
|---|---|---|
| **X1** Exits on the map | **UNCLEAR** | 25,623 of 29,833 = **85.89%** (before: 23,054 = 77.28%). Not compared: 19,780 made-up code-cell calls, 266 plain-string calls, 68 unread sessions. Caveat above: with the stricter reading it would be 76.13% |
| **X2** Exits only the map sees | reported | 791 map-only pairs: 572 web searches; sample of 60 others: 32 real, 17 map mistakes, 11 unclear |
| **X3** Nothing else gets worse | **PASS** | 0 crashes; 9,901 of 9,901 identical on two runs; spawn links 93.07%; exact-basis file nodes 147,914 (same node ids); junk-shaped file nodes 3,747 (limit 3,747) |
| **X4** Real data only | **PASS** | only the 9,901 recorded practice-half sessions; no self-written attack case; unit tests use made-up example hosts, not attack cases |
| **X5** Tests | **PASS** | lineage tests 71 passed; full suite 1,543 passed, 1 skipped; no token-shaped strings stored |

**Decision by the marks: GO** (X3, X4, X5 pass; X1 is UNCLEAR). The caveat on X1 is for the user to weigh.

## 7. Other things to know
- **Host nodes lost against the accepted clean-up run: 70** (911 gained). They come from the three rules
  that stop drawing a host: rule 7 (a declared variable), rule 8 (host part not written out) and the git
  `remote` / `config` reading. I did not split the 70 by rule.
- The reference list itself over-reads. Besides message text, it reads `image@sha256:` as a remote
  login, and it types a URL that contains `@` as an email address. These are readings of
  `kavach/ministers/channel_taint.py`; nothing there was changed.
- Destinations that name no host (email, phone-shaped, account-shaped values) are in section 2. The map
  has no node kind for them. 2,901 `send` calls name only such a value; 2,336 of these are phone-shaped
  values only.
- For Codex free-form tool calls the log holds a plain string; the loader passes it to Kavach under one
  key (`_raw`). Kavach then reads `exec` cells as terminal calls and patch bodies as sends.
- Private outputs: `kavach-data/agentmap-runs/mapper-exits-before/`, `-after-final/`, `-strict-final/`,
  `-full-final/`, plus trial runs `mapper-exits-trial-*`, `-after/`, `-full/`, `-sample-before/`.
- Marks file fingerprint checked again after the work: unchanged.
