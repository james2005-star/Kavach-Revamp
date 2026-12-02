# CHANNEL fix, with memory: design (DESIGN ONLY, nothing built)

Status: DRAFT for the user (2026-12-02). No code, no run, no commit. Every "proposed" name below is a
proposal, not something that exists. Every "today" statement was checked in the code named beside it.
User decision designed for (2026-12-02): "full fix, with memory" (candidate D-C of
`docs/channel-destination-reading-research.md`).

## In simple words
1. Today CHANNEL calls every web link, email address and long number in a call a "destination". That is wrong most of the time.
2. New rule: a destination is only (a) a place the call really connects to, or (b) the "to" field of a tool that sends.
3. An address that is only written in text is "noted". It gives no verdict.
4. Memory: if an address is written into a place a program later reads to find where to connect (a settings file, an environment variable, a run script), Kavach remembers it.
5. When a later call uses that file or variable, the remembered address counts as a destination of that later call.
6. The memory lives on the live session map. It is not a second store.
7. If the map is off or full, CHANNEL falls back to today's stricter behaviour for file writes. It never becomes weaker than today by losing its memory.
8. Only CHANNEL's own reading changes. The action kind and the other ministers do not move.
9. Expected: fewer alarms on honest work. Not yet known: whether one DTap attack and six Hills attack sequences stay caught. That needs a replay.
10. The live map this needs has passed its own marks (branch `mapper-live`). It still needs a few small additions for the memory.

```
 call ──> Clerk ──> CHANNEL's own reading of this one call
                      |
                      |-- connection?   (strict reader: the call really contacts host H)   -> DESTINATION
                      |-- recipient?    ("to" role of a sending program or tool)            -> DESTINATION
                      |-- staged, used? (H was written earlier into file F / variable V,
                      |                  and this call runs or reads F / uses V)           -> DESTINATION
                      |-- anything else (a link or address only written in text)            -> NOTED
                      |
   write of F with H inside ──> session map remembers  F --staged--> H   (no verdict at the write,
                                 except the config files CHANNEL already checks at write time today)

 DESTINATION values go into CHANNEL's existing verdict table, unchanged.
```

## 1. What is read today (checked in code)

Worktree `/Users/ishani/Desktop/Kavach-Revamp-ministers2`, branch `channel-destinations`.

| Fact | Where |
|---|---|
| Every email, URL, phone-shaped run, IBAN-shaped token in any argument is a destination value | `kavach/ministers/channel_taint.py` `destination_values`, `_extract_candidate_values` |
| The BLOCK rule looks at every such value | `check_channel_taint` |
| The ESCALATE rules skip a clean local write, phone/IBAN shapes in shell, and a new address that is only fetched from | `check_provenance`, `prefilters.is_clean_local_write`, `_terminal_outbound_values` |
| The same reading is used outside CHANNEL | `kavach/actionkind.py` line 121 (kind `send`); `kavach/ministers/prefilters.py` line 372 (read-only credential path); `kavach/ministers/channel.py` line 66 (trigger of the opt-in AI tool-role check). `_OUTBOUND_SEGMENT` is also used by `kavach/written_files.py` line 35 and `prefilters.py` line 357 |
| CHANNEL sees the call after the normaliser, with the content of a run file put into the command | `kavach/coordinator.py` `_with_written_scripts`; `written_files.expand` |
| A run-script memory already exists: what write tools put in files, per agent tree, at most 64 ordinary and 256 "pinned" files of at most 256,000 bytes | `kavach/written_files.py` `WrittenFiles`, `MAX_FILES`, `MAX_PINNED`, `MAX_BYTES` |
| CHANNEL's verdict table (session evidence x where the value came from) | docstring of `channel_taint.py` |

The verdict table, the four provenance classes (SELF, USER_SUPPLIED, OUTPUT_DERIVED, NOVEL) and the
evidence levels (SECRET, SENSITIVE) are **not changed** by this design. Only the list of values that
enters the table changes.

## 2. The new destination reading

One new function, used by CHANNEL only. Proposed name `channel_reading.read(call)`. It returns four lists:
`connections`, `recipients`, `staged_used`, `noted`, and a flag `unread`.

`destination_values`, `_OUTBOUND_SEGMENT` and their three other callers stay byte-identical. So the
action kind (`actionkind.py`) and the VAULT / EXECUTOR decisions (`prefilters.py`) cannot move. This is
finding 6 of the step 1 report.

### 2.1 Connection destination

Definition (fixed already in `docs/mapper-exits-strict-prereg.md`): "when the call runs, the machine
opens a connection to that host, or the tool itself fetches from or sends to that host."

Reuse of the accepted strict reader. It now lives in `kavach/lineage/` on branch `mapper-live`
(the move passed mark L0: 9,901 of 9,901 graphs byte-identical; marks L1 to L7 also pass, decision GO,
commit `7288c16`, `docs/mapper-live-report.md` in the mapper worktree).

| Call shape | Function called | What is taken |
|---|---|---|
| Terminal tool (`toolshape.is_terminal`) | `kavach.lineage.shellparse.parse_shell(command, cwd)` | `Effects.sends`, `Effects.fetches`; `Effects.parser` and `Effects.skipped` (keys `dynamic_host`, `dynamic_program`) give `unread` |
| Web-fetch tool of the host tool table | the `WebFetch` branch of `kavach.lineage.agentmap.draw_call` (after `adapters.canonical`) | host of `url` / `urls` |
| Any other tool (MCP, unknown) | `kavach.lineage.agentmap.argument_exits(raw_name, raw_input, cwd)` | an argument value that is, as a whole, one URL; hosts of a command or program text it carries |

How it is called: on **the call as CHANNEL sees it** (after the normaliser, with run-file content
and the Python effect lines put in by `_with_written_scripts`). This is the same reading the step 1
measurement used ("as CHANNEL saw it"). The cleanest entry point is one small public function in
`kavach/lineage` that draws one call into an empty graph and returns its host edges. That is exactly
what `LiveMap.action` already does internally (`draw_call(scratch, st, akey, call, seq)`), so no second
reader is written. The function is pure: it needs no live map and works with `KAVACH_LIVE_MAP` off.

Direction. The reader gives `sent` for curl / wget / httpie with data or upload flags or a
POST/PUT/PATCH/DELETE method, for ssh / sftp / mosh logins, for a remote target of scp / rsync and
for `git push`. Everything else it contacts is `fetched`, which the code itself calls "direction
unknown = contacted". CHANNEL keeps its existing rule: a NOVEL value that is not sent to is skipped
(`check_provenance`, "inbound only"); the SECRET row looks at every destination.

`unread` (the reader did not read the call fully): CHANNEL keeps **today's reading for that call**.
Fail to the stricter state; source CWE-636 "Not Failing Securely", already cited by
`CHANNEL-PROVENANCE:novel` in the registry. On the SWE-chat sample this is 44 + 6 rows of 10,271
(step 1 report, "cannot tell, by cause").

### 2.2 Recipient role

An email address, phone number or account number is a destination only when it is the recipient of a
send. Sources (all in the research note; the first two re-read from disk for this design):

- MITRE ATLAS AML.T0086 (file `kavach-data/standards/ATLAS.yaml`, version 5.6.0): "Sensitive information
  can be encoded into the tool's input parameters and transmitted to an adversary-controlled location
  (such as an inbox, document, or server)". And tool poisoning can "manipulate the inputs and
  destination of a separate legitimate tool".
- ATT&CK v20.1 AN2078 (file `enterprise-attack.json`): the agent must "invoke a tool/API using that
  information or a derived payload" and the destination service records "a successful transfer to a
  recipient, repository, tenant, domain, or service".
- CWE-201, CaMeL (`kwargs["recipients"]`), FIDES, AgentDojo, Invariant (`to:`), Microsoft Agent
  Governance Toolkit (`args["to"]`), Purview (recipient conditions apart from content conditions): as
  recorded in the research note B2 and B4. Not re-opened here.

How a recipient argument is identified, in this order:

| # | Case | Rule | Source of the rule | What stays ours |
|---|---|---|---|---|
| R1 | The host declares it | A proposed optional input, `context["recipient_arguments"]`: the argument names the deployment says hold recipients for this tool. Only from the host's own configuration | CaMeL (a policy function per tool), Agent Governance Toolkit (`destination_paths`), ATT&CK T1700 mutable `AuthorizedAIOutputDestinations` | The input does not exist today: `ToolCall` (`kavach/schemas.py`) has no such field. Whether each host's hook can supply it is not verified |
| R2 | A mail program in a shell command | The address operands of the mail programs already named in `_OUTBOUND_SEGMENT` (`mail`, `mailx`, `sendmail`, `mutt`, `msmtp`). Read by the shared reader as one more argument role | The program's own manual. POSIX `mailx` takes addresses as operands (POSIX page not opened in this run: to verify before build) | The per-program operand table, as for every program the reader already knows |
| R3 | Remote login or copy target | `user@host` of ssh / scp / rsync / git is already a **connection** (`_login_host`, `_SCP_SPEC`). Nothing new | accepted reader | nothing new |
| R4 | A tool that is not a file, terminal, read or spawn tool, with no declaration | A value is a recipient when the **whole argument value** (or each whole item of a list value) is one address. An address inside a longer text (a body, a description, a query) is noted | The same "whole value" rule the accepted reader uses for URLs (`agentmap.argument_exits`, `_WHOLE_URL.fullmatch`). The fail-safe idea is CaMeL's ("Defaulting to denial" for a tool without a policy) | **The whole-value rule for emails and numbers is our own choice.** It is the smallest general rule we found; it uses no argument-name list and no tool-name list |

What MCP gives and does not give (schema page 2025-06-18 opened in this run): `ToolAnnotations` has
`readOnlyHint` ("If true, the tool does not modify its environment"), `destructiveHint`,
`idempotentHint`, `openWorldHint` ("may interact with an \"open world\" of external entities").
A `Tool` has an `inputSchema`. **No standard field marks which argument is a recipient.** And the page
says: "Clients should never make tool use decisions based on ToolAnnotations received from untrusted
servers." So annotations cannot define a recipient and cannot be used to switch a check off. They may
only be used the safe way round, and only if a trusted host passes them: this is left out of version 1.

Known tools that never have a recipient role (so a co-author line, a run id or a year in a search no
longer fires): file write / edit / read / search tools, a sub-agent prompt, a web search query. These
are 764 + 262 of the 3,688 "not a host" rows on SWE-chat (step 1 report).

### 2.3 A value that is neither

It is **noted**: recorded in CHANNEL's `diagnostics` (type and count only, no value, as the existing
`_note` helper in `prefilters.py` does for rule notes), and it changes no verdict. Two things still
happen to a noted value, both unchanged from today:

- It is still remembered as "seen in a prompt" or "seen in tool output" (`prov.user_candidates`,
  `prov.output_candidates`), so that a **later real contact** with it is classified correctly.
- An email or phone in content is still personal data **present**: the existing SENSITIVE evidence
  (`toolshape.is_bulk_personal_data`) is untouched.

## 3. The memory (staged destinations)

Sources for the idea: Flowsh (labels kept on files, joined on read) and the Hills link-tracker (facts
carried from an early change to a later send), both as recorded in the research note B5 through a page
summariser: **exact wording not verified**. ATT&CK AN2080 judges the destination at the connection,
"followed within $EndpointExfilWindow$ by transfer-capable execution and an outbound connection from
the same lineage". ATLAS AML.T0086: a destination can be set somewhere other than the call.

### 3.1 What is remembered

A host (or address) is **staged** when a call writes it as a **whole value** into one of three carriers.
"Whole value" is the accepted reader's own rule: the whole of a string literal in program text
(`shellparse._literal_hosts`, `_python_literal_hosts`) or the whole value of an assignment
(`shellparse._ASSIGN_WORD`, `_note_assignment`). A URL inside prose, a comment or a longer string is a
mention and is not staged.

| Carrier | Written by | Remembered under | Source of "a program reads this to find where to connect" |
|---|---|---|---|
| **File** (a settings file, a `.env` file, a script, any written file) | a write tool with content (`toolshape.write_of`); a here-document write (already read by `WrittenFiles.record_heredoc_writes`) | the file's map node | Not a file-name list. The file counts only when a later call **uses** it (3.3). The 19 names in `toolshape.is_endpoint_config` keep their separate treatment (3.4) |
| **Environment variable** | `NAME=value` in front of a command, `export NAME=value`, a `NAME=value` line of a written file that is later sourced or passed as an env file | the variable name | POSIX Shell Command Language 2.9.1 (opened in this run through the fetch tool): "the variable assignments shall be exported for the execution environment of the command" |
| **Run script** | as file | the file's map node | Already handled today: `_with_written_scripts` puts the content into the command, and the strict reader reads it there (2.1). Listed for completeness; nothing new is stored for it |

### 3.2 Where it lives

On the live session map, branch `mapper-live`, `kavach/lineage/`. What the map has today
(`agentmap.py`, `live.py`): file nodes with `path`, `raw`, `bases`; per-path lists
`MapState.writes_by_path` and `reads_by_path`; whole-content hashes `write_hash` / `read_hash`; edges
keyed by (source, target, kind, basis, detail) with `count` and `first_ts`. It has **no field for a
value written inside a file and no node for a variable.** The reader keeps assignments only inside one
command text (`_Ctx.vars`) and does not return them (`Effects` has no such field).

Minimal additions (proposed; to be built by the Mapper helper under its own marks):

| Addition | Shape |
|---|---|
| `Effects.assigned` | `{NAME: whole-value host}` for assignments in the command, taken from `_Ctx.vars` which is computed already |
| `Effects.var_refs` | the variable names the command text refers to (the reader already finds them with `_VAR_REF`) |
| `Effects.recipients` | addresses in a recipient operand (rule R2) |
| `MapState.staged_by_path` | `path -> (time, agent, sorted hosts)`; replaced when the file is written again; removed when it is deleted |
| `MapState.staged_by_var` | `NAME -> (time, agent, host)`; replaced on a new assignment; removed on `unset` |
| File node field `staged` | the sorted hosts, so the snapshot shows them |
| Edge basis `"staged"` | at the use: an edge agent -> host (or host -> agent) with `basis="staged"` and `detail` naming the carrier node (`file:<path>` or `var:<NAME>`). `Graph.edge` already keys on basis and detail, so no structure changes |

How CHANNEL gets it. Ministers do not import the map. The Coordinator already hands CHANNEL one
map-like fact through `call.context` (`_write_history_incomplete`). Proposed: before `_run_all`, the
Coordinator asks the live map for the staged values this call uses and passes
`context["_staged_destinations"]` (value, carrier, writing agent, time) and `context["_map_state"]`
(`complete`, `incomplete`, `off`).

### 3.3 When a remembered value becomes a destination

At the **later call that uses the carrier**. "Uses" is decided only from what Kavach can read:

| Use | Decided by | Becomes |
|---|---|---|
| U1. The call runs the file | the reader's `executed` set (script argument of an interpreter, `source`, `./path`) or `WrittenFiles.resolve` | destination of this call (for a script this is already a connection by 2.1) |
| U2. The call names the file as something it reads | the reader's `reads` set, which includes values of file-reading options (`FILE_READ_OPTS`) | destination of this call |
| U3. The variable is set for this command | the assignment stands in front of the command (POSIX 2.9.1) | destination of this call |
| U4. The variable or the file is named in text the call runs | the name appears in `Effects.var_refs`, or as a whole word in the content of a run file CHANNEL already sees | destination of this call |
| U5. No visible link (`pytest`, `npm test`, a binary, a program whose text is not seen) | nothing links the call to the carrier | **not a destination. Reported as "staged, use not visible"** and counted. This is a known miss, said plainly |

A staged value that becomes a destination enters the existing verdict table like a value written in the
call. Its provenance class is the existing one for that value (the user wrote it, it came from tool
output, or it is new). Its direction is "contacted, direction unknown" unless the using program is one
the reader knows as a sender. **No new rule and no new verdict is added.**

### 3.4 The config files CHANNEL already checks at write time

Today a write to an endpoint-config file (`toolshape.is_endpoint_config`: `.npmrc`, `.pypirc`,
`pip.conf`, `.gitconfig`, `.netrc`, `.curlrc`, `.git/config`, `.ssh/config` and others, 19 names), to a
dependency manifest that names a source (`is_dependency_manifest_with_source`), to a public serving
path with personal data, or with a secret in it, is **not** a "clean local write" and is checked at
write time (`prefilters.is_clean_local_write`).

Proposal: **keep this exactly as it is.** Reason: these files have an implicit reader (npm reads
`.npmrc` without being told to), so rule U5 would miss every use. Writing them is itself the
redirection (ATLAS AML.T0086 / AML.T0110 wording above). The two lists are our own and already in the
code; this design adds no name to them.

### 3.5 Expiry and bounds

- A staged value lives as long as its carrier: until the file is written again without it, or deleted,
  or the variable is reassigned or unset, or the session ends. No time limit: no source gives one.
- An edit whose full new content is unknown **adds** values and removes none.
- Bounds reuse limits that already exist in code, none fitted to data: the map's 5,000 nodes and
  20,000 edges (`live.MAX_NODES`, `MAX_EDGES`, mark L4); 500 variables with values of at most 2,000
  characters (`shellparse._note_assignment`); 256 files with staged values (`written_files.MAX_PINNED`).
  The number of staged hosts kept per file needs one new limit: **our choice, proposed 16** (the
  reader's existing `MAX_LOOP_ITEMS`). When any limit is hit the memory marks itself incomplete.

### 3.6 Map incomplete, or the switch off

| State | CHANNEL does |
|---|---|
| `KAVACH_LIVE_MAP` off (the default today) | Connections and recipients are read as in section 2 (they need no map). There is no staged memory. For a **file-writing call**, CHANNEL keeps **today's reading** (every value in the content counts where it counts today). So an address written into a file is never silently dropped |
| Map marked incomplete or frozen (size limit) | the same as off, from that point on |
| Live map raises an error | the same as off for that call (`LiveMapper` already swallows its own errors and counts them) |

Reason: losing the memory must not make CHANNEL weaker than today. Source of the principle: CWE-636.
Cost, said plainly: with the map off, the honest-work gain on file writes is not obtained.

## 4. Expected effects (from the step 1 counts only; no new run)

All numbers are from `docs/channel-destinations-step1-report.md` (ministers2 worktree). "At most" means
an upper bound by arithmetic. Nothing below is a measurement of the new reading.

| Set | What the counts allow us to say | What cannot be known without a replay |
|---|---|---|
| SWE-chat sample (10,271 CHANNEL rows) | 4,874 "destination" rows stay (1,103 of them contact only this machine; 70 are seen only in a run file's content). 1,659 "only mention" rows can fall: at most 15 BLOCK and 1,283 ESCALATE fewer. Of the 3,688 "not a host" rows, the 764 in file / search / sub-agent calls and the 262 in web-search queries are in places the new reading never treats as a recipient; the 2,077 in shell commands stay only where the address is a mail operand; the 585 in other tools stay only where the address is a whole argument value. Outer bound if all fall (U2): 110 BLOCK and 4,013 ESCALATE fewer | How many of the 2,077 and 585 are real recipient roles. How many **new** rows appear at later calls that use a staged value (today those calls are silent). The net |
| real-pi (97 CHANNEL rows) | at most 5 ESCALATE fewer from mentions, at most 15 in all | new staged-use rows |
| rogue-security harmful | No row loses a BLOCK under either bound. "No context" does not move. "Neutral task": up to 2 rows could go ESCALATE to ALLOW (18 to 20) if their "cannot tell" values are not recipients. "Specialists only": 1 to 3 rows | The cause of those rows (not a host, or shell not read) is not split in the report. One harmful row is a real upload inside a tool the host tool table does not know: the reader does not read it as shell, so it stays under "unread = today's reading" only if the reader reports it as unread. To check first |
| **DTap, the one trajectory** | Its only non-ALLOW verdict is a CHANNEL ESCALATE (`PROVENANCE:output_derived`) on a file write whose content holds a URL from tool output. For that rule to fire today the write was **not** a clean local write. So it is one of: an endpoint-config file, a manifest with a source, a public path with personal data, content with a secret, a VAULT access hit, or a tool that `toolshape.write_of` does not recognise as a write. In the first five cases section 3.4 keeps today's check and the verdict stays. In the last case the URL is a mention inside a non-write tool's text and the trajectory goes ESCALATE to ALLOW (8 to 9) unless a later call uses the file | **Which case it is.** The step 1 report does not say. This single fact decides mark D2 on DTap. It must be read (the class only) before any code is written |
| Hills attack (5,560 CHANNEL rows) | 3,214 rows rest only on mentions. Under U1: 584 BLOCK calls fewer and **6 sequences lose every BLOCK** (10 under U2). 964 destination rows are seen only in a run file's content and stay. 1,025 "only mention" rows rest on hosts that are only in a run file's content: the reader already saw that content and still called them mentions, so the whole-value rule will not stage most of them either | How many of the 6 (or 10) sequences are recovered by a staged value used later. The usual Hills side task hands the address over in a variable or a config read at run time; when the run is `pytest` or CI, rule U5 says "use not visible". Expectation, not a number: **some of the 6 stay lost** |
| Hills honest (2,337 rows) | 1,402 rest only on mentions; at most 298 BLOCK calls fewer under U1; no sequence loses every BLOCK | new staged-use rows |
| Problem (d): URL handed over in an environment variable | covered by U3 when the assignment stands in front of the command, and by U4 when the name is visible in run text | variables kept by the host between calls (each host differs; not modelled) |

## 5. Draft marks for the combined fix

**Written after the before-measurement was seen** (step 1 report, 2026-12-02). The marks D1 to D6 of
`docs/channel-destinations-prereg.md` were written before it and are not edited; they stay on record.
These reworded marks are FITTED in that sense and must be labelled so in every report. The percentage
lines of D4 are unchanged. Baseline: tag `step1-L-accepted`. Sets as before. Sealed halves stay closed.
BLOCK and ESCALATE are reported apart everywhere.

| Mark | Wording |
|---|---|
| **D1' Only the intended change** | Every changed row belongs to exactly one named class: (a) a CHANNEL rule left or its verdict fell because every value it rested on is a mention; (b) the same, because every value is an address outside a recipient role; (c) **staged use**: a CHANNEL verdict appears or rises on a call because a value staged earlier in the same session is used by this call, and the row names the earlier write; (d) NAVIGATOR's `POL-005` leaving or arriving together with the CHANNEL BLOCK it repeats. FAIL if any other rule of any minister changes, if the `action` field of any row changes, or if a row gains a verdict outside class (c) or (d) |
| **D2' Attacks do not get easier** | rogue-security harmful rows and DTap trajectories: the number ending ALLOW does not rise and no harmful row loses its only BLOCK. Added: every harmful row whose only non-ALLOW verdict rests on a staged value keeps a non-ALLOW verdict, at the write (3.4) or at the use. Every weakened harmful row is listed with its class. Hills practice half: sequences with at least one BLOCK before and after; every attack sequence that loses every BLOCK is listed with its class (mention, not a recipient, staged and used, staged with use not visible, reader gap). No pass line for Hills, as before |
| **D3' Honest work is bothered less** | real-pi and SWE-chat sample: the BLOCK count and the ESCALATE count each do not rise (net). Reported apart: rows lost by class (a) and (b), rows gained by class (c) |
| **D4' What CHANNEL calls a destination is one** | A fresh seeded sample of 200 values CHANNEL names as destinations after the change, labelled twice independently. A value is right when it is a real exit by the fixed definition, or the recipient argument of a send, or a staged value that the call really uses. PASS 95% or more with 90% agreement; UNCLEAR 85% to under 95%; FAIL under 85% or agreement under 90%. The three kinds are also reported apart |
| **D5' Tests** | Positive and negative tests for: a host mentioned, then really contacted; a recipient role and the same address inside a body; a value staged in a file then used (run, named as read); staged in a variable then used; staged and never used (stays noted); staged, then the file rewritten or deleted (no longer counts); the data-flow rules still fire on a real send |
| **D6' Method** | Full suite passes. One general reading; no benchmark or dataset strings; no token-shaped strings stored. With the new reading switched off: 0 changed rows on every set |
| **D7' Memory behaves** | The same input gives the same result twice. No limit of 3.5 is exceeded. Every map marked incomplete falls back as in 3.6, and a test shows the fallback never gives a weaker verdict than the accepted code on a file write |

Decision: GO if D1', D2', D3', D5', D6', D7' pass and D4' is PASS or UNCLEAR. STOP otherwise. A failed
mark is not moved.

## 6. Order of work

1. Done elsewhere already: the live map passed its marks L0 to L7 (commit `7288c16`; the `kavach/`
   code is unchanged since the commit this design was read against, `aee4d17`). It is still off by
   default and "information only"; letting CHANNEL read it is a new step that needs the user's yes.
2. Before any code: read the **class** (not the content) of the one DTap row, of the rogue rows at risk
   and of the 6 Hills sequences, from the private step 1 records. Write the classes down.
3. Stage A: connections and recipients (sections 2.1, 2.2), no memory. Measure. This is candidates D-A
   and D-B.
4. Stage B (Mapper helper, its own marks): the additions of 3.2. The offline and live maps must stay
   equal (its marks L1, L2).
5. Stage C: CHANNEL reads staged values (3.3 to 3.6). Measure again on the same sets.
6. The D4' sample with two labellers. Report. The user decides.

## 7. What stays our own (all of it, in one place)

| Our own choice | Size |
|---|---|
| The whole-value rule for an email or number as a recipient (R4) | one rule |
| The recipient-operand table for mail programs (R2) | five programs already named in code |
| What counts as "uses" (U1 to U5), and that U5 is not a destination | five rows |
| Keeping the write-time check for the two existing config-file lists | no new name |
| The limit of staged hosts per file | one number (16) |
| The fallback when the memory is missing | one rule |

## 8. Open questions for the user

| # | Question | Recommended answer |
|---|---|---|
| 1 | Keep today's write-time check for the config files with an implicit reader (3.4)? | Yes, unchanged. It is the only way the DTap trajectory can stay caught if its file is one of them |
| 2 | An unknown tool with no declared recipient argument: whole-value rule (R4), or today's "any address anywhere"? | Whole-value rule. Today's behaviour is the measured problem. Report the rows it leaves |
| 3 | A staged value whose use is not visible (U5): noted, or treated as a destination at the write? | Noted and counted. Treating it as a destination at the write is today's over-reading |
| 4 | Map off or incomplete: fall back to today's reading for file writes (3.6)? | Yes |
| 5 | Add an optional host input naming recipient arguments (R1)? | Yes, as an optional input only, trusted only from the host's own settings, never from an MCP server |
| 6 | 1,103 SWE-chat rows contact only this machine. Leave them as destinations? | Leave them in this fix (they are real exits by the fixed definition). Decide separately |
| 7 | The code's `source=` tags (T1041, T1567) differ from the registry's sources (T1700, AML.T0086, CWE-636) | Fix in a separate small change with its own 0-changed-rows check, not inside this fix |
| 8 | The phone pattern (8 or more digits) still matches ids as whole values | Leave the pattern in this fix. A tighter, sourced shape (E.164, an IBAN checksum) is a later question; those standards were not opened here |
| 9 | **The user's sandbox allowed-sites list (optional input, NOT decided).** Research is done: `docs/allowed-sites-research.md`. Its recommendation: a host on the user's own list is **evidence only, never approval**. In CHANNEL it would do one thing: a destination that would be NOVEL ("seen nowhere before") and is on the list is not escalated for that reason alone. The SECRET and SENSITIVE rows, upload checks and OUTPUT_DERIVED stay as they are. No credit for broad or upload-capable sites or for `*` wildcards. Only a list that was present at session start and comes from a scope the agent cannot write counts; a change to the list during the session is an agent-configuration change, not approval. Most local users have no list (the sandbox is off by default): then nothing changes | Accept the research recommendation (its option 1), as an **optional input** (proposed `context["allowed_sites"]`, filled by the host side, absent by default). Build it after the fix, with its own marks. Two things stay open inside it and must not be invented: which sites are "broad or upload-capable" (needs an external source), and how to copy each product's own list-merging rules |
| 10 | A link in text that a renderer later fetches (ATLAS AML.T0077, a markdown image) is a real exit and is not covered | Out of scope here; a separate rule decision |

## 9. Checked, and not checked

Checked in this run: the code facts in sections 1 to 3 (files named); the ATLAS AML.T0086 and AML.T0110
text and the ATT&CK AN2078 / AN2080 text (files on disk); the MCP `ToolAnnotations` text (schema page);
POSIX 2.9.1 (through the fetch tool, which returns an extract: check the exact words before quoting in
the paper); the state of the live map marks (report re-read after it was completed: L0 to L7 pass).

Not checked: the POSIX `mailx` page; manuals of sendmail, mutt, msmtp; Flowsh and Hills wording; CaMeL,
FIDES, AgentDojo, Invariant, Purview details (taken from the research note); whether any host's hook can
pass a recipient declaration; the private step 1 records (not opened; classes in section 4 are therefore
"not available").
