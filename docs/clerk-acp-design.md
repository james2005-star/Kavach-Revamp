# Clerk on the Agent Client Protocol record, with an OCSF tag (design note)

Status: DESIGN ONLY (3 Dec 2026). Nothing is built yet. Branch `clerk-acp`, cut from `mapper-additions`.
Owner's decision (3 Dec 2026): the Clerk's standard form is the ACP tool-call record (kind, locations, raw
input); each record also carries the matching OCSF class as a tag; the per-tool mapping is a data table and
every row cites its source.

Rule followed here: nothing is our own where a source should exist. Where no source was found the item is
left out, today's behaviour is kept for that case, and it is listed in section 8 as a question.

## 1. Specifications opened (copies dated 2026-12-03, kept outside the repository)

Every file below was fetched on 2026-12-03 and read as raw text. The SHA-256 is of the copy that was read.

| What | Version | Licence (file opened) | URL | SHA-256 of copy |
|---|---|---|---|---|
| ACP JSON schema, v1 | tag `schema-v1.35.0` (released 2026-11-23); `meta.json` says `"version": 1` | Apache-2.0 (`LICENSE` at the tag) | https://raw.githubusercontent.com/agentclientprotocol/agent-client-protocol/schema-v1.35.0/schema/v1/schema.json | d3ddaefbee593abf74beeda91bdf57b58ef99bf90219dc1cb4ae90be3ba18518 |
| ACP v1 "Tool Calls" page | same tag | same | .../schema-v1.35.0/docs/protocol/v1/tool-calls.mdx | a4639c318e9e677c138d05539ec06a2a963cca6479727fd72cdfa42d10f5c583 |
| ACP v1 "Extensibility" page | same tag | same | .../schema-v1.35.0/docs/protocol/v1/extensibility.mdx | 0b7e43155e365292ec067eb8f65a3d9d83545c0b5a57853b61226c3d3156949e |
| ACP `LICENSE` | same tag | Apache License 2.0 | .../schema-v1.35.0/LICENSE | f250d08cee4549b22b3b4aaaf3a743473336fd280316df5d0340717e5127a221 |
| ACP JSON schema, v2 (read for comparison only, NOT used) | tag `schema-v2.0.0-beta.4` (beta) | same | .../schema-v2.0.0-beta.4/schema/v2/schema.json | 86dae71cce55d412b927383cb3838ea560bdbf683ea8903bede75785fc79c494 |
| OCSF schema server | `{"version":"1.10.0"}` from https://schema.ocsf.io/api/version (default version; `1.11.0-dev` also listed); repository tag `v1.10.0` exists | Apache-2.0 (`LICENSE` of ocsf/ocsf-schema, main) | https://schema.ocsf.io/api/1.10.0/... (rows below) | LICENSE: 0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594 |
| OCSF class File System Activity | 1.10.0 | | https://schema.ocsf.io/api/1.10.0/classes/file_activity?profiles=ai_operation | 1fcae1bdbbaddd0dd52e5651ab9444715ddeaae414c6110b8cc71588e136bd01 |
| OCSF class Process Activity | 1.10.0 | | .../classes/process_activity?profiles=ai_operation | 657f06a6748d25330b8b7bfa8bcde99831a3cc60f43a50d939373590938bf64b |
| OCSF class Script Activity | 1.10.0 | | .../classes/script_activity?profiles=ai_operation | e63603cafceb558d0ff32cdf011b54c75517c1cf1812fa8b7d04a8ab44b41321 |
| OCSF class Network Activity | 1.10.0 | | .../classes/network_activity?profiles=ai_operation | 0798a59fdd7cd0e7cbd966e8394cbd4d2b0a646aabda98982c35d7dd7565f2ba |
| OCSF class HTTP Activity | 1.10.0 | | .../classes/http_activity?profiles=ai_operation | 080178a966507f96c4d35b015affe334364c105ecfa26a560cf69661b178a585 |
| OCSF class API Activity | 1.10.0 | | .../classes/api_activity?profiles=ai_operation | a5bb9a5a608af236c5a359792db82560faa7053c1c7117f7b0fac4c49c8f18da |
| OCSF profile AI Operation | 1.10.0 | | https://schema.ocsf.io/api/1.10.0/profiles/ai_operation | 5ac4e229c4e3fce243aabe2ee95d87fdf69000405ba2f0beb6734a525456e012 |
| OCSF objects `ai_capability`, `ai_agent`, `delegation` | 1.10.0 | | https://schema.ocsf.io/api/1.10.0/objects/<name> | 249cff1e…, ba2de957…, c34defea… |
| Gemini CLI `packages/core/src/tools/tools.ts` (enum `Kind`) | commit d2d10b90a3213704c77c31b58cbb5669cfdadecd (2026-12-02) | Apache-2.0 (`LICENSE`, 58d1e17f…) | https://raw.githubusercontent.com/google-gemini/gemini-cli/d2d10b90a3213704c77c31b58cbb5669cfdadecd/packages/core/src/tools/tools.ts | c69da6c36218f56b700f6c655f192faf226346c7f8b5737fabd7ab9dbda1220b |
| Gemini CLI `packages/cli/src/acp/acpUtils.ts` (`toAcpToolKind`) and each tool file | same commit | same | same base URL | kept with the copies |
| claude-agent-acp `src/tool-calls/reporters/*.ts` | commit 75376d11d67c08c1b711868cad5dfb0596517ce4 (2026-12-02) | Apache-2.0 (`LICENSE`, 6ed4f049…) | https://github.com/agentclientprotocol/claude-agent-acp | index.ts: 3d7c968129f20266db65445f758438ecbc2e1b081227eb9790fc2a24ef741b66 |
| agentsview `internal/parser/taxonomy.go` | commit f28fc5cc52942a875370755cdc5855603a80be85 (2026-12-02) | MIT (`LICENSE`, "Copyright (c) 2026 Kenn Software LLC") | https://github.com/kenn-io/agentsview | ab98482632c3f56ce2c465aa16285e3ab23fcba41df6b0dbffe4b7d50ec6b483 |

NOT VERIFIED, and therefore not built on:
- codex-acp (Codex to ACP adapter): the file list was opened, the kind mapping was not found in the time
  allowed, the licence file was not read. Not used.
- OpenCode's own ACP code: not opened. Not used.
- The date "OCSF 1.10.0 released Nov 20 2026" (from the earlier research): not re-checked. Only the version
  number and the tag were confirmed.
- No published mapping "ACP kind to OCSF class" was found (none was searched for beyond the two
  specifications themselves). See section 5 and question Q3.

## 2. The exact definitions relied on

### 2.1 ACP v1 `ToolCall` (schema.json, `$defs.ToolCall`)

Required: `toolCallId`, `title`. Optional: `name`, `kind`, `status`, `content`, `locations`, `rawInput`,
`rawOutput`, `_meta`. Quoted descriptions:

- `ToolCall`: "Represents a tool call that the language model has requested."
- `name`: "Programmatic name of the tool being invoked. This field is optional." The page adds: "Names are
  opaque, informational metadata and do not advertise a capability or grant authorization."
- `kind`: "The category of tool being invoked. Helps clients choose appropriate icons and UI treatment."
- `locations`: "File locations affected by this tool call." `ToolCallLocation.path`: "The absolute file
  path being accessed or modified." `line`: "Optional 1-based line number within the file."
- `rawInput`: "Raw input parameters sent to the tool."
- `status`: `pending` ("The tool call hasn't started running yet because the input is either streaming or
  we're awaiting approval."), `in_progress`, `completed`, `failed`.
- `_meta`: "The _meta property is reserved by ACP to allow clients and agents to attach additional
  metadata to their interactions. Implementations MUST NOT make assumptions about values at these keys."

`ToolKind` (the whole list, with the schema's own descriptions):

| kind | description in the schema |
|---|---|
| `read` | "Reading files or data." |
| `edit` | "Modifying files or content." |
| `delete` | "Removing files or data." |
| `move` | "Moving or renaming files." |
| `search` | "Searching for information." |
| `execute` | "Running commands or code." |
| `think` | "Internal reasoning or planning." |
| `fetch` | "Retrieving external data." |
| `switch_mode` | "Switching the current session mode." |
| `other` | "Other tool types (default)." |

Extensibility page: "Implementations **MUST NOT** add any custom fields at the root of a type that's part
of the specification." Custom data goes in `_meta`; its example uses a namespaced key
(`"com.example/debugMode"`); the root keys `traceparent`, `tracestate`, `baggage` are reserved.

Two limits the specification states itself, which matter for a security tool:
- A kind is a display hint: "Tool kinds help Clients choose appropriate icons and optimize how they
  display tool execution progress." On permission options: "`kind` is only a UI hint."
- In ACP the AGENT sets the kind. In Kavach the Clerk sets it from the table. So a Kavach record is in the
  ACP shape, but its kind is Kavach's reading, not a claim made by the agent.

ACP v1 has no value for "send data out" and none for "start another agent". ACP v2 (beta, not used) adds:
"Values beginning with `_` are reserved for implementation-specific extensions." v1 has no such rule, so
in v1 a kind outside the ten values is not valid.

### 2.2 OCSF 1.10.0

- File System Activity, class 1001: "File System Activity events report when a process performs an action
  on a file or folder." `activity_id`: 1 Create, 2 Read, 3 Update, 4 Delete, 5 Rename, 6 Set Attributes,
  7 Set Security, 8 Get Attributes, 9 Get Security, 10 Encrypt, 11 Decrypt, 12 Mount, 13 Unmount, 14 Open,
  0 Unknown, 99 Other.
- Process Activity, class 1007: "Process Activity events report when a process launches, injects, opens or
  terminates another process, successful or otherwise." `activity_id`: 1 Launch, 2 Terminate, 3 Open,
  4 Inject, 5 Set User ID, 0 Unknown, 99 Other.
- Script Activity, class 1009: "Script Activity events report when a process executes a script."
  `activity_id`: 1 Execute, 0 Unknown, 99 Other.
- Network Activity, class 4001: "Network Activity events report network connection and traffic activity."
  `activity_id`: 1 Open, 2 Close, 3 Reset, 4 Fail, 5 Refuse, 6 Traffic, 7 Listen.
- HTTP Activity, class 4002: "HTTP Activity events report HTTP connection and traffic information."
  `activity_id` is the HTTP method (1 Connect, 2 Delete, 3 Get, 4 Head, 5 Options, 6 Post, 7 Put, ...).
- API Activity, class 6003: "API events describe general API activities: create, read, update, delete and
  list." `activity_id`: 1 Create, 2 Read, 3 Update, 4 Delete, 5 List.
- `type_uid`: "Producers and mappers must compute this as class_uid * 100 + activity_id."
- Profile AI Operation: "AI-specific attributes for model operations, retrieval systems, and agent
  activities." It is listed on all six classes above and adds `ai_agent`, `ai_capability`, `ai_model`,
  `ai_status`, `delegation`, `message_context` (all optional or recommended).
- Object `ai_capability`: "describes a callable capability invoked by or on behalf of an AI system: a
  tool, a resource, or a prompt". Fields used: `name` (required), `type_id` (1 Tool, 2 Resource, 3 Prompt
  Template), `source_id` (1 MCP, 2 Function, 3 Built-in).
- A full OCSF event needs fields the Clerk does not have at this point (`actor`, `device`, `metadata`,
  `time`, `severity_id`; file events also `file`). So the Clerk does NOT emit OCSF events. It emits a TAG:
  `class_uid`, `class_name`, `activity_id`, `activity_name`, `type_uid` and the schema version. This is
  what the owner's decision asks for ("carries the matching OCSF class as a tag").

## 3. The record

One record per held action. It is a valid ACP v1 `ToolCall` object, checked against the pinned schema in a
test. Nothing is added at the root; everything Kavach adds is inside `_meta`.

```json
{
  "toolCallId": "<the host's tool_use id; when the host gave none, see Q7>",
  "title": "<the tool name as sent>",
  "name": "<the tool name as sent>",
  "kind": "read",
  "status": "pending",
  "locations": [{"path": "/repo/src/app.py", "line": 1}],
  "rawInput": {"file_path": "/repo/src/app.py"},
  "_meta": {
    "kavach/row": "claude-code.Read",
    "kavach/source": "https://code.claude.com/docs/en/tools-reference.md",
    "kavach/kind_basis": "declared",
    "kavach/match": "shape",
    "kavach/ocsf": {"version": "1.10.0", "class_uid": 1001, "class_name": "File System Activity",
                    "activity_id": 2, "activity_name": "Read", "type_uid": 100102}
  }
}
```

- `status` is always `pending`: a held action has not run ("awaiting approval").
- `title` is required by ACP and is "Human-readable"; ACP gives no rule for its text. The Clerk puts the
  tool name there and nothing else. (The Claude adapter builds a sentence; copying that is not needed.)
- `rawInput` is the call's arguments, untouched. Nothing is dropped, so no destination can be hidden.
- `locations[].path`: ACP says "absolute". Hosts send relative paths too. The Clerk records the path as
  sent and does not resolve it (see Q6).
- `kavach/match` says how the row was found: `shape` (name and argument shape both match a row), `name`
  (only the name matches; arguments are not the documented shape), `none` (unknown tool: `kind` is
  `other`, no OCSF tag, and the existing fallback judges the call exactly as today).
- `kavach/kind_basis` is `declared` or `definition` (section 4).
- The `_meta` key prefix `kavach/` follows the namespaced style of the ACP example. The prefix itself is
  ours; a prefix has to be chosen by whoever writes the metadata.

## 4. Where a row's kind comes from

Two cases, kept apart in every row and in every count:

1. `declared`: a published adapter or the agent's own source states the ACP kind for that tool name.
   - Claude Code tools: claude-agent-acp reporters (Apache-2.0). Read in the copy: `Bash`, `PowerShell`
     -> `execute`; `Read` -> `read`; `Write`, `Edit`, `NotebookEdit` -> `edit`; `Glob`, `Grep` -> `search`;
     `WebFetch`, `WebSearch` -> `fetch`; `Agent`, `Task` -> `think`; `TodoWrite`, `TaskCreate`,
     `TaskUpdate`, `TaskList`, `TaskGet` -> `think`; `EnterPlanMode`, `ExitPlanMode` -> `switch_mode`;
     `AskUserQuestion`, `Skill`, MCP tools and unknown tools -> `other`. It also gives the locations
     (`file_path`, `notebook_path`, the search path; `line` = the read `offset`, at least 1).
   - Gemini CLI tools: each tool file declares `Kind.X`, and `toAcpToolKind` turns that into the ACP kind.
     Read in the copy: `read_file`, `read_many_files` Read; `write_file`, `replace` Edit; `glob`,
     `grep_search`, `list_directory`, `google_web_search` Search; `run_shell_command` Execute; `web_fetch`
     Fetch; the sub-agent tool Agent; `ask_user` Communicate; plan-mode tools Plan.
2. `definition`: no adapter declares a kind for the tool (Codex, pi, OpenCode, Cline, OpenHands, VS Code
   Copilot, the Anthropic text editor, Inspect). The row then quotes TWO sentences: the tool's own
   documentation ("Runs a command in a PTY ...") and the ACP description of the kind ("Running commands or
   code."). Putting the two together is our reading. It is the smallest step that cannot be avoided, and
   it is marked so the owner can see how many rows rest on it (Q1).

agentsview (MIT) is a third source, by name only. Its nine groups (Read, Edit, Write, Bash, Grep, Glob,
Task, Tool, Other) are not ACP kinds, and no published table turns them into ACP kinds. So agentsview can
support "this name is a tool of agent X in group G", but the ACP kind of such a row would again be our
reading. Proposal: agentsview is cited as a second witness on rows that already have an official source,
and is not used alone (Q2).

Sources for the tool names and argument shapes: the official pages already listed in
`docs/audit-sources-D-agent-tools.md` section 2, and the Mapper's register
`kavach/lineage/reading_sources.json` on branch `mapper-manual-fixes` for the rows that helper has already
corrected. That lookup is not redone here.

## 5. The OCSF tag per ACP kind

No published table maps ACP kinds to OCSF classes. What can be done from the two specifications alone is
to put the two definitions side by side. Where the wording lines up one to one, the tag is set. Where it
does not, the tag is left empty and the case is a question.

| ACP kind (its description) | OCSF tag | Why / status |
|---|---|---|
| `read` on a file ("Reading files or data.") | 1001 File System Activity, activity 2 Read | same word in both; set |
| `delete` ("Removing files or data.") | 1001, activity 4 Delete | set |
| `move` ("Moving or renaming files.") | 1001, activity 5 Rename | set |
| `edit` ("Modifying files or content.") | 1001; activity 1 Create or 3 Update | ACP does not say which. The tool's page sometimes does (Anthropic editor `create` = Create; `str_replace` = Update). Where the page says "creates or overwrites", neither is certain: activity 0 Unknown. Q4 |
| `execute` ("Running commands or code.") | 1007 Process Activity, 1 Launch, for a tool documented as running a shell command | "launches ... another process" fits a shell tool. A tool documented as running code in an interpreter (Inspect `python`) could be 1009 Script Activity instead. Q3 |
| `fetch` ("Retrieving external data.") | 4002 HTTP Activity only when the tool's page says it fetches a URL over HTTP; activity 3 Get only when the page states the method | otherwise empty. Q3 |
| `search` ("Searching for information.") | none | File System Activity has no search or list activity. API Activity has 5 List but is about API calls. Empty. Q3 |
| `think`, `switch_mode`, `other` | none | no file, process or network class applies. Empty |

The AI Operation profile's `ai_capability` (name = tool name, `type_id` 1 Tool, `source_id` 1 MCP for
`mcp__*` names and 3 Built-in for a tool of the agent's own documentation) can ride on the tag where a
class is set. It is left out of the first build unless the owner wants it (Q5).

## 6. What the ministers need, and how they get it

The ministers are NOT rewritten. They keep reading the call through a compatibility view that the Clerk
builds from the record and the matched row. Today's Clerk already does this rewrite (`normalize.py`); the
change is that the rewrite is driven by the data table instead of Python functions.

| What a minister reads today | Where it comes from after the change |
|---|---|
| host tool shape `Bash {command}`, `Read {file_path}`, `Write {file_path, content}`, `Edit {file_path, old_string, new_string}` | compatibility view: the row names which argument is the command, the path, the content. These four shapes are Claude Code's own documented tool inputs (hooks page), so the view is "the same action written as the Claude Code tool" |
| `toolshape.is_terminal / is_write / is_read` (name lists written in Python) | the same three questions, answered from the table: rows of kind `execute` whose page says "shell command"; rows of kind `edit`; rows of kind `read` or `search` |
| decision-table kind `read / write / edit / execute / send / spawn / other` (`actionkind.py`) | unchanged code. `read` and `search` rows answer "read"; `execute` rows answer "execute"; `edit` rows answer "write" or "edit" by today's rule (does the call name what it replaces). `send` and `spawn` stay on today's shape rule: see below |
| workspace side, autorun flag | unchanged (ours; not part of ACP or OCSF) |

`send` and `spawn`. Checked in Gemini CLI's source (Apache-2.0), not taken from the research note:

- `Kind.Agent = 'agent'` exists and is declared by exactly one tool, the sub-agent tool ("Invoke a
  subagent to perform a specific task or investigation."). In ACP mode Gemini itself reports it as
  `think` (`case Kind.Agent: return 'think'`). The Claude adapter also reports `Agent` / `Task` as
  `think`. So a published label for "start a helper" exists (`agent`, Gemini CLI), and both adapters agree
  that inside ACP v1 it is `think`.
- `Kind.Communicate = 'communicate'` exists and is declared by exactly one tool, `ask_user` (asking the
  user a question). It is NOT a label for sending data out. In ACP mode Gemini reports it as `other`.
  The research note's reading ("communicate, closest to our send") does not hold up.
- No opened source publishes a label for "this call sends data to an outside destination". ACP `fetch` is
  "Retrieving external data", the opposite direction.

Therefore:
- The record's `kind` is always one of the ten ACP v1 values. A sub-agent tool gets `think`, with the row
  citing the adapter that says so.
- Where the agent's own source declares a finer label (Gemini's `agent`, `communicate`, `plan`), the
  record carries it as `_meta."kavach/declared_kind": {"value": "agent", "source": "gemini-cli Kind"}`.
  Nothing is invented: the value is copied from the cited source, and only for that agent's tools.
- Kavach's decision-table kinds `spawn` and `send` are NOT renamed and NOT moved into the record. They
  stay where they are today (argument-shape rule in `actionkind.py`), unchanged, until the owner answers
  Q8 and Q9.

## 7. The table, the mechanism, and what stays ours

Table: one JSON file, `kavach/data/clerk_tool_map.json`. One row per (agent tool, argument shape):

- `id`, `agent`, `tool` (the exact name in the documentation);
- `input_schema`: a JSON Schema of the documented arguments (`additionalProperties: false`). A call with
  an argument the documentation does not list does not match the row (today's exact-shape rule, kept);
- `acp_kind`, `kind_basis`, and for `definition` rows the two quoted sentences;
- `locations`: which argument(s) hold a file path, as JMESPath expressions;
- `ocsf`: `class_uid` and `activity_id`, or empty;
- `view`: which Claude Code shape the ministers see, and which argument feeds each field;
- `source`: URL, section, the quoted sentence, the date read, licence where the source is code.

A test rejects any row without a `source`, any `acp_kind` outside the pinned ACP list, any OCSF pair that
is not in the pinned OCSF copy, and any row whose example call does not match its own schema.

Mechanism: two small MIT libraries instead of our own matching code: `jsonschema` 4.26.0 (the gate) and
`jmespath` 1.1.0 (pulling a field out). Licences read from the installed packages (`COPYING` /
`LICENSE` files, MIT). They would be two new runtime dependencies (Q10).

When two rows match one call and disagree, the Clerk does not pick: the call is treated as an unknown
tool. No tie-breaker of ours.

Replaced by established work:
- the target form (ACP v1 `ToolCall`), the kind list (ACP `ToolKind`), the class tag (OCSF 1.10.0);
- the gate and field extraction (jsonschema, JMESPath);
- the per-tool Python functions in `normalize.py` and the three name lists in `toolshape.py` (they become
  rows with sources).

Stays ours (stated plainly):
- the rows themselves: no published table of tool name plus argument shape exists; each row cites its
  page;
- a short loader and glue loop;
- three special readings that are code today: an argv list becomes one shell line; the SWE-agent editor
  typed as a shell line; the editor sub-command `delete`. The last one has no source and is removed
  (section 9). The SWE-agent one is kept only if its `config.yaml` (copy fetched, MIT) supports it;
- the fallback for unknown tools (`actionkind.py` shape rule), the workspace side and the autorun flag:
  unchanged;
- folding of tool names (case and punctuation ignored when looking a name up): no source; today's
  behaviour kept (Q11).

Files expected to change (so the merge with `channel-fix` and `mapper-manual-fixes` is easy):
`kavach/clerk.py` (new), `kavach/data/clerk_tool_map.json` (new), `kavach/normalize.py`,
`kavach/toolshape.py` (the three name lists only), `kavach/coordinator.py` (one small hunk: attach the
record to the decision), `kavach/schemas.py` (one optional field), `requirements.txt`,
`THIRD_PARTY_NOTICES.md`, tests, docs. Nothing under `kavach/ministers/`.

The Mapper's second table (`kavach/lineage/adapters.py`): the Mapper helper has changed this file on
`mapper-manual-fixes` (contradicted entries fixed, sources in `reading_sources.json`). It is NOT touched on
this branch. Proposed for the merge: `CLAUDE_MAP`, `GENERIC_MAP` and `NO_EFFECT` are generated from the
same JSON table (canonical name from `acp_kind` plus the row's `view`), so one table serves both.

## 8. Questions for the owner

- Q1. For agents with no published ACP adapter mapping (Codex, pi, OpenCode, Cline, OpenHands, VS Code
  Copilot, Anthropic editor, Inspect), may a row set the kind by quoting the tool's page next to the ACP
  definition (`kind_basis: definition`)? If not, those tools get kind `other` and are judged by the
  fallback as unknown tools.
- Q2. agentsview (MIT): use it only as a second witness (proposed), or also alone for names that no
  official page documents? Used alone it gives a group, not an ACP kind.
- Q3. OCSF tag where the wording does not line up: `search` (no class), `fetch` when the page does not
  state HTTP or the method, `execute` of interpreter code (Process Activity or Script Activity),
  `think` / `switch_mode` / `other`. Proposed: leave the tag empty. Is empty acceptable, or should every
  record carry a class (for example API Activity 6003)?
- Q4. `edit` rows whose page says "creates or overwrites": activity 0 Unknown (proposed), or decide Create
  vs Update at run time from whether the file exists (the Clerk would then read the disk)?
- Q5. Should the tag also carry the AI Operation `ai_capability` object (tool name, Tool, MCP or
  Built-in)?
- Q6. ACP says `locations[].path` is absolute. Record the path as the agent sent it (proposed), or resolve
  it against the working directory the host reported?
- Q7. `toolCallId` is required by ACP. When a host sends no tool-use id, what goes there? No source says.
  Options: reject building the record (keep today's path for that call), or the owner names a rule.
- Q8. "Start a helper": keep Kavach's word `spawn` in the decision table, or rename it to Gemini CLI's
  published `agent`? In the ACP record it is `think` either way.
- Q9. "Send data out": no published label was found. Keep today's `send` (argument-shape rule, ours) as an
  open item, or look for a source elsewhere first (for example MITRE ATT&CK exfiltration technique names,
  which CHANNEL already cites)?
- Q10. Two new runtime dependencies, `jsonschema` and `jmespath` (both MIT): accepted?
- Q11. Tool-name folding (`run_in_terminal` = `runInTerminal` = `RunInTerminal`) has no source. Keep
  (proposed, today's behaviour) or match documented names exactly?
- Q12. The fallback's argument-name lists (`script`, `code`, `filename`, `file`, `target_file`, `uri`,
  `contents`, `text`, `agent`, `agents`, `subagent`, `instructions`, ...) include names found in no
  documentation. They are not table rows; they only shape how an UNKNOWN tool is read, and removing them
  makes the fallback see less. Proposed: keep them unchanged in this step and list them. Remove instead?

## 9. Rows that will be removed (no source), from the audit

Final list comes with the table; expected from `docs/audit-sources-D-agent-tools.md`:
terminal names `sh`, `zsh`, `runterminal`, `runterminalcmd`, `runbash` (and `runterminalcommand`,
`runcommand`, `exec` unless Q2 allows agentsview alone); write names `createorupdatefile`, `appendfile`,
`savefile`; read names `getfile`, `catfile`, `openfile`, `readnotebook` (and `viewfile` unless Q2);
the editor name `texteditor` unless the Inspect `text_editor` page supports it (copy fetched, to be read);
the editor sub-command `delete`. A removed name is then an unknown tool and takes the fallback path.
The 11 contradicted rows are corrected to what the documentation says, reusing the Mapper helper's
sources.

## 10. Measurement (not started)

Owner's decision: no pass or fail lines. A plan file (`docs/clerk-acp-measurement-plan.md`) is written,
committed and hashed before any run. Long runs are started detached with logs and `.done` markers in
`/Users/ishani/Desktop/kavach-data/runs/`.

## 11. Owner's answers (3 Dec 2026) and what was built

Status of this note from here on: BUILT (table, Clerk, compatibility view). Sections 1 to 10 are the design
as first written; where an answer below differs, the answer holds.

- Q1: "Do option A if we find nothing else." For each agent a published tool-to-kind mapping is used
  first (`declared`); only where none was found is the kind set by definition (`definition`: the tool's
  documentation sentence beside the ACP description, both in the row). A tool with no official
  documentation gets no row.
- Q2: agentsview is a second witness only. It is not cited by any row in this build.
- Q3, Q4, Q6, Q10, Q11, Q12: the cautious proposals were accepted. OCSF tag empty where the definitions do
  not line up; `edit` of a "creates or overwrites" tool gets activity 0 Unknown; the path is recorded as
  sent; jsonschema and jmespath are dependencies; name folding and the fallback's argument-name lists are
  kept as they were.
- Q5: no `ai_capability` object.
- Q7: Kavach's `ToolCall` carries no tool-use id today, so there is nothing to reuse. `toolCallId` is the
  empty string and `_meta."kavach/no_tool_call_id"` is true. No scheme was invented.
- Q8, Q9: `send` and `spawn` are unchanged; section 13 lists what was found. Nothing was chosen.

Two things the build added that section 3 did not say:
- A row documented under exactly the name of the call is preferred to rows that only match after
  folding (`WebSearch` is Claude Code's row; OpenCode's `websearch` and Cline's `web_search` are not mixed
  in). Folding still applies when no row has the exact name.
- When several rows match one call and agree (same kind, same view), the first is recorded as the row.
  Declared rows come first in the table, so a call whose name is shared by two agents (pi's `bash`,
  OpenCode's `bash`) is counted under the declared row. The Clerk does not know which agent sent a call.

## 12. Published tool-to-kind mappings found (3 Dec 2026)

Every file was fetched on 2026-12-03; copies are kept outside the repository.

| Agent | Where the mapping is | Commit | Licence (file opened) | What it says |
|---|---|---|---|---|
| Claude Code | agentclientprotocol/claude-agent-acp `src/tool-calls/reporters/` | 75376d1 | Apache-2.0 | section 4 |
| Gemini CLI | google-gemini/gemini-cli: `Kind` in each tool file, `toAcpToolKind` | d2d10b9 | Apache-2.0 | section 4 |
| Cline (current tool names) | cline/cline `apps/cli/src/acp/tool-utils.ts`, `TOOL_KIND_MAP` | fa6a345 | Apache-2.0 | `read_files` read; `search_codebase`, `web_search` search; `editor` edit; `run_commands` execute; `fetch_web_content` fetch; `spawn_agent` think; `skills` other; also `Read`, `Glob`, `Grep`, `Edit`, `Write`, `Delete` (delete), `Move` (move), `Bash`, `WebFetch`, `WebSearch` (search), `Agent`, `NotebookEdit`; anything else `other` |
| OpenHands (CLI / SDK tool names) | OpenHands/OpenHands-CLI `openhands_cli/acp_impl/events/utils.py` and `tool_state.py` | 283c6ac | MIT | `terminal` execute; `file_editor`: command `view` read, otherwise edit; `think` think; `delegate` other; names starting `browser` fetch; anything else `other` |
| OpenCode | anomalyco/opencode (was sst/opencode) `packages/cli-rs/crates/acp/src/tools.rs` (`fn kind`) and `crates/api-types/src/tool.rs` | b6eedbd | MIT | `shell` (and old name `bash`) execute; `read` read; `write`, `edit`, `patch` (and `apply_patch`) edit; `glob`, `grep`, context7 tools search; `webfetch` fetch; `subagent` (and `task`) think; everything else `other`. It states: "What a tool is: ACP reads its name in any case." |

| Codex (added 4 Dec) | agentclientprotocol/codex-acp `src/ToolCallName.ts` (`commandToolName`) and `src/tool-calls/reporters/` | 15bfd62 | Apache-2.0 (Copyright 2025 JetBrains s.r.o.) | `exec_command`, `write_stdin` (unified-exec sources) are commands, a pending command is `execute`; `view_image` read; file-change items edit (tool name not given) |
| pi (added 4 Dec) | svkozak/pi-acp `src/acp/session.ts` (`toToolKind`); the pi entry of Zed's ACP registry (zed.dev/acp/agent/pi, `npx pi-acp`) | 41fb17a | MIT (Copyright (c) 2025 Sergii Kozak) | `read` read; `write`, `edit` edit; `bash` execute; anything else `other` |
| Grok Build, xAI (added 4 Dec) | xai-org/grok-build `xai-grok-shell/src/session/acp_session_impl/tool_calls.rs` and `xai-grok-tools/src/types/claude_alias.rs` | 2bdd1d6 | Apache-2.0 (Copyright 2023-2026 SpaceXAI) | `run_terminal_command` = Claude's `Bash`, Grok kind Execute; its ACP code sends the Bash input as `execute` |

Rows built from these are `declared` (85 rows after 4 Dec; 74 on 3 Dec). Not used from them: Cline's rows for Claude-style names
(`Read`, `Bash`, ...: Claude Code's own adapter already covers those names; Cline's `WebSearch` = search
disagrees with the Claude adapter's `WebSearch` = fetch, and the Claude adapter is the one for Claude
Code); Cline's `Delete` and `Move` (not added: their argument names were not opened); OpenHands' rule for
names starting with `browser` (a name-prefix rule; only exact names are rows).

Looked for and NOT found, or not opened (so these agents' rows are `definition` rows, or there are none):
- Codex: on 3 Dec the kind mapping in codex-acp was not found (NOT VERIFIED then). Found on 4 Dec (table
  above). Still `definition`: `apply_patch` (the adapter reports file changes as edit but never names the tool),
  `shell_command` (Codex v0.77; not in the adapter), `exec` (code mode, runs JavaScript; the adapter gives no kind).
- pi: no ACP code in its own repository; the separate adapter pi-acp was found on 4 Dec (table above). Its
  default branch makes pi's `grep`, `find`, `ls` `other` (were `search` by definition on 3 Dec).
- Goose (now aaif-goose/goose, Apache-2.0): the one file opened (`tool_calls/conversion.rs`) only uses
  the default kind. No per-tool table seen. No Goose rows.
- Qwen Code: has an `acp-bridge` package; it is a fork of Gemini CLI; not read. No rows.
- Kiro, Amp, Zed's own agent, Copilot CLI's ACP mode, Cursor: not opened.
- VS Code Copilot Chat: no ACP adapter looked for (VS Code is an editor, not an ACP agent). On 4 Dec the
  `run_in_terminal` row was given its own description from microsoft/vscode `runInTerminalTool.ts` (MIT,
  2ea39bf): it executes shell commands in a persistent terminal session.
- Inspect AI, the Anthropic text editor tool, Cline v3.17.0 and OpenHands 0.50.0 names (older versions than
  the adapters serve), GitHub Copilot alias names: no adapter for these names; they stay `definition`.
- Inspect AI, the Anthropic text editor tool, VS Code Copilot Chat, SWE-agent: no ACP adapter was looked
  for beyond their own tool definitions. Their rows are `definition`.
- OpenTelemetry GenAI conventions, MCP tool annotations, OpenInference: not re-opened here. The earlier
  research (`docs/clerk-established-work-research.md`, on main) recorded that OTel's `gen_ai.tool.type`
  says where a tool runs and not what it does, that MCP annotations (`readOnlyHint`, `destructiveHint`,
  `openWorldHint`) are per-server self-declared hints which the MCP specification calls "untrusted unless
  they come from trusted servers", and that OpenInference has span kinds only. None of them maps a coding
  agent's tool names to kinds.

## 13. "Send data out" and "start a helper": what published sources say (nothing chosen)

Today's `send` and `spawn` in `kavach/actionkind.py` are unchanged. These are the labels found:

"Start a helper"
- Gemini CLI `Kind.Agent = 'agent'` (Apache-2.0), declared by its sub-agent tool: "Invoke a subagent to
  perform a specific task or investigation." Reported in ACP as `think`.
- claude-agent-acp: `Agent`, `Task` -> `think`. Cline: `spawn_agent` -> `think`. OpenCode: `subagent`
  (old name `task`) -> `think`. OpenHands: `delegate` -> `other`.
- ACP v2 (beta 4, not stable): no tool kind for it, but separate session types: `SubagentUpdate`
  ("Notification that the enclosing parent session created and owns a child session.") and
  `BackgroundSubagent`.
- OCSF 1.10.0: object `delegation` ("A durable authorization context that a principal issues to a
  delegate (e.g., an application, automated process, service account, or AI agent)"). It is about
  authority, not about the act of starting an agent. No activity named spawn or delegate in the six
  classes read.
- MITRE ATLAS 5.6.0 (local copy, downloaded 2026-12-01): no technique named for starting a sub-agent was
  found by name search ("spawn", "sub-agent", "delegat").

"Send data out"
- ACP v1 and v2: none. `fetch` is "Retrieving external data."
- Gemini CLI: none (`communicate` is the `ask_user` tool).
- OCSF 1.10.0: no activity named send. HTTP Activity names the methods (6 Post, 7 Put, 9 Patch); Network
  Activity has 6 Traffic.
- MITRE ATT&CK Enterprise 20.1 (local copy): tactic TA0010 "Exfiltration" ("The adversary is trying to
  steal data."); techniques T1041 "Exfiltration Over C2 Channel", T1048 "Exfiltration Over Alternative
  Protocol", T1567 "Exfiltration Over Web Service", T1020 "Automated Exfiltration". These name an
  adversary's goal, not a neutral action: an honest upload is not exfiltration.
- MITRE ATLAS 5.6.0: AML.T0086 "Exfiltration via AI Agent Tool Invocation" ("AI agent tools capable of
  performing write operations may be invoked to exfiltrate data to an adversary."); AML.T0053 "AI Agent
  Tool Invocation". Same remark.
- MCP: annotation `openWorldHint` (a tool "may interact with an open world of external entities" is how
  the earlier research summarised it; the MCP page was not re-opened here, so this wording is NOT
  VERIFIED). It is a self-declared hint about the tool, not a label for a call.

Open items for the owner: (1) which word, if any, replaces `spawn`: `agent` (Gemini CLI) is the only
published kind name found; (2) no neutral published label for "send" was found; the nearest are HTTP
method names (OCSF HTTP Activity) for calls whose method is known, and the ATT&CK / ATLAS exfiltration
names for the threat.
