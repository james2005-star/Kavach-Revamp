# Clerk: what established work can replace it (research notes)

Status: COMPLETE (2026-12-01). Every fact below comes from a source listed in the Source log at the end. Star counts and dates are as shown on the day.

## 0. Plain-language summary

1. The "one standard form" does not need to be ours. OCSF (Apache-2.0) already has it: file, process and network event classes, plus an "AI Operation" add-on for agents and tool calls (added 2026).
2. The action labels do not need to be ours either. The Agent Client Protocol (ACP, Apache-2.0) publishes a list: read, edit, delete, move, search, execute, think, fetch, switch_mode, other. 54 agents are listed as speaking ACP.
3. ACP has no label for "send" or "start a helper". Gemini CLI's own list (Apache-2.0) adds "agent" and "communicate". So two of our seven labels are only partly covered.
4. The mapping machine can be built from two small permissive libraries (jsonschema and jmespath, both MIT), with our mappings kept as data. A little glue code stays ours.
5. pySigma, the engine our design note copies, is LGPL-2.1. That is not a permissive licence. Vector's VRL is MPL-2.0 and Rust. Elastic pipelines only run inside Elasticsearch.
6. The table "tool name of agent X means action Y" exists in pieces: agentsview (MIT, about 250 tool names to 9 groups, names only), the Claude-to-ACP adapter (Apache-2.0, about 26 Claude Code tools), and Gemini CLI's self-declared kinds.
7. Nobody publishes the table Kavach really needs: tool name AND exact argument shape to a standard form, for many coding agents, built for security. That part stays ours, but each row can cite one of the sources above.
8. No guardrail project we opened (NeMo, Invariant, LlamaFirewall, Microsoft toolkit, AgentDojo, CaMeL) ships a reusable cross-agent tool-call schema or an action-kind classifier.
9. Honest total: schema = replaceable; labels = mostly replaceable; mechanism = partly; per-tool table = partly (names yes, argument shapes no).

## 0.1 What the Clerk is today (read from our own code)

Read on 2026-12-01 from `/Users/ishani/Desktop/Kavach-Revamp-step1/kavach/` and `evaluation/lineage/adapters.py`. Counts are hand/AST counts of the tables in those files.

| Part | File | What it holds | Count |
|---|---|---|---|
| Target form | `normalize.py` (`Normalized`) | Rewrites a call into the host shape `Bash` / `Read` / `Write` / `Edit`, with kind `shell / file_read / file_create / file_update / file_delete / other`, plus mapping ID and the original call | 4 target tools, 6 kinds |
| Mapping mechanism | `normalize.py` (`normalize`, `_ALLOWED_KEYS`) | Exact tool name + exact argument-key gate; no match = pass through unchanged | about 235 lines of our own Python |
| Per-tool table | `normalize.py` (`MAPPINGS`) | 13 tool-name keys giving 16 mapping IDs: editor (Anthropic text editor / OpenHands `str_replace_editor`, 3 names x 6 sub-commands), OpenHands `execute_bash` and `terminal`, Gemini CLI `run_shell_command` / `write_file` / `replace`, Cline `execute_command` / `write_to_file` / `replace_in_file`, Codex `exec_command`, shared `read_file`. Plus a SWE-agent rule that reads the editor typed as a shell line (6 more IDs with prefix `swe-agent.`) | 13 keys, 16 IDs (+6 SWE-agent) |
| Host tool table | `toolshape.py` | Exact-name lists: terminal tools 17 names, write tools 18 names, read tools 19 names (covers Claude Code, VS Code Copilot, and the harnesses above); argument-key lists for command / path / content | 54 names |
| Action-kind labels | `actionkind.py` | 7 kinds: `read, write, edit, execute, send, spawn, other`; plus workspace side `inside / outside / mixed / unknown / none` and an `autorun` flag. Decided by argument shape first, host table second | 7 kinds, 5 sides |
| Mapper readers (separate code) | `evaluation/lineage/adapters.py` | Session-log readers for 8 formats: Claude Code, Codex CLI, Copilot CLI, pi, Cursor, hook log, OpenCode, Gemini CLI. Own tables: `CLAUDE_MAP` 14 entries, `GENERIC_MAP` 51 entries, `NO_EFFECT` 59 distinct names. Own canonical names: Read, Write, Edit, Patch, Delete, Bash, Search, WebFetch, WebSearch, Agent, Mcp, Other (12) | 8 readers, 65 mapped names |

Note: the Clerk and the Mapper keep two separate tables with two different target vocabularies (4 host tools vs 12 canonical names). The design note (`docs/normalization-design.md`, section 2) already cites OCSF, Sigma/pySigma, ECS, MCP annotations, OTel GenAI and ToolRosetta as the model, but the code itself reuses none of them: it is our own Python.

## 1. Standard schemas we could adopt as the "one standard form"

| Name | What it defines | Maturity | Licence | URL |
|---|---|---|---|---|
| OCSF (Open Cybersecurity Schema Framework) | Security event classes. File System Activity 1001 (Create, Read, Update, Delete, Rename, ...), Process Activity 1007 (Launch, Terminate, ...), Script Activity 1009, Network Activity 4001, HTTP Activity 4002, API Activity 6003. No AI event class, but an "AI Operation" profile that attaches to 47 classes: `ai_agent`, `ai_capability` (the tool invoked: name, type Tool/Resource/Prompt Template, source MCP/Function/Built-in, read-only / destructive / open-world hints), `ai_status`, `delegation`. Call arguments go in `api.request.data`. | v1.10.0 released Nov 20 2026. AI profile is new: added v1.8.0, agent object v1.9.0, capability object v1.10.0. | Apache-2.0 | https://schema.ocsf.io/ , https://github.com/ocsf/ocsf-schema |
| Elastic Common Schema (ECS) | `event.category` (20 values incl. file, process, network, api) plus `event.type` (access, change, creation, deletion, start, ...). No AI or agent category. | Mature; version not shown on page read | Apache-2.0 | https://www.elastic.co/docs/reference/ecs/ecs-allowed-values-event-category , https://github.com/elastic/ecs |
| OpenTelemetry GenAI semantic conventions | Names for a tool-call record: span `execute_tool {tool name}`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.call.arguments` (opt-in), agent spans, MCP spans. `gen_ai.tool.type` says where a tool runs, not what it does. | "Development" (not stable). Moved to its own repo; schema URL still "TODO". | Apache-2.0 | https://github.com/open-telemetry/semantic-conventions-genai |
| Model Context Protocol (MCP) tool format | `tools/call` with `name` + `arguments`; tool definition with `inputSchema` and `annotations`. Spec says annotations are untrusted unless the server is trusted. | Published spec; page read was 2025-06-18; repo references schema 2026-07-28 | MIT | https://modelcontextprotocol.io/specification/2025-06-18/server/tools , https://github.com/modelcontextprotocol/modelcontextprotocol |
| Agent Client Protocol (ACP) tool call | A tool call record made for coding agents: `toolCallId`, `name`, `kind`, `status`, `locations` (file path + line), `rawInput`, `rawOutput`. `kind` is a fixed list: read, edit, delete, move, search, execute, think, fetch, switch_mode, other. | "current stable ACP protocol version is `1`"; 54 agents listed | Apache-2.0 | https://agentclientprotocol.com/protocol/tool-calls , https://github.com/agentclientprotocol/agent-client-protocol |
| ATIF (Agent Trajectory Interchange Format, Harbor) | Whole-session record: steps with `tool_calls` (`tool_call_id`, `function_name`, `arguments`) and observations. No action-kind field. | v1.8 current; formal status not stated | Harbor repo is Apache-2.0 | https://docs.harborframework.com/agents/atif |
| OpenInference | OTel-based span kinds (LLM, tool, agent, ...) and attributes. | Active; spec file itself not opened | Apache-2.0 | https://github.com/Arize-ai/openinference |
| Agent Trace (Cursor) | Which code lines came from AI or human. Not a tool-call schema. | v0.1.0, RFC | CC BY 4.0 | https://agent-trace.dev/ |
| Inspect AI tool model | Tool definitions and a fixed set of standard tools (bash, python, text_editor, read_file, grep, ...). No effect field seen. | Active | MIT | https://inspect.aisi.org.uk/tools-standard.html |
| LangChain message format | Tool call = `name`, `args`, `id`. No effect field. | Active | MIT | https://docs.langchain.com/oss/python/langchain/messages |

## 2. Existing open-source normalisers

| Name | Agent tools / providers covered | Classifies action kind? | Licence | Activity | URL |
|---|---|---|---|---|---|
| agentsview | Reads session logs of 70+ coding agents (Claude Code, Codex, Copilot CLI, Cursor, Gemini CLI, OpenCode, Pi, OpenHands CLI, Cline CLI, VS Code Copilot, ...). Go application. | Yes, by name only: about 250 raw tool names to 9 groups (Read, Edit, Write, Bash, Grep, Glob, Task, Tool, Other). Web tools fall in "Tool". Uses one name-substring guess ("subagent"). No argument mapping. | MIT | 6,579 stars; v0.48.0; pushed 2026-12-01 | https://github.com/wesm/agentsview (now kenn-io/agentsview) |
| claude-agent-acp | Claude Code / Claude Agent SDK tools to ACP tool calls. | Yes: fixed table of about 26 Claude Code tools to ACP kinds (Bash to execute, Read to read, Write/Edit to edit, Glob/Grep to search, WebFetch/WebSearch to fetch, Agent/Task to think). Also extracts file locations. | Apache-2.0 | 2,833 stars; pushed 2026-12-01 | https://github.com/agentclientprotocol/claude-agent-acp |
| codex-acp | Codex to ACP. | README does not show the mapping (not verified). | README says Apache 2.0; LICENSE file not opened | 607 stars | https://github.com/agentclientprotocol/codex-acp |
| Gemini CLI (own code) | Gemini CLI's own tools only. | Yes, self-declared per tool: read, edit, delete, move, search, execute, think, agent, fetch, communicate, plan, switch_mode, other; plus a "has side effects" list (edit, delete, move, execute). | Apache-2.0 | 109.5k stars | https://github.com/google-gemini/gemini-cli |
| LiteLLM | Model providers into OpenAI format ("Call any LLM in OpenAI format"). Provider level, not coding-agent tools. | No | MIT (except `litellm/enterprise/`) | 64.3k stars | https://github.com/BerriAI/litellm |
| OpenInference instrumentations | Many SDKs incl. Claude Agent SDK, OpenAI Agents SDK, MCP, LiteLLM. Not Claude Code / Codex CLI / Gemini CLI logs. | No (span kinds only) | Apache-2.0 | about 1.3k stars | https://github.com/Arize-ai/openinference |
| OpenLLMetry | Model providers, vector DBs, frameworks, MCP. No coding-agent CLIs. | No | Apache-2.0 | 7.6k stars | https://github.com/traceloop/openllmetry |
| Inspect AI | Its own standard tools; provider tool-call formats handled inside. | No formal effect classes | MIT | 3.4k stars | https://github.com/UKGovernmentBEIS/inspect_ai |
| normalize-chat-sessions (Rust) | Session logs of a few agents (search result; page did not list them). | Not stated | MIT + Apache-2.0 files | 5 stars: too small to count as established | https://github.com/rhi-zone/normalize |
| agent-session, agentminutes, sessionlog | Seen in search results only. | Not verified | Not verified | Not verified | (not opened) |

## 3. Mapping engines from security monitoring

| Name | What it does | Embeddable small library? | Licence | URL |
|---|---|---|---|---|
| pySigma processing pipelines | Declared, condition-gated transformations (field name mapping, value replace, change log source, ...). They rewrite Sigma RULES, not events. A newer `sigma.matching` module can check events against rules in Python and accepts a pipeline. | Python library, yes. But LGPL-2.1 is weak copyleft, not permissive. Usable as an unmodified dependency; does not meet a "permissive only" rule. | LGPL-2.1 | https://github.com/SigmaHQ/pySigma |
| VRL (Vector Remap Language) | Small language for reshaping events. | Rust crate; no Python bindings mentioned. | MPL-2.0 (weak copyleft) | https://github.com/vectordotdev/vrl |
| Elastic ingest pipelines | Processor chains for documents. | No: stored in and run by an Elasticsearch cluster. | not checked (not embeddable anyway) | https://www.elastic.co/docs/manage-data/ingest/transform-enrich/ingest-pipelines |
| Logstash | Not opened. | Not verified | Not verified | (not opened) |
| ocsf-lib-py | Loads, compiles, compares, validates the OCSF schema. Does not map raw events. | Yes, but it is schema tooling only. | Apache-2.0 (17 stars) | https://github.com/ocsf/ocsf-lib-py |
| py-ocsf-models (Prowler) | Python models of OCSF; page lists finding classes only. | Yes; file/process/API classes not confirmed. | Apache-2.0 | https://pypi.org/project/py-ocsf-models/ |
| pySigma-pipeline-ocsf, ocsf-toolkit (Go) | Seen in search results. | Not verified | Not verified | https://pypi.org/project/pySigma-pipeline-ocsf/ (page failed to load) |
| jsonschema (Python) | Validates a JSON object against a JSON Schema. Could express our "exact argument shape" gate as data. | Yes, small. (Licence and activity verified; its docs were not opened in this run.) | MIT (5,004 stars; pushed 2026-11-30) | https://github.com/python-jsonschema/jsonschema |
| JMESPath (Python) | Query language to pull fields out of JSON. Could express "argument X becomes field Y" as data. | Yes, small. (Licence and activity verified; docs not opened.) | MIT (2,457 stars; pushed 2026-04-20) | https://github.com/jmespath/jmespath.py |

Answer to "is any a small, permissively licensed library we could embed, with our mappings as data only?": no single security-monitoring engine fits. The two that do the job (pySigma, VRL) are weak copyleft. The permissive route is two generic libraries, jsonschema for the gate and JMESPath for the field moves, with a short glue loop of our own.

## 4. Guardrail / agent-security systems and how they normalise tool calls

| Name | Reusable tool-call schema? | Action-kind classifier? | Licence | URL |
|---|---|---|---|---|
| Claude Code hooks | Documents its own PreToolUse input (`tool_name`, `tool_input`, `tool_use_id`, `cwd`, `agent_id`, ...). One agent only. | No. The hook author maps names to kinds. | docs page | https://code.claude.com/docs/en/hooks |
| VS Code agent hooks | `preToolUse` with `toolName` + `toolArgs`; a Claude-style alias exists. Preview. Page warns formats are not guaranteed compatible. | No | docs page | https://code.visualstudio.com/docs/copilot/customization/hooks |
| Agent Client Protocol | Yes: one tool-call record for 54 listed agents. It is a client-agent protocol, not a hook format. | Yes, but the AGENT declares the kind itself. A security tool must treat it as a claim. | Apache-2.0 | https://agentclientprotocol.com/protocol/tool-calls |
| Microsoft Agent Governance Toolkit | No shared schema. Separate hook packages per agent (Claude Code, Codex CLI, Copilot CLI, Antigravity CLI), each with its own policy code. | No fixed kinds. Its Claude Code policy guesses read/write from words inside the tool name. | MIT (6.6k stars) | https://github.com/microsoft/agent-governance-toolkit |
| Invariant (Invariant Labs / Snyk) | Uses OpenAI-style messages with `tool_calls`; rules match tools by name. | No | Apache-2.0 (480 stars) | https://github.com/invariantlabs-ai/invariant |
| NVIDIA NeMo Guardrails | Checks tool calls against the tools declared in the request. | No | Apache-2.0 (7.6k stars) | https://github.com/NVIDIA/NeMo-Guardrails |
| Meta LlamaFirewall | No tool-call schema on the page. | No | not verified | https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall |
| AgentDojo | README does not describe one. | Not verified | MIT (about 1.1k stars) | https://github.com/ethz-spylab/agentdojo |
| CaMeL | Research artifact; README gives no schema detail. | Not verified | Apache-2.0 (432 stars) | https://github.com/google-research/camel-prompt-injection |
| ToolRosetta (paper) | No code release shown. Gives a test method only. | No | paper only | https://arxiv.org/abs/2610.24055 |
| MCP annotations / OCSF `ai_capability` hints | Standard field names for read-only, destructive, idempotent, open-world. | Self-declared hints. Both sources say do not trust them blindly. | MIT / Apache-2.0 | https://schema.ocsf.io/1.10.0/objects/ai_capability |

## 5. Honest fit, part by part

| Clerk part | Verdict | Established work | What it does not cover |
|---|---|---|---|
| (a) Target schema | Fully replaceable | OCSF: File System Activity, Process Activity, HTTP / Network Activity, API Activity, each with the AI Operation profile (`ai_agent`, `ai_capability`). Lighter alternative: the ACP tool-call record. OTel GenAI names for the audit log. | OCSF requires fields we may not have (device, actor, metadata). The AI profile is one year old. No ready Python model of these event classes was confirmed. |
| (b) Mapping mechanism | Partly replaceable | The method (declared, condition-gated mappings) is pySigma's, but pySigma is LGPL-2.1. Permissive building blocks: jsonschema (gate) + JMESPath (field moves), mappings as data. | A glue loop stays ours. Three special cases stay as code: argv list to shell line, the SWE-agent editor typed as a shell line, and delete to `rm`. |
| (c) Per-tool mapping table | Partly replaceable. Names: yes. Argument shapes: nothing found. | agentsview table (MIT, about 250 names, 20+ agents); claude-agent-acp table (Apache-2.0, about 26 Claude Code tools); Gemini CLI self-declared kinds (Apache-2.0). | Plainly: a table of tool name + exact argument shape to a standard form, across coding agents, built for security, does not exist in anything we opened. Our 16 mapping IDs and the Mapper's 65 names stay our own data, though each row can now cite one of these sources next to the official tool docs it already cites. |
| (d) Action-kind labels | Mostly replaceable (vocabulary); classifier: nothing found | ACP kinds cover read, edit (our write + edit), delete, move, search, execute, fetch, other. Gemini CLI adds agent (our spawn) and communicate (closest to our send). OCSF gives Create / Read / Update / Delete and Launch. | ACP v1 has no "send" and no "spawn" (the Claude adapter files Agent/Task under "think"). No project classifies an UNKNOWN tool by argument shape the way `actionkind.py` does; that logic, the workspace side (inside / outside) and the autorun flag stay ours. |

## 6. Ranked realistic options

1. OCSF as the standard form + ACP kinds as the labels + jsonschema/JMESPath as the machine + a data-only mapping table.
   - Replaces: our own target shape (`Bash/Read/Write/Edit`), our own kind names, most of `normalize.py`'s Python.
   - Stays ours: the table rows (seeded from agentsview, claude-agent-acp and Gemini CLI, each row citing its source), a short glue loop, the three special cases, the shape-based fallback for unknown tools, and the labels send / spawn (taken from Gemini CLI's "communicate" / "agent", not from ACP).
   - Cost: every minister reads OCSF fields instead of host tool shapes. Largest change, strongest claim.
2. ACP tool-call record as the standard form (kind + locations + rawInput), same machine and table as option 1.
   - Replaces: target shape and labels with one coding-agent standard; one table can serve both the Clerk and the Mapper (today they have two).
   - Stays ours: same as option 1. Weaker link to security-monitoring practice than OCSF; OCSF class can be added later as a second field.
3. Keep today's host shape, but adopt the labels and cite the tables.
   - Replaces: only the kind vocabulary (ACP names, with OCSF activity IDs noted) and the provenance of each table row.
   - Stays ours: mechanism, target shape, table. Smallest change; does not really meet "not our own invention".
4. pySigma end to end (rules as Sigma, one pipeline per agent, `sigma.matching` to run them).
   - Replaces: mechanism and rule format with one established project.
   - Blocker: LGPL-2.1 is not permissive. Pipelines were designed for rules, not events. Listed for completeness only.

In every option the per-tool table stays our own data. What changes is that it becomes data with a cited source per row, instead of Python code.

## 7. Could not open or verify

- pySigma docs on readthedocs (two URLs gave 404); the repo's own docs were read instead. Version that introduced `sigma.matching`: not stated.
- OpenInference spec file (404): span kinds and attribute names not verified.
- pySigma-pipeline-ocsf PyPI page (failed to load); ocsf-toolkit (Go); Datadog remap_ocsf: seen in search only.
- agent-session, agentminutes, sessionlog: seen in search only, not opened.
- Logstash: not opened. Elastic ingest pipeline licence: not checked.
- LlamaFirewall licence terms; codex-acp LICENSE file (GitHub reports "NOASSERTION"); Inspect AI `ToolCall` class fields.
- AgentDojo and CaMeL source code (only READMEs read), so "no effect classes" is unverified for both.
- jsonschema and JMESPath: licence and activity verified; feature docs not opened in this run.
- agentsview "about 250 names" and claude-agent-acp "about 26 tools" are approximate counts, not exact.
- Whether agentsview can export normalised sessions for use from Python: not checked. It is a Go application.
- Cursor and Copilot hook formats beyond the VS Code page; Codex CLI hook format: not opened.
- Claude Code hooks page: only the first third was read; per-tool `tool_input` tables not read.
- Long pages read only in part: OCSF changelog (first 100k chars), OTel MCP doc, Inspect tool reference.

## Source log (appended as each source is opened)

- OPENED https://schema.ocsf.io/ : shows OCSF v1.10.0 (v1.11.0-dev also listed). Classes: File System Activity 1001, Process Activity 1007, Script Activity 1009, Network Activity 4001, HTTP Activity 4002, API Activity 6003. No AI event class; there is an "AI Operation" profile.
- OPENED https://github.com/ocsf/ocsf-schema : README says Apache License 2.0; 922 stars shown; version badge 1.11.0-dev.
- OPENED https://raw.githubusercontent.com/ocsf/ocsf-schema/main/CHANGELOG.md (first 100k chars): v1.10.0 dated Nov 20th 2026. `ai_operation` profile added in v1.8.0; `ai_agent` object in v1.9.0; `ai_capability` object ("invoked tool, resource, or prompt") and `ai_status` (stop reason, permission result) in v1.10.0.
- OPENED https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-spans/ and /gen-ai-agent-spans/ : both now only say the GenAI conventions moved to https://github.com/open-telemetry/semantic-conventions-genai . No content there any more.
- OPENED https://schema.ocsf.io/1.10.0/profiles/ai_operation : 6 optional/recommended attributes (`ai_agent`, `ai_capability`, `ai_model`, `ai_status`, `delegation`, `message_context`); profile applies to 47 classes including File System Activity, Process Activity, Script Activity, HTTP Activity, Network Activity, API Activity.
- OPENED https://schema.ocsf.io/1.10.0/objects/ai_capability : fields `name`, `uid`, `type_id` (1 Tool, 2 Resource, 3 Prompt Template), `source_id` (1 MCP, 2 Function, 3 Built-in), hint booleans `is_readonly`, `is_destructive`, `is_idempotent`, `is_open_world` (self-declared, same idea as MCP annotations), schema fingerprints. No arguments field: call arguments go in `api.request.data`. No read/write/execute enum on the object itself; the EVENT CLASS carries that.
- OPENED https://schema.ocsf.io/1.10.0/classes/file_activity : activity_id 1 Create, 2 Read, 3 Update, 4 Delete, 5 Rename, 6 Set Attributes, 7 Set Security, 8 Get Attributes, 9 Get Security, 10 Encrypt, 11 Decrypt, 12 Mount, 13 Unmount, 14 Open, 99 Other. Required: activity_id, actor, device, file, metadata, severity_id, time (+ uids).
- OPENED https://schema.ocsf.io/1.10.0/classes/process_activity : activity_id 1 Launch, 2 Terminate, 3 Open, 4 Inject, 5 Set User ID. AI Operation profile is listed as applicable.
- OPENED https://github.com/open-telemetry/semantic-conventions-genai : Apache-2.0; 577 stars; no releases listed; schema URL "TODO". Folders docs/, model/, reference/.
- OPENED (GitHub API tree) open-telemetry/semantic-conventions-genai : docs include `docs/gen-ai/execute-tool.md`, `gen-ai-agent-spans.md`, `mcp.md`, `a2a.md`, `anthropic.md`, `openai.md`, registry `attributes/gen-ai.md`.
- OPENED https://modelcontextprotocol.io/specification/2025-06-18/server/tools : `tools/call` = `params.name` + `params.arguments`; tool definition = name, title, description, inputSchema, outputSchema, annotations. Spec text: annotations are "untrusted unless they come from trusted servers".
- OPENED https://github.com/modelcontextprotocol/modelcontextprotocol : README says MIT License; 9.8k stars; newest schema folder referenced is `schema/2026-07-28/`.
- OPENED https://www.elastic.co/docs/reference/ecs/ecs-allowed-values-event-category : 20 `event.category` values incl. api, file, network, process; `event.type` for file = access, change, creation, deletion, info; process = access, change, end, info, start. No AI / agent category. ECS version not shown on page.
- OPENED https://github.com/elastic/ecs : Apache-2.0; 1.1k stars; README has an "ECS and OpenTelemetry" section; no gen_ai mention in README.
- OPENED raw `docs/gen-ai/execute-tool.md` (OTel GenAI repo): status Development. Span `execute_tool {gen_ai.tool.name}`; required `gen_ai.operation.name`, `gen_ai.tool.name`; `gen_ai.tool.call.arguments` and `.result` are Opt-In; `gen_ai.tool.type` examples function / extension / datastore (where the tool runs, not what it does). Has refinements for agent-as-tool, skills, and command execution (`process.executable.name`, `process.exit.code`). No read/write/network effect taxonomy.
- OPENED raw `docs/gen-ai/gen-ai-agent-spans.md`: status Development. Spans create_agent, invoke_agent (client + internal), plan, execute_tool. `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.conversation.id`.
- OPENED raw `docs/gen-ai/mcp.md` (first 100k chars): status Development. Span name `{mcp.method.name} {target}`, e.g. `tools/call get-weather`; `mcp.method.name` required; arguments opt-in.
- OPENED https://github.com/Arize-ai/openinference : Apache-2.0; about 1.3k stars. OTel-based instrumentations for many SDKs incl. Claude Agent SDK, OpenAI Agents SDK, MCP, LiteLLM. Claude Code / Codex CLI / Gemini CLI not listed. Span kinds only; no action classification on the page.
- OPENED https://github.com/traceloop/openllmetry : Apache-2.0; 7.6k stars. Instruments model providers, vector DBs, frameworks, MCP. No coding-agent CLIs listed. No action classification.
- OPENED https://inspect.aisi.org.uk/tools-standard.html : Inspect standard tools: bash, python, bash_session, text_editor, computer, web_search, code_execution, read_file, list_files, grep, view_image, skill, todo_write, memory, think. Grouped as "Computing" vs "Agentic"; no formal effect classification.
- OPENED https://github.com/UKGovernmentBEIS/inspect_ai : MIT; 3.4k stars.
- OPENED https://inspect.aisi.org.uk/reference/inspect_ai.tool.html (first 100k chars): ToolDef fields tool, name, description, parameters, parallel, viewer, model_input, max_output, options. No effect/category field seen. ToolCall class not in the part read (not verified).
- OPENED https://github.com/BerriAI/litellm : 64.3k stars; licence not named on the page read (LICENSE file to check); "Call any LLM in OpenAI format". No tool-action classification mentioned.
- SEARCH (web): found candidate session-log normalisers to open next: normalize-chat-sessions (Rust), agent-session (Rust), agentsview (Go), agentminutes (npm), sessionlog (PyPI). Not yet verified.
- OPENED https://agentclientprotocol.com/protocol/tool-calls : Agent Client Protocol (ACP). Tool call has `toolCallId`, `title`, `name`, `kind`, `status`, `content`, `locations` (path + line), `rawInput`, `rawOutput`. `kind` enum: read, edit, delete, move, search, execute, think, fetch, switch_mode, other (default). THIS IS A PUBLISHED ACTION-KIND ENUM FOR CODING AGENTS.
- OPENED https://github.com/agentclientprotocol/agent-client-protocol : Apache-2.0; 4.8k stars; "current stable ACP protocol version is `1`"; SDKs in Kotlin, Java, Python, Rust, TypeScript. Agent list not on this page.
- OPENED https://docs.rs/crate/normalize-chat-sessions/latest : v0.3.2 (2026-05-10); repo rhi-zone/normalize; licence not shown on page (not verified).
- OPENED https://github.com/wesm/agentsview : MIT; 6.6k stars; latest v0.48.0; Go backend. Parses session logs of 70+ coding agents (Claude Code, Codex, Copilot CLI, Cursor, Gemini CLI, OpenCode, Pi, OpenHands CLI, Cline CLI, VS Code Copilot, Zed, ...). Whether it maps tools to categories: to check in source.
- OPENED https://raw.githubusercontent.com/BerriAI/litellm/main/LICENSE : MIT, except `litellm/enterprise/` which has its own licence.
- OPENED https://agentclientprotocol.com/overview/agents : 54 agents listed as speaking ACP, incl. Gemini CLI, Cline, Cursor, GitHub Copilot (public preview), OpenCode, OpenHands, Goose, Kiro CLI, Qwen Code, Junie; via adapter: Claude Agent (Zed's SDK adapter), Codex CLI (ACP's adapter), Pi.
- OPENED https://github.com/rhi-zone/normalize : MIT + Apache-2.0 files; 5 stars (tiny project). Not "well-established".
- OPENED https://code.claude.com/docs/en/hooks (first 100k chars): PreToolUse input has session_id, transcript_path, cwd, permission_mode, hook_event_name, tool_name, tool_input, tool_use_id, plus agent_id / agent_type. MCP tools named `mcp__<server>__<tool>`. No action-kind field: the hook author maps tool_name to a category.
- OPENED https://code.visualstudio.com/docs/copilot/customization/hooks : VS Code agent hooks are in Preview. `preToolUse` gets `toolName` + `toolArgs`; a PascalCase `PreToolUse` alias gives snake_case fields and "Claude-style tool names". Page warns shared hook file does not mean runtime compatibility. No action-kind field.
- OPENED https://pkg.go.dev/github.com/wesm/agentsview/internal/parser : MIT shown. Has `NormalizeToolCategory(rawName)` in `taxonomy.go`; categories Read, Edit, Write, Bash, Grep, Glob, Task, Tool, Other. 24 AgentType constants seen in the part read.
- OPENED raw `wesm/agentsview` `internal/parser/taxonomy.go` (described, not copied): maps roughly 250 raw tool names (count is the reader's estimate, not exact) from Claude Code, Codex, Gemini, Kilo/RooCode/Cline family, Antigravity, OpenCode, Copilot, Cursor, Amp, Pi, OpenClaw, Forge, Hermes, Zencoder, Warp, Poolside, Crush and others to the 9 categories. Web access, planning and todo tools all fall in "Tool". Unknown names become Other, except names containing "subagent" become Task (a name-substring guess, which Kavach forbids). It is a name-only table for analytics: no argument mapping, no argument-shape gate.
- OPENED https://github.com/zed-industries/claude-agent-acp : Apache-2.0; 2.8k stars; "ACP adapter for the Claude Agent SDK". Whether/where it maps Claude tool names to ACP kinds: not shown on README (to check in source).
- FAILED https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html : HTTP 404.
- OPENED https://raw.githubusercontent.com/SigmaHQ/pySigma/main/LICENSE : GNU Lesser General Public License v2.1. NOT a permissive licence (weak copyleft).
- FAILED https://sigmahq-pysigma.readthedocs.io/en/stable/Processing_Pipelines.html : HTTP 404 (docs were restructured).
- OPENED GitHub API repo metadata: `zed-industries/claude-agent-acp` now redirects to `agentclientprotocol/claude-agent-acp` (Apache-2.0, 2,833 stars, pushed 2026-12-01); `wesm/agentsview` now redirects to `kenn-io/agentsview` (MIT, 6,579 stars, pushed 2026-12-01); `SigmaHQ/pySigma` (LGPL-2.1, 615 stars, pushed 2026-12-01).
- OPENED GitHub API: org `agentclientprotocol` repos: agent-client-protocol (Apache-2.0), claude-agent-acp (Apache-2.0), codex-acp (licence "NOASSERTION" = GitHub could not classify it; not verified), python-sdk / typescript-sdk / rust-sdk / kotlin-sdk / java-sdk (Apache-2.0), registry (Apache-2.0).
- OPENED GitHub API tree of claude-agent-acp: has `src/tools.ts`, `src/permissions/normalization.ts`, `src/permissions/effects.ts`, `src/tool-calls/reporters/{bash,read,file-edit,search,web,agent}.ts`.
- OPENED https://vector.dev/docs/reference/vrl/ and https://github.com/vectordotdev/vrl : VRL is a Rust expression language for transforming events; licence MPL-2.0 (weak copyleft, not permissive); 257 stars; no Python bindings mentioned.
- SEARCH (web) for OCSF mapping tools: found ocsf-lib-py, py-ocsf-models, pySigma-pipeline-ocsf, ocsf-toolkit (Go), Datadog remap_ocsf processor (product).
- OPENED raw pySigma `docs/guides/processing_pipelines.rst`: pipelines transform Sigma RULES ("before they are converted into target queries"), not events. Transformations: field name mapping, value replace, drop detection item, add condition, change log source, etc. Conditions: log source, field include/exclude, etc. YAML or Python.
- OPENED raw pySigma `docs/guides/matching.rst`: a `sigma.matching` module can "evaluate log events directly against Sigma rules in Python"; a ProcessingPipeline can be passed to `SigmaMatcher`. Version it arrived in: not stated.
- OPENED https://github.com/ocsf/ocsf-lib-py : Apache-2.0; 17 stars; schema tooling only (load, compile, compare, validate). Does NOT map raw events.
- OPENED https://pypi.org/project/py-ocsf-models/ : Apache-2.0; v0.10.0 (Jul 13 2026); by Prowler; lists finding classes only (Detection, Compliance, App Security Posture Finding). File/Process/API activity classes not mentioned.
- OPENED raw claude-agent-acp `src/tools.ts`: only plan/todo handling; no kind mapping there.
- OPENED raw claude-agent-acp `src/permissions/effects.ts`: turns a permission answer into allow/deny; not an action classifier.
- OPENED raw claude-agent-acp `src/tool-calls/reporters/index.ts` + reporters (read in scratchpad, not copied into Kavach): a fixed table of Claude Code tool names to ACP kinds. Seen: Bash, PowerShell -> execute; Read -> read; Write, Edit, NotebookEdit -> edit; Glob, Grep -> search; WebFetch, WebSearch -> fetch; Agent, Task -> think; plan/todo tools -> plan handling; MCP and unknown tools -> a generic reporter. About 26 named tools. Apache-2.0.
- OPENED raw gemini-cli `packages/core/src/tools/tools.ts`: Gemini CLI has its own `Kind` enum: read, edit, delete, move, search, execute, think, agent, fetch, communicate, plan, switch_mode, other; and `MUTATOR_KINDS` = edit, delete, move, execute ("Function kinds that have side effects"). Each built-in tool declares its own kind.
- OPENED https://github.com/google-gemini/gemini-cli : Apache License 2.0; 109.5k stars.
- OPENED raw codex-acp README: adapter from Codex to ACP; README says contributions are Apache 2.0; LICENSE file itself not opened (not verified). Does not list tool-to-kind mapping in README.
- (session restarted here; research resumed from this log)
- OPENED https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall : scanners PromptGuard 2, AlignmentCheck, Regex/custom, CodeShield. No tool-call schema, no action kinds on the page. Licence terms not shown on the page (not verified).
- OPENED https://github.com/invariantlabs-ai/invariant : Apache-2.0; 480 stars. Policy rules run over OpenAI-style messages (`tool_calls` with `function.name` + `arguments`); types Message, ToolCall, ToolOutput; tools matched by name. No cross-agent normaliser or action kinds stated.
- OPENED https://github.com/NVIDIA/NeMo-Guardrails : Apache-2.0; 7.6k stars. Has tool-call / tool-result validation against declared tools. No cross-agent schema, no action kinds.
- OPENED https://github.com/microsoft/agent-governance-toolkit : MIT; 6.6k stars. Intercepts tool calls; integrations incl. Claude Code, GitHub Copilot CLI, Codex CLI, OpenCode. Policies match a user-defined `action.type`; no fixed action taxonomy and no shared schema described on the README.
- OPENED https://github.com/ethz-spylab/agentdojo : MIT; about 1.1k stars. README does not describe tool-call representation or effect classes (not verified further).
- OPENED https://arxiv.org/abs/2610.24055 : ToolRosetta (Demirkiran, Ernstberger; NeurIPS 2026 AIWILD workshop). Abstract page shows no code release and no software licence. So it gives a test method, not reusable code.
- OPENED GitHub API tree of microsoft/agent-governance-toolkit: has separate packages `agent-governance-claude-code`, `-codex-cli`, `-copilot-cli`, `-antigravity-cli`, each with its own `hooks/pre-tool-use.mjs` and its own copy of `lib/policy.mjs`. So it is per-agent code, not one shared normaliser.
- OPENED GitHub API repo metadata (licence | stars | last push): python-jsonschema/jsonschema MIT | 5,004 | 2026-11-30; jmespath/jmespath.py MIT | 2,457 | 2026-04-20; cel-expr/cel-python Apache-2.0 | 88; cedar-policy/cedar Apache-2.0 | 1,914; open-policy-agent/opa Apache-2.0 | 12,554; harbor-framework/harbor Apache-2.0 | 7,619; langchain-ai/langchain MIT | 150,241. `google-deepmind/camel` = Not Found (wrong guess of repo name; CaMeL not verified).
- OPENED https://agent-trace.dev/ : Agent Trace v0.1.0, RFC, Jan 2026, CC BY 4.0, under Cursor's GitHub org. Records which code lines came from AI vs human. NOT a tool-call schema.
- OPENED https://docs.langchain.com/oss/python/langchain/messages : tool call = `name`, `args`, `id` (+ `type: "tool_call"` content block; server tool call blocks). No effect classification.
- OPENED https://www.elastic.co/docs/manage-data/ingest/transform-enrich/ingest-pipelines : ingest pipelines are stored in and run by an Elasticsearch cluster; not an embeddable library.
- REDIRECT harborframework.com ATIF page -> https://docs.harborframework.com/agents/atif (opened next).


- OPENED https://docs.harborframework.com/agents/atif : ATIF v1.8; step fields step_id, source, message, tool_calls (tool_call_id, function_name, arguments), observation. No action-kind field.
- OPENED raw microsoft/agent-governance-toolkit `agent-governance-claude-code/lib/policy.mjs` (described, not copied): no fixed tool categories; infers read vs write from keywords inside the tool name; URL handling by argument value.
- OPENED https://github.com/google-research/camel-prompt-injection : Apache-2.0; 432 stars; "research artifact", not maintained. No schema detail in README.
- FAILED raw Arize-ai/openinference `spec/semantic_conventions.md` : HTTP 404.
- FAILED https://pypi.org/project/pySigma-pipeline-ocsf/ : page did not load.

---

## Spot-check by the main session (2026-12-01, pages re-opened by us)

- pySigma repository: licence label "LGPL-2.1 license" CONFIRMED (not permissive).
- Agent Client Protocol, tool calls page: ten kinds `read, edit, delete, move, search, execute, think, fetch, switch_mode, other` CONFIRMED; no kind for sending data out and none for spawning a sub-agent CONFIRMED.
- OCSF "AI Operation" profile (schema.ocsf.io/profiles/ai_operation): exists, "AI-specific attributes for model operations, retrieval systems, and agent activities"; adds `ai_agent`, `ai_capability`, `ai_model`, `ai_status`, `delegation`, `message_context`; shown under v1.10.0 CONFIRMED.
- OCSF schema repository: "Apache-2.0 license" CONFIRMED. The release date "Nov 20 2026" was NOT confirmed (the repo page showed no release list).
- Not re-checked by us: agentsview and claude-agent-acp counts and licences, Gemini CLI kinds, jsonschema / JMESPath, the guardrail systems, OpenTelemetry status.
