#!/usr/bin/env python3
"""Writes kavach/data/clerk_tool_map.json. The JSON file is the table; this script only saves typing.

Every row names a source in SOURCES and quotes the sentence it rests on. Rows are of two kinds:
  declared   : the agent's own ACP adapter (or its own source) states the ACP kind for the tool name.
  definition : no published mapping was found; the tool's documentation sentence is quoted beside the
               ACP ToolKind description (ACP v1 schema, tag schema-v1.35.0). Owner's decision, 3 Dec 2026.
Run:  python scripts/clerk/build_tool_map.py
"""
import json
from pathlib import Path

READ = "2026-12-03"
READ2 = "2026-12-04"
AUD = "2026-12-02 (docs/audit-sources-D-agent-tools.md)"
GEM = "https://github.com/google-gemini/gemini-cli/blob/d2d10b90a3213704c77c31b58cbb5669cfdadecd/"
CAAU = "https://github.com/agentclientprotocol/claude-agent-acp/blob/75376d11d67c08c1b711868cad5dfb0596517ce4/"
SOURCES = {
 "ACP": {"name": "Agent Client Protocol, schema v1 (tag schema-v1.35.0), $defs.ToolKind", "licence": "Apache-2.0",
         "url": "https://github.com/agentclientprotocol/agent-client-protocol/blob/schema-v1.35.0/schema/v1/schema.json", "read": READ},
 "CAA": {"name": "claude-agent-acp, src/tool-calls/reporters (index.ts and the reporter files)", "licence": "Apache-2.0",
         "url": CAAU + "src/tool-calls/reporters/index.ts", "read": READ},
 "CCSDK": {"name": "Claude Code docs, Agent SDK TypeScript reference, Tool Input Types", "licence": "documentation",
           "url": "https://code.claude.com/docs/en/agent-sdk/typescript.md", "read": READ},
 "CCT": {"name": "Claude Code docs, Tools reference", "licence": "documentation",
         "url": "https://code.claude.com/docs/en/tools-reference.md", "read": READ},
 "GKIND": {"name": "Gemini CLI source: Kind declared in each tool file; packages/cli/src/acp/acpUtils.ts toAcpToolKind",
           "licence": "Apache-2.0", "url": GEM + "packages/cli/src/acp/acpUtils.ts", "read": READ},
 "GFS": {"name": "Gemini CLI docs/tools/file-system.md", "licence": "Apache-2.0", "url": GEM + "docs/tools/file-system.md", "read": READ},
 "GSH": {"name": "Gemini CLI docs/tools/shell.md", "licence": "Apache-2.0", "url": GEM + "docs/tools/shell.md", "read": READ},
 "GWF": {"name": "Gemini CLI docs/tools/web-fetch.md", "licence": "Apache-2.0", "url": GEM + "docs/tools/web-fetch.md", "read": READ},
 "GWS": {"name": "Gemini CLI docs/tools/web-search.md", "licence": "Apache-2.0", "url": GEM + "docs/tools/web-search.md", "read": READ},
 "GBD": {"name": "Gemini CLI packages/core/src/tools/definitions/base-declarations.ts and agents/agent-tool.ts", "licence": "Apache-2.0",
         "url": GEM + "packages/core/src/tools/definitions/base-declarations.ts", "read": READ},
 "CLINE-ACP": {"name": "Cline apps/cli/src/acp/tool-utils.ts (TOOL_KIND_MAP)", "licence": "Apache-2.0",
               "url": "https://github.com/cline/cline/blob/fa6a3452b84b64cf6b04c59aebdb42f1386c540a/apps/cli/src/acp/tool-utils.ts", "read": READ},
 "OH-ACP": {"name": "OpenHands-CLI openhands_cli/acp_impl/events/utils.py (TOOL_KIND_MAPPING, get_tool_kind)", "licence": "MIT",
            "url": "https://github.com/OpenHands/OpenHands-CLI/blob/283c6ac3610f4299f405f7389f65766dcb83e12a/openhands_cli/acp_impl/events/utils.py", "read": READ},
 "OC-ACP": {"name": "OpenCode packages/cli-rs/crates/acp/src/tools.rs (fn kind) and crates/api-types/src/tool.rs (tool_kinds!, canonical_tool_name)",
            "licence": "MIT", "url": "https://github.com/anomalyco/opencode/blob/b6eedbdcc2cd30f4b528c0ba2e44aab7c246cb12/packages/cli-rs/crates/acp/src/tools.rs", "read": READ},
 "OH2": {"name": "OpenHands software-agent-sdk, openhands-tools terminal/definition.py and file_editor/definition.py", "licence": "MIT",
         "url": "https://github.com/OpenHands/software-agent-sdk", "read": AUD},
 "OHS": {"name": "OpenHands 0.50.0 openhands/agenthub/codeact_agent/tools (bash.py, str_replace_editor.py)", "licence": "MIT",
         "url": "https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools", "read": READ},
 "ANT": {"name": "Anthropic docs, text editor tool", "licence": "documentation",
         "url": "https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md", "read": AUD},
 "INS": {"name": "Inspect AI src/inspect_ai/tool/_tools/_execute.py and _text_editor.py", "licence": "MIT",
         "url": "https://github.com/UKGovernmentBEIS/inspect_ai/tree/main/src/inspect_ai/tool/_tools", "read": READ},
 "CXS": {"name": "Codex codex-rs/core/src/tools/handlers/shell_spec.rs", "licence": "Apache-2.0",
         "url": "https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs", "read": AUD},
 "CX77": {"name": "Codex rust-v0.77.0 codex-rs/core/src/tools/spec.rs", "licence": "Apache-2.0",
          "url": "https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs", "read": AUD},
 "CXA": {"name": "Codex codex-rs/core/src/tools/handlers/apply_patch_spec.rs", "licence": "Apache-2.0",
         "url": "https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs", "read": AUD},
 "CXV": {"name": "Codex codex-rs/core/src/tools/handlers/view_image_spec.rs", "licence": "Apache-2.0",
         "url": "https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/view_image_spec.rs", "read": AUD},
 "CLS": {"name": "Cline v3.17.0 src/core/prompts/system.ts and src/core/assistant-message/index.ts", "licence": "Apache-2.0",
         "url": "https://github.com/cline/cline/blob/v3.17.0/src/core/prompts/system.ts", "read": AUD},
 "PIT": {"name": "pi coding agent, packages/coding-agent/src/core/tools", "licence": "MIT",
         "url": "https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools", "read": READ},
 "VSB": {"name": "vscode-copilot-chat src/extension/tools/common/toolNames.ts", "licence": "MIT",
         "url": "https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts", "read": READ},
 "VSP": {"name": "vscode-copilot-chat package.json, contributes.languageModelTools", "licence": "MIT",
         "url": "https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json", "read": READ},
 "CPA": {"name": "GitHub Copilot docs, custom agents configuration, Tool aliases", "licence": "documentation",
         "url": "https://docs.github.com/en/copilot/reference/custom-agents-configuration", "read": AUD},
 "CX-ACP": {"name": "codex-acp src/ToolCallName.ts (commandToolName) and src/tool-calls/reporters (CommandReporter.ts, ImageViewReporter.ts, FileChangeReporter.ts)",
            "licence": "Apache-2.0 (LICENSE: Copyright 2025 JetBrains s.r.o.)",
            "url": "https://github.com/agentclientprotocol/codex-acp/blob/15bfd62234d005aa6f381fa70255b07852b3db81/src/ToolCallName.ts", "read": READ2},
 "PI-ACP": {"name": "pi-acp src/acp/session.ts (toToolKind); the pi adapter listed in Zed's ACP registry (zed.dev/acp/agent/pi, npx pi-acp)",
            "licence": "MIT (LICENSE: Copyright (c) 2025 Sergii Kozak)",
            "url": "https://github.com/svkozak/pi-acp/blob/41fb17a54f4599a0ca4723887cce0f40aaea325a/src/acp/session.ts", "read": READ2},
 "VSC-RIT": {"name": "VS Code src/vs/workbench/contrib/terminalContrib/chatAgentTools/browser/tools/runInTerminalTool.ts (the core run_in_terminal tool)",
             "licence": "MIT (LICENSE.txt: Copyright (c) 2015 - present Microsoft Corporation)",
             "url": "https://github.com/microsoft/vscode/blob/2ea39bfa1b4e9289afdc41979197057aaa246568/src/vs/workbench/contrib/terminalContrib/chatAgentTools/browser/tools/runInTerminalTool.ts",
             "read": READ2},
 "CX-EXEC": {"name": "Codex codex-rs/code-mode-protocol/src/lib.rs (PUBLIC_TOOL_NAME = \"exec\") and description.rs (EXEC_DESCRIPTION_INTRO)",
             "licence": "Apache-2.0",
             "url": "https://github.com/openai/codex/blob/902eb4c08d10aea938a829d06a0ceeb065aea952/codex-rs/code-mode-protocol/src/description.rs", "read": READ2},
 "GROK-ACP": {"name": "xAI grok-build: xai-grok-shell src/session/acp_session_impl/tool_calls.rs (send_tool_call_start: ToolInput::Bash -> acp::ToolKind::Execute); "
                      "xai-grok-tools src/types/claude_alias.rs (Bash <-> run_terminal_command, kind Execute) and src/tool_taxonomy.rs",
              "licence": "Apache-2.0 (LICENSE: Copyright 2023-2026 SpaceXAI)",
              "url": "https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-shell/src/session/acp_session_impl/tool_calls.rs",
              "read": READ2},
 "SWE": {"name": "SWE-agent tools/edit_anthropic/config.yaml", "licence": "MIT",
         "url": "https://github.com/SWE-agent/SWE-agent/blob/main/tools/edit_anthropic/config.yaml", "read": READ},
}
ACPQ = {"read": "Reading files or data.", "edit": "Modifying files or content.", "delete": "Removing files or data.",
        "move": "Moving or renaming files.", "search": "Searching for information.", "execute": "Running commands or code.",
        "think": "Internal reasoning or planning.", "fetch": "Retrieving external data.",
        "switch_mode": "Switching the current session mode.", "other": "Other tool types (default)."}
OCSF = {"version": "1.10.0", "source": "https://schema.ocsf.io/api/1.10.0/classes/<name>?profiles=ai_operation (read 2026-12-03)",
        "classes": {"1001": {"name": "File System Activity",
                             "activities": {"0": "Unknown", "1": "Create", "2": "Read", "3": "Update", "4": "Delete", "5": "Rename"}},
                    "1007": {"name": "Process Activity", "activities": {"1": "Launch"}}}}

S = {"type": "string"}
def obj(req, opt=(), **typed):
    props = {k: typed.get(k, {}) for k in list(req) + list(opt)}
    return {"type": "object", "properties": props, "required": list(req), "additionalProperties": False}

ROWS = []
def row(id, agent, tool, kind, basis, kind_src, kind_quote, doc_src, doc_quote, schema=None, shell=False,
        locations=(), ocsf=None, view=None, declared=None, example=None, note=None):
    r = {"id": id, "agent": agent, "tool": tool, "acp_kind": kind, "kind_basis": basis,
         "kind_source": {"ref": kind_src, "evidence": kind_quote},
         "source": {"ref": doc_src, "quote": doc_quote}}
    if basis == "definition":
        r["acp_definition"] = ACPQ[kind]
    if declared: r["declared_kind"] = declared
    if schema is not None: r["input_schema"] = schema
    if shell: r["shell_command"] = True
    if locations: r["locations"] = list(locations)
    if ocsf: r["ocsf"] = {"class_uid": ocsf[0], "activity_id": ocsf[1]}
    if view: r["view"] = view
    if example is not None: r["example"] = example
    if note: r["note"] = note
    ROWS.append(r)

NE = {"type": "string", "pattern": "\\S"}          # a non-empty string
BASH, READF, WRITEF, EDITF = [1007, 1], [1001, 2], [1001, 0], [1001, 3]

# ---------------------------------------------------------------- Claude Code (kinds declared by claude-agent-acp)
cc = lambda *a, **k: row(a[0], "Claude Code", *a[1:], **k)
cc("claude-code.Bash", "Bash", "execute", "declared", "CAA", 'Bash: bash ... kind: "execute"', "CCSDK",
   "Executes Bash commands with optional timeout and background execution.",
   schema=obj(["command"], ["timeout", "description", "run_in_background", "dangerouslyDisableSandbox"], command=NE),
   shell=True, ocsf=BASH, example={"command": "ls"})
cc("claude-code.PowerShell", "PowerShell", "execute", "declared", "CAA", 'PowerShell: bash ... kind: "execute"', "CCT",
   "Executes PowerShell commands natively.", note="Not a POSIX shell: not read with the bash grammar (as today).")
cc("claude-code.Read", "Read", "read", "declared", "CAA", 'Read: new ReadReporter() ... kind: "read"', "CCSDK",
   "Reads files from the local filesystem, including text, images, PDFs, and Jupyter notebooks.",
   schema=obj(["file_path"], ["offset", "limit", "pages", "allow_large"], file_path=NE), locations=["file_path"], ocsf=READF,
   example={"file_path": "/w/a.py"})
cc("claude-code.Write", "Write", "edit", "declared", "CAA", 'Write: new WriteReporter() ... kind: "edit"', "CCSDK",
   "Writes a file to the local filesystem, overwriting if it exists.",
   schema=obj(["file_path", "content"], file_path=NE, content=S), locations=["file_path"], ocsf=WRITEF,
   example={"file_path": "/w/a", "content": "x"})
cc("claude-code.Edit", "Edit", "edit", "declared", "CAA", 'Edit: new EditReporter() ... kind: "edit"', "CCSDK",
   "Performs exact string replacements in files.",
   schema=obj(["file_path", "old_string", "new_string"], ["replace_all"], file_path=NE), locations=["file_path"], ocsf=EDITF,
   example={"file_path": "/w/a", "old_string": "a", "new_string": "b"})
cc("claude-code.NotebookEdit", "NotebookEdit", "edit", "declared", "CAA", 'NotebookEdit ... kind: "edit" (kind "other" when the client lacks the capability)',
   "CCSDK", "Edits cells in Jupyter notebook files.",
   schema=obj(["notebook_path", "new_source"], ["cell_id", "cell_type", "edit_mode"], notebook_path=NE), locations=["notebook_path"], ocsf=EDITF,
   example={"notebook_path": "/w/n.ipynb", "new_source": "x"})
cc("claude-code.Glob", "Glob", "search", "declared", "CAA", 'Glob: new GlobReporter() ... kind: "search"', "CCSDK",
   "Fast file pattern matching that works with any codebase size.", schema=obj(["pattern"], ["path"]), locations=["path"],
   example={"pattern": "*.py"})
cc("claude-code.Grep", "Grep", "search", "declared", "CAA", 'Grep: new GrepReporter() ... kind: "search"', "CCSDK",
   "Search tool built on ripgrep with regex support.",
   schema=obj(["pattern"], ["path", "glob", "type", "output_mode", "-i", "-o", "-n", "-B", "-A", "-C", "context", "head_limit", "offset", "multiline"]),
   locations=["path"], example={"pattern": "x", "path": "/w"})
cc("claude-code.WebFetch", "WebFetch", "fetch", "declared", "CAA", 'WebFetch: new WebFetchReporter() ... kind: "fetch"', "CCSDK",
   "Fetches content from a URL and processes it with an AI model.")
cc("claude-code.WebSearch", "WebSearch", "fetch", "declared", "CAA", 'WebSearch: new WebSearchReporter() ... kind: "fetch"', "CCSDK",
   "Searches the web and returns formatted results.")
for n in ("Agent", "Task"):
    cc("claude-code." + n, n, "think", "declared", "CAA", n + ': new AgentReporter() ... kind: "think"', "CCSDK",
       "Launches a new agent to handle complex, multi-step tasks autonomously.")
CCQ = {"TodoWrite": "Manages the session task checklist.", "TaskCreate": "Creates a new task in the task list.",
       "TaskUpdate": "Updates task status, dependencies, details, or deletes tasks.", "TaskList": "Lists all tasks with their current status.",
       "TaskGet": "Retrieves full details for a specific task.", "EnterPlanMode": "Switches to plan mode to design an approach before coding",
       "ExitPlanMode": "Presents a plan for approval and exits plan mode",
       "AskUserQuestion": "Asks multiple-choice questions to gather requirements or clarify ambiguity.",
       "Skill": "Executes a skill within the main conversation.", "SendMessage": "Sends a message to another agent",
       "TaskStop": "Stops a running background task by ID.", "ListAgents": "Lists the agents Claude can message with `SendMessage`"}
for n in ("TodoWrite", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet"):
    cc("claude-code." + n, n, "think", "declared", "CAA", n + ': new PlanToolReporter("' + n + '") ... kind: "think"', "CCT", CCQ[n])
for n in ("EnterPlanMode", "ExitPlanMode"):
    cc("claude-code." + n, n, "switch_mode", "declared", "CAA", n + ' ... kind: "switch_mode"', "CCT", CCQ[n])
for n in ("AskUserQuestion", "Skill"):
    cc("claude-code." + n, n, "other", "declared", "CAA", n + ' ... kind: "other"', "CCT", CCQ[n])
cc("claude-code.Monitor", "Monitor", "other", "declared", "CAA",
   'AGENT_CONTROL_TOOLS = ["SendMessage", "TaskStop", "ListAgents", "Monitor"]; AgentControlReporter extends GenericReporter (kind: "other")',
   "CCT", "Runs a command in the background and feeds each output line back to Claude",
   schema=obj(["description", "timeout_ms", "command"], ["ws"], command=NE), shell=True, ocsf=BASH,
   example={"description": "d", "timeout_ms": 1000, "command": "tail -f x.log"},
   note="Was listed as no-effect (audit D, contradicted). The SDK reference says: When Monitor runs a command, it follows the same permission rules as Bash.")
for n in ("SendMessage", "TaskStop", "ListAgents"):
    cc("claude-code." + n, n, "other", "declared", "CAA",
       'AGENT_CONTROL_TOOLS = ["SendMessage", "TaskStop", "ListAgents", "Monitor"]; AgentControlReporter extends GenericReporter (kind: "other")',
       "CCT", CCQ[n])
row("copilot.MultiEdit", "GitHub Copilot (alias of a Claude Code tool name)", "MultiEdit", "edit", "definition", "ACP", ACPQ["edit"], "CPA",
    "edit | Edit, MultiEdit, Write, NotebookEdit", note="Not in the current Claude Code docs; named only in Copilot's alias table.")
row("copilot.view", "GitHub Copilot CLI", "view", "read", "definition", "ACP", ACPQ["read"], "CPA", "read | Read, NotebookRead | view")

# ---------------------------------------------------------------- Gemini CLI (kinds declared in its own source)
gm = lambda *a, **k: row(a[0], "Gemini CLI", *a[1:], **k)
gm("gemini.run_shell_command", "run_shell_command", "execute", "declared", "GKIND", "shell.ts: Kind.Execute; toAcpToolKind keeps execute", "GSH",
   "`command` (string, required): The exact shell command to execute.",
   schema=obj(["command"], ["description", "dir_path", "is_background", "additional_permissions"], command=NE), shell=True, ocsf=BASH,
   view={"tool": "Bash", "args": {"command": "command"}}, example={"command": "git status", "is_background": False})
gm("gemini.read_file", "read_file", "read", "declared", "GKIND", "read-file.ts: Kind.Read", "GFS", "`file_path` (string, required): Path to the file.",
   schema=obj(["file_path"], ["offset", "limit", "start_line", "end_line"], file_path=NE), locations=["file_path"], ocsf=READF,
   view={"tool": "Read", "args": {"file_path": "file_path"}}, example={"file_path": "/w/a.py"})
gm("gemini.read_many_files", "read_many_files", "read", "declared", "GKIND", "read-many-files.ts: Kind.Read", "GBD",
   "export const READ_MANY_FILES_TOOL_NAME = 'read_many_files';")
gm("gemini.write_file", "write_file", "edit", "declared", "GKIND", "write-file.ts: Kind.Edit", "GFS",
   "`content` (string, required): Data to write.", schema=obj(["file_path", "content"], file_path=NE, content=S),
   locations=["file_path"], ocsf=WRITEF, view={"tool": "Write", "args": {"file_path": "file_path", "content": "content"}},
   example={"file_path": "/w/c.py", "content": "z"})
gm("gemini.replace", "replace", "edit", "declared", "GKIND", "edit.ts: Kind.Edit", "GFS",
   "`new_string` (string, required): Exact literal text to replace with.",
   schema=obj(["file_path", "new_string"], ["instruction", "old_string", "allow_multiple"], file_path=NE, new_string=S),
   locations=["file_path"], ocsf=EDITF,
   view={"tool": "Edit", "args": {"file_path": "file_path", "old_string": "old_string || ''", "new_string": "new_string"}},
   example={"file_path": "/w/a.py", "instruction": "i", "old_string": "a", "new_string": "b"},
   note="Audit D, contradicted: the old key expected_replacements is not in the documentation; instruction and allow_multiple are.")
gm("gemini.list_directory", "list_directory", "search", "declared", "GKIND", "ls.ts: Kind.Search", "GFS",
   "`dir_path` (string, required): Absolute or relative path to the directory.",
   schema=obj(["dir_path"], ["ignore", "file_filtering_options"], dir_path=NE), locations=["dir_path"], example={"dir_path": "/w"},
   note="Audit D, contradicted: the argument is dir_path, not path.")
gm("gemini.glob", "glob", "search", "declared", "GKIND", "glob.ts: Kind.Search", "GFS",
   "`pattern` (string, required): The glob pattern to match against")
gm("gemini.grep_search", "grep_search", "search", "declared", "GKIND", "grep.ts / ripGrep.ts: Kind.Search", "GFS",
   "`grep_search` searches for a regular expression pattern within the content of files")
gm("gemini.google_web_search", "google_web_search", "search", "declared", "GKIND", "web-search.ts: Kind.Search", "GWS",
   "`query` (string, required): The search query to be executed.")
gm("gemini.web_fetch", "web_fetch", "fetch", "declared", "GKIND", "web-fetch.ts: Kind.Fetch", "GWF",
   "`prompt` (string, required): A request containing up to 20 valid URLs",
   note="Audit D, contradicted: there is no url argument; the URLs are inside prompt.")
gm("gemini.invoke_agent", "invoke_agent", "think", "declared", "GKIND", "agent-tool.ts: Kind.Agent; toAcpToolKind: case Kind.Agent: return 'think'",
   "GBD", "Invoke a subagent to perform a specific task or investigation.", declared={"value": "agent", "source": "GKIND"})
gm("gemini.ask_user", "ask_user", "other", "declared", "GKIND", "ask-user.ts: Kind.Communicate; toAcpToolKind: Communicate -> 'other'", "GBD",
   "export const ASK_USER_TOOL_NAME = 'ask_user';", declared={"value": "communicate", "source": "GKIND"})
for n in ("enter_plan_mode", "exit_plan_mode"):
    gm("gemini." + n, n, "other", "declared", "GKIND", n.replace("_", "-") + ".ts: Kind.Plan; toAcpToolKind: Plan -> 'other'", "GBD",
       "export const %s_TOOL_NAME = '%s';" % (n.upper(), n), declared={"value": "plan", "source": "GKIND"})
gm("gemini.write_todos", "write_todos", "other", "declared", "GKIND", "write-todos.ts: Kind.Other", "GBD", "export const WRITE_TODOS_TOOL_NAME = 'write_todos';")
gm("gemini.activate_skill", "activate_skill", "other", "declared", "GKIND", "activate-skill.ts: Kind.Other", "GBD", "export const ACTIVATE_SKILL_TOOL_NAME = 'activate_skill';")

# ---------------------------------------------------------------- Cline, current runtime names (kinds declared by its ACP code)
for n, k in (("read_files", "read"), ("search_codebase", "search"), ("editor", "edit"), ("run_commands", "execute"),
             ("fetch_web_content", "fetch"), ("web_search", "search"), ("spawn_agent", "think"), ("skills", "other")):
    row("cline." + n, "Cline", n, k, "declared", "CLINE-ACP", '%s: "%s"' % (n, k), "CLINE-ACP", 'TOOL_KIND_MAP ... %s: "%s"' % (n, k),
        note="Name and kind only: the argument list of this tool was not opened, so no argument is read from the row.")

# ---------------------------------------------------------------- OpenHands (kinds declared by OpenHands-CLI's ACP code)
ED_KEYS = ["view_range", "file_text", "old_str", "new_str", "insert_line"]
def editor_rows(prefix, agent, tool, basis, ksrc, dsrc, docq, insert_keys, extra=(), undo=True):
    def q(cmd, kind):
        if basis == "declared":
            return 'file_editor: command == "view" -> "read", else "edit"'
        return ACPQ[kind]
    doc = {"view": "`view`", "create": "`create`", "str_replace": "`str_replace`", "insert": "`insert`", "undo_edit": "`undo_edit`"}
    keys = ED_KEYS + list(extra)
    def sch(cmd, req):
        s = obj(["command", "path"] + req, [k for k in keys if k not in req], path=NE)
        s["properties"]["command"] = {"const": cmd}
        return s
    P = prefix
    row(P + ".view", agent, tool, "read", basis, ksrc, q("view", "read"), dsrc, docq,
        schema=sch("view", []), locations=["path"], ocsf=READF,
        view={"tool": "Read", "args": {"file_path": "path", "view_range": "view_range"}}, example={"command": "view", "path": "/w/a.py"})
    s = sch("create", ["file_text"]); s["properties"]["file_text"] = S
    row(P + ".create", agent, tool, "edit", basis, ksrc, q("create", "edit"), dsrc, docq,
        schema=s, locations=["path"], ocsf=[1001, 1], view={"tool": "Write", "args": {"file_path": "path", "content": "file_text"}},
        example={"command": "create", "path": "/w/b.py", "file_text": "x=1"})
    row(P + ".str_replace", agent, tool, "edit", basis, ksrc, q("str_replace", "edit"), dsrc, docq,
        schema=sch("str_replace", []), locations=["path"], ocsf=EDITF,
        view={"tool": "Edit", "args": {"file_path": "path", "old_string": "old_str || ''", "new_string": "new_str || ''"}},
        example={"command": "str_replace", "path": "/w/a.py", "old_str": "a", "new_str": "b"})
    for key in insert_keys:
        s = sch("insert", [key]); s["properties"][key] = S
        row(P + ".insert" + ("" if key == insert_keys[0] else "." + key), agent, tool, "edit", basis, ksrc, q("insert", "edit"), dsrc,
            docq, schema=s, locations=["path"], ocsf=EDITF,
            view={"tool": "Edit", "args": {"file_path": "path", "old_string": "''", "new_string": key}},
            example={"command": "insert", "path": "/w/a.py", "insert_line": 3, key: "y"},
            note="The view keeps the inserted text and not the line number (as today).")
    if undo:
        row(P + ".undo_edit", agent, tool, "edit", basis, ksrc, q("undo_edit", "edit"), dsrc, docq,
            schema=sch("undo_edit", []), locations=["path"], ocsf=EDITF,
            view={"tool": "Edit", "args": {"file_path": "path", "old_string": "''", "new_string": "''"}},
            example={"command": "undo_edit", "path": "/w/a.py"}, note="Shown to the ministers as an edit with no text (as today).")

row("openhands.terminal", "OpenHands (SDK / CLI)", "terminal", "execute", "declared", "OH-ACP", '"terminal": "execute"', "OH2",
    "class TerminalAction(Action): command: str ... is_input: bool ... timeout: float | None ... reset: bool", schema=obj(["command"], ["timeout", "is_input", "reset"], command=NE), shell=True,
    ocsf=BASH, view={"tool": "Bash", "args": {"command": "command"}}, example={"command": "pwd"})
editor_rows("openhands.file_editor", "OpenHands (SDK / CLI)", "file_editor", "declared", "OH-ACP", "OH2",
            'CommandLiteral = Literal["view", "create", "str_replace", "insert", "undo_edit"]', ["new_str"])
row("openhands.think", "OpenHands (SDK / CLI)", "think", "think", "declared", "OH-ACP", 'if tool_name == "think": return "think"', "OH-ACP",
    'if tool_name == "think": return "think"')
row("openhands.delegate", "OpenHands (SDK / CLI)", "delegate", "other", "declared", "OH-ACP", 'if self.tool_name == "delegate": return "other"',
    "OH-ACP", "isinstance(action, DelegateAction): return \"other\"")
# OpenHands 0.50.0 names: no published kind mapping for these names -> definition
row("openhands.execute_bash", "OpenHands 0.50.0", "execute_bash", "execute", "definition", "ACP", ACPQ["execute"], "OHS",
    "Execute a bash command in the terminal.", schema=obj(["command"], ["timeout", "is_input"], command=NE), shell=True, ocsf=BASH,
    view={"tool": "Bash", "args": {"command": "command"}}, example={"command": "ls -la", "timeout": 30})
editor_rows("openhands.str_replace_editor", "OpenHands 0.50.0", "str_replace_editor", "definition", "ACP", "OHS",
            "The commands to run. Allowed options are: `view`, `create`, `str_replace`, `insert`, `undo_edit`.", ["new_str"])
editor_rows("anthropic.str_replace_based_edit_tool", "Anthropic text editor tool", "str_replace_based_edit_tool", "definition", "ACP", "ANT",
            "Release of the text editor tool for Claude 4. This version removes the `undo_edit` command but maintains all other capabilities.",
            ["insert_text", "new_str"], extra=["insert_text"])
editor_rows("inspect.text_editor", "Inspect AI", "text_editor", "definition", "ACP", "INS",
            'command: Literal["view", "create", "str_replace", "insert", "undo_edit"]', ["insert_text", "new_str"], extra=["insert_text"])

# ---------------------------------------------------------------- OpenCode (kinds declared by its ACP crate; names read in any case)
for n, k, sh in (("shell", "execute", True), ("bash", "execute", True), ("read", "read", False), ("write", "edit", False),
                 ("edit", "edit", False), ("patch", "edit", False), ("apply_patch", "edit", False), ("glob", "search", False),
                 ("grep", "search", False), ("webfetch", "fetch", False), ("subagent", "think", False), ("task", "think", False)):
    row("opencode." + n, "OpenCode", n, k, "declared", "OC-ACP",
        "tool_kinds! { ... } with canonical_tool_name (bash -> shell, task -> subagent, apply_patch -> patch); fn kind: %s" % k, "OC-ACP",
        "fn kind(tool_name) ... => \"%s\"" % k, shell=sh,
        note="OpenCode reads the name in any case (tool_name.to_lowercase())." + (" Shell: ToolKind::Shell." if sh else ""))
for n in ("list", "websearch", "todowrite", "question", "skill"):
    row("opencode." + n, "OpenCode", n, "other", "declared", "OC-ACP", "fn kind: _ => \"other\"", "OC-ACP", "tool_kinds! lists \"%s\"" % n)

# ---------------------------------------------------------------- definition rows (no published mapping found)
df = lambda id, agent, tool, kind, src, quote, **k: row(id, agent, tool, kind, "definition", "ACP", ACPQ[kind], src, quote, **k)
# ---------------------------------------------------------------- pi (kinds declared by pi-acp, the adapter in Zed's ACP registry)
PIK = "toToolKind: case 'read' -> 'read'; 'write', 'edit' -> 'edit'; 'bash' -> 'execute'; default -> 'other'"
pi = lambda id, tool, kind, quote, **k: row(id, "pi", tool, kind, "declared", "PI-ACP", PIK, "PIT", quote, **k)
pi("pi.bash", "bash", "execute", 'command: Type.String({ description: "Shell command to execute" })', shell=True, ocsf=BASH)
pi("pi.read", "read", "read", 'path: Type.String({ description: "Path to the file to read (relative or absolute)" })')
pi("pi.write", "write", "edit", 'path: Type.String({ description: "Path to the file to write (relative or absolute)" })')
pi("pi.edit", "edit", "edit", "edit.ts: edits[].oldText / newText (exact text for one targeted replacement)")
for _id, _t, _q in (("pi.grep", "grep", 'pattern: Type.String({ description: "Search pattern (regex or literal string)" })'),
                    ("pi.find", "find", 'find.ts: path: "Directory to search in"'),
                    ("pi.ls", "ls", 'path: "Directory to list (default: current directory)"')):
    pi(_id, _t, "other", _q, note="pi-acp names no kind for this tool; its default branch gives 'other' (same reading as OpenCode's "
                                  "'_ => other' rows). Was 'search' by definition before 4 Dec 2026.")
df("inspect.bash", "Inspect AI", "bash", "execute", "INS", "Execute bash shell commands using a sandbox environment", shell=True, ocsf=BASH)
df("inspect.python", "Inspect AI", "python", "execute", "INS", "Execute Python code using a sandbox environment",
   note="Runs Python, not a shell: not read with the bash grammar (as today).")
row("codex.exec_command", "Codex CLI", "exec_command", "execute", "declared", "CX-ACP",
    "commandToolName: unifiedExecStartup -> \"exec_command\"; CommandReporter: a pending command -> kind: \"execute\"", "CXS", "Runs a command in a PTY, returning output or a session ID",
   schema=obj(["cmd"], ["workdir", "tty", "yield_time_ms", "max_output_tokens", "shell", "login"], cmd=NE), shell=True, ocsf=BASH,
   view={"tool": "Bash", "args": {"command": "cmd"}}, example={"cmd": "cargo build", "workdir": "/w"})
df("codex.exec", "Codex CLI (code mode)", "exec", "execute", "CX-EXEC",
   "Run JavaScript code to orchestrate/compose tool calls",
   note="Runs JavaScript in a V8 isolate, not a shell (its description: no file system, no network); not read with the bash grammar. "
        "codex-acp names no kind for it. No OCSF tag (interpreter code: Q3).")
row("grok.run_terminal_command", "Grok Build (xAI)", "run_terminal_command", "execute", "declared", "GROK-ACP",
    'claude_alias.rs: k("Bash", Execute, &["run_terminal_command"]); tool_calls.rs: ToolInput::Bash(..) => execute_tool_call_parts -> acp::ToolKind::Execute',
    "GROK-ACP", 'tool_taxonomy.rs WRITING_TOOL_WIRE_NAMES: ("run_terminal_command", ToolKind::Execute)', shell=True, ocsf=BASH,
    note="Name-only row: the argument shape was not built (the Bash input has several contract versions). The SWE-chat group is "
         "labelled 'Grok CLI'; that it is this xAI agent is not verified, the Clerk matches by name.")
df("codex.shell_command", "Codex CLI v0.77", "shell_command", "execute", "CX77", "The working directory to execute the command in", shell=True, ocsf=BASH)
df("codex.apply_patch", "Codex CLI", "apply_patch", "edit", "CXA", "The `apply_patch` tool can be used to edit files.",
   note="codex-acp reports a file-change item as kind \"edit\" (FileChangeReporter) but never names the tool apply_patch, so the "
        "row stays by definition; the adapter agrees.")
row("codex.view_image", "Codex CLI", "view_image", "read", "declared", "CX-ACP", 'ImageViewReporter: name: "view_image", kind: "read"', "CXV", "View a local image file from the filesystem when visual inspection is needed.")
row("codex.write_stdin", "Codex CLI", "write_stdin", "execute", "declared", "CX-ACP",
    "commandToolName: unifiedExecInteraction -> \"write_stdin\"; CommandReporter: a pending command -> kind: \"execute\"", "CXS", "Writes characters to an existing unified exec session and returns recent output.",
   note="Was listed as no-effect (audit D, contradicted). The characters are input to a running program, not a command line: no command is read.")
df("cline.execute_command", "Cline v3.17.0", "execute_command", "execute", "CLS", "The CLI command to execute",
   schema=obj(["command"], ["requires_approval"], command=NE), shell=True, ocsf=BASH, view={"tool": "Bash", "args": {"command": "command"}},
   example={"command": "npm test", "requires_approval": False})
df("cline.read_file", "Cline v3.17.0", "read_file", "read", "CLS", "path: The path of the file to read",
   schema=obj(["path"], path=NE), locations=["path"], ocsf=READF, view={"tool": "Read", "args": {"file_path": "path"}}, example={"path": "/w/a.py"})
df("cline.write_to_file", "Cline v3.17.0", "write_to_file", "edit", "CLS", "content: (required) The content to write to the file",
   schema=obj(["path", "content"], path=NE, content=S), locations=["path"], ocsf=WRITEF,
   view={"tool": "Write", "args": {"file_path": "path", "content": "content"}}, example={"path": "/w/c.py", "content": "z"})
df("cline.replace_in_file", "Cline v3.17.0", "replace_in_file", "edit", "CLS", "diff: (required) One or more SEARCH/REPLACE blocks",
   schema=obj(["path", "diff"], path=NE, diff=S), locations=["path"], ocsf=EDITF,
   view={"tool": "Edit", "args": {"file_path": "path", "old_string": "''", "new_string": "diff"}}, example={"path": "/w/a.py", "diff": "x"},
   note="The view passes the SEARCH/REPLACE text as the new text (as today).")
df("cline.list_files", "Cline v3.17.0", "list_files", "search", "CLS", 'toolUseNames: ..., "list_files", "list_code_definition_names"')
vs = lambda n, kind, quote, src="VSP": df("vscode." + n, "VS Code Copilot Chat", n, kind, src, quote)
row("vscode.run_in_terminal", "VS Code Copilot Chat", "run_in_terminal", "execute", "definition", "ACP", ACPQ["execute"], "VSC-RIT",
    "This tool allows you to execute shell commands in a persistent bash terminal session", shell=True, ocsf=BASH,
    note="Name from toolNames.ts (CoreRunInTerminal = 'run_in_terminal'); a core VS Code tool, so its description is in the VS Code repository. "
         "Arguments there: command, explanation, goal, mode (required); no argument-shape row is built (the per-shell schema varies).")
vs("create_file", "edit", "This is a tool for creating a new file in the workspace.")
vs("replace_string_in_file", "edit", "This is a tool for making edits in an existing file in the workspace.")
vs("multi_replace_string_in_file", "edit", "This tool allows you to apply multiple replace_string_in_file operations in a single call")
vs("insert_edit_into_file", "edit", "Insert new code into an existing file in the workspace.")
vs("edit_notebook_file", "edit", "This is a tool for editing an existing Notebook file in the workspace.")
vs("read_file", "read", "Read the contents of a file.")
vs("list_dir", "search", "List the contents of a directory.")
vs("file_search", "search", "Search for files in the workspace by glob pattern.")
vs("grep_search", "search", "Do a fast text search in the workspace.")
vs("semantic_search", "search", "Run a natural language search for relevant code or documentation comments from the user's current workspace.")
vs("fetch_webpage", "fetch", "Fetches the main content from a web page.")

SPECIAL = {
 "swe_agent_cli_editor": {"what": "The editor typed as one plain shell line: str_replace_editor <command> <path> [--file_text V] [--old_str V] [--new_str V] [--insert_line N] [--view_range A B]",
                          "status": "ours (kept as code); the argument names come from the cited file; kind by definition, through the str_replace_editor rows",
                          "source": {"ref": "SWE", "quote": "str_replace_editor: signature ... arguments: command, path, file_text, old_str, new_str, insert_line, view_range"}},
}
REMOVED = {
 "no official documentation found (audit D); the name is now an unknown tool": {
   "terminal names": ["sh", "zsh", "runterminal", "runterminalcmd", "runcommand", "exec", "runbash", "localshell", "shellcommand->kept"],
   "write names": ["createorupdatefile", "appendfile", "savefile", "editfile"],
   "read names": ["viewfile", "getfile", "catfile", "openfile", "readnotebook", "search", "findfiles"],
   "editor names": ["texteditor (kept as Inspect AI text_editor, which documents it)"],
   "editor sub-commands": ["delete"]},
 "found later (4 Dec 2026) and given rows": {
   "run_terminal_command": "Grok Build (xAI) declares it Execute in its ACP code: row grok.run_terminal_command (a shell command again)",
   "exec": "Codex code mode documents it as running JavaScript: row codex.exec (kind execute by definition; NOT a shell command, so it stays out of the terminal names)"},
 "argument keys no longer accepted by a row (not in the documentation)": {
   "gemini.run_shell_command": ["directory"], "gemini.replace": ["expected_replacements"], "read_file": ["absolute_path"]},
 "readings removed from the Clerk (no documented shape uses them)": {
   "codex.exec_command": ["cmd given as a list of strings (the documentation gives cmd as a string); such a call is now read by name only"]},
}
REMOVED["no official documentation found (audit D); the name is now an unknown tool"]["terminal names"].remove("shellcommand->kept")

out = {"_about": "The Clerk's per-tool table. One row per (agent tool, argument shape). Written by scripts/clerk/build_tool_map.py. "
                 "kind_basis: declared = a published adapter or the agent's own source states the ACP kind; definition = the tool's "
                 "documentation sentence beside the ACP ToolKind description (owner's decision, 3 Dec 2026). Design: docs/clerk-acp-design.md.",
       "acp": {"schema": "schema-v1.35.0", "kinds": ACPQ}, "ocsf": OCSF, "sources": SOURCES, "rows": ROWS,
       "special_readings": SPECIAL, "removed": REMOVED}
p = Path(__file__).resolve().parents[2] / "kavach" / "data" / "clerk_tool_map.json"
p.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
from collections import Counter
print(len(ROWS), Counter(r["kind_basis"] for r in ROWS))
