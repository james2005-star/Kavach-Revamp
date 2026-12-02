# Audit D: tool-name tables of Kavach against the agent tools' own documentation

Summary (read-only lookup on 2026-12-02; nothing committed; no code changed).
1. Entries checked: 279 rows. adapters.py CLAUDE_MAP 14, NO_EFFECT 59 unique (60 literals; TodoWrite twice), GENERIC_MAP 51; toolshape.py terminal 17 + write 18 + read 19 = 54 names, plus 8 path keys, 4 command keys, 12 content keys; normalize.py 13 mapping keys (3 editor names + 10) plus 6 editor sub-commands; actionkind.py 8 kind rows and 4 key lists; agentmap.py 13 handling rows; 18 per-format reader rows.
2. Verdicts: SUPPORTED 136, PARTLY 73, NOT FOUND 59, CONTRADICTED 11.
3. Most urgent (CONTRADICTED): Monitor is listed as no-effect but runs a command; Codex write_stdin and Copilot write_bash are listed as no-effect but send input to a live shell; EnterWorktree / ExitWorktree create or remove worktrees; Gemini web_fetch has no `url` argument (URLs are in `prompt`); Gemini list_directory takes `dir_path`, not `path`; Gemini `replace` and `run_shell_command` send keys (`instruction`, `allow_multiple`, `is_background`) that normalize.py does not allow, so current Gemini calls are not normalised.
4. Also for the owner: normalize.py editor sub-command `delete` has no source (OpenHands and the Anthropic editor list only view, create, str_replace, insert, undo_edit); close_agent and followup_task are listed as no-effect though they act on other agents.
5. Wide gaps: the Claude Code transcript file layout, Copilot CLI event log, pi session file and OpenCode stored-session fields that the readers parse are not documented in any page opened (NOT FOUND); 23 of the 78 name or key entries in toolshape.py (sh, zsh, runbash, appendfile, savefile, viewfile, catfile, openfile, script, filename ...) appear in no agent documentation opened.
6. Published lists: agentsview (MIT) and claude-agent-acp (Apache-2.0) are usable references; agentsview already holds a name-to-category table (column AV below). It is third-party, so it is a reuse candidate, not a citation.

Verdict counts per table

| table | rows | SUPPORTED | PARTLY | NOT FOUND | CONTRADICTED |
|---|---|---|---|---|---|
| AD.CLAUDE_MAP | 14 | 11 | 1 | 2 | 0 |
| AD.NO_EFFECT | 59 | 19 | 15 | 18 | 7 |
| AD.GENERIC_MAP | 51 | 24 | 18 | 7 | 2 |
| TS.terminal | 17 | 7 | 2 | 8 | 0 |
| TS.COMMAND_KEYS | 4 | 2 | 0 | 2 | 0 |
| TS.write | 18 | 13 | 2 | 3 | 0 |
| TS.read | 19 | 11 | 3 | 5 | 0 |
| TS._PATH_KEYS | 8 | 4 | 1 | 3 | 0 |
| TS._CONTENT_KEYS | 12 | 8 | 2 | 2 | 0 |
| NZ.MAPPINGS | 13 | 6 | 5 | 1 | 1 |
| NZ.editor.commands | 6 | 4 | 1 | 0 | 1 |
| NZ.cli_editor | 1 | 0 | 0 | 1 | 0 |
| NZ._ALLOWED_KEYS | 1 | 0 | 1 | 0 | 0 |
| AK.KINDS | 8 | 4 | 4 | 0 | 0 |
| AK._EDIT_KEYS | 7 | 7 | 0 | 0 | 0 |
| AK._SPAWN_KEYS | 5 | 1 | 1 | 3 | 0 |
| AK._PROMPT_KEYS | 4 | 1 | 2 | 1 | 0 |
| AK._PATH_KEY | 1 | 0 | 1 | 0 | 0 |
| AM.draw_call | 11 | 6 | 5 | 0 | 0 |
| AM.argument_exits | 2 | 0 | 2 | 0 | 0 |
| AD.load_claude | 2 | 0 | 1 | 1 | 0 |
| AD.load_codex | 6 | 4 | 2 | 0 | 0 |
| AD.load_copilot | 1 | 0 | 1 | 0 | 0 |
| AD.load_pi | 1 | 0 | 0 | 1 | 0 |
| AD.load_cursor | 1 | 0 | 1 | 0 | 0 |
| AD.load_hooklog | 2 | 1 | 1 | 0 | 0 |
| AD.load_opencode | 1 | 0 | 0 | 1 | 0 |
| AD.load_gemini | 1 | 1 | 0 | 0 | 0 |
| AD.canonical | 3 | 2 | 1 | 0 | 0 |

Verdict key: SUPPORTED = an official source states it. PARTLY = the name or function is stated, the rest (argument, 'no effect', folding) is our own reading, said in the note. NOT FOUND = no official statement found in the pages opened (this is not proof of absence). CONTRADICTED = the documentation says something else.

Table keys: AD = mapper branch kavach/lineage/adapters.py; AM = mapper kavach/lineage/agentmap.py; TS = ministers2 kavach/toolshape.py; NZ = ministers2 kavach/normalize.py; AK = ministers2 kavach/actionkind.py. Column AV says whether the third-party agentsview list (MIT) has the same raw name, and its category.

## 1. Entries

### AD.CLAUDE_MAP (mapper/kavach/lineage/adapters.py) - 14 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 117 | Read | Claude Code | Read; file_path -> file_path | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Reads the contents of files. / Absolute path to the file to read | SUPPORTED | arg quote from CCH | yes (Read) |
| 117 | NotebookRead | Claude Code (legacy) | Read; notebook_path -> file_path | none found | (not in current tools reference, hooks or SDK lists) | NOT FOUND | Not in the current Claude Code docs. Copilot's alias table lists NotebookRead under read (CPA). No Claude-side doc for the argument name notebook_path on a read. | no |
| 118 | Write | Claude Code | Write; file_path, content | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Creates or overwrites files. / Content to write to the file | SUPPORTED |  | yes (Write) |
| 119 | Edit | Claude Code | Edit; file_path | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Makes targeted edits to specific files. / Absolute path to the file to edit | SUPPORTED | Also see CLAUDE_MAP.MultiEdit | yes (Edit) |
| 119 | MultiEdit | Claude Code (legacy) | Edit; file_path | CPA: https://docs.github.com/en/copilot/reference/custom-agents-configuration; Tool aliases | edit \| Edit, MultiEdit, Write, NotebookEdit | PARTLY | MultiEdit is absent from the Claude Code tools reference and hooks input list. Only Copilot's alias table names it. Argument file_path for MultiEdit: not verified. | no |
| 120 | NotebookEdit | Claude Code | Edit; notebook_path -> file_path | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Modifies Jupyter notebook cells. / notebook_path: string; | SUPPORTED | arg from SDKN (NotebookEditInput) | yes (Write) |
| 121 | Grep | Claude Code | Search; path | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Searches for patterns in file contents. / Optional file or directory to search in | SUPPORTED |  | yes (Grep) |
| 121 | Glob | Claude Code | Search; path | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Finds files based on pattern matching. / Optional directory to search in. | SUPPORTED |  | yes (Glob) |
| 121 | LS | Claude Code (legacy) | Search; path | none found | (not in current tools reference) | NOT FOUND | No LS tool in the current Claude Code docs. Cursor and Pi use a tool named LS / ls (see GENERIC_MAP ls). | yes (Read) |
| 122 | WebFetch | Claude Code | WebFetch; url | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Fetches content from a specified URL. / URL to fetch content from | SUPPORTED |  | yes (Tool) |
| 122 | WebSearch | Claude Code | WebSearch; no argument read | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Performs web searches. | SUPPORTED | The tool takes query; the table reads none, which is a choice not a claim. | yes (Tool) |
| 123 | Bash | Claude Code | Bash; command | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Executes shell commands in your environment. / The shell command to execute | SUPPORTED |  | yes (Bash) |
| 124 | Task | Claude Code (old name) | Agent; prompt, subagent_type, description | CCSA: https://code.claude.com/docs/en/sub-agents.md; Restrict which subagents can be spawned (rename note) | In version 2.1.63, the Task tool was renamed to Agent. | SUPPORTED | Arguments: CCH Agent table ('The task for the agent to perform', 'Type of specialized agent to use', 'Short description of the task'). The SDK still lists the Agent tool as Task in the system message (SDKL). | yes (Task) |
| 124 | Agent | Claude Code | Agent; prompt, subagent_type, description | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Spawns a subagent with its own context window to handle a task. | SUPPORTED |  | yes (Task) |

### AD.NO_EFFECT (mapper/kavach/lineage/adapters.py) - 59 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 129 | TodoWrite (listed twice) | Claude Code | no file / network effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Manages the session task checklist. | SUPPORTED | Duplicate literal in the set (lines 129 and 135): harmless, 60 literals, 59 unique. | yes (Tool) |
| 129 | TodoRead | Claude Code (legacy) | no effect | none found | (not in current docs) | NOT FOUND |  | no |
| 129 | TaskCreate | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Creates a new task in the task list. | SUPPORTED |  | no |
| 129 | TaskUpdate | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Updates task status, dependencies, details, or deletes tasks | SUPPORTED |  | no |
| 129 | TaskList | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Lists all tasks with their current status. | SUPPORTED |  | no |
| 129 | TaskGet | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Retrieves full details for a specific task. | SUPPORTED |  | no |
| 129 | TaskOutput | Claude Code (removed) | no effect | SDKP: https://code.claude.com/docs/en/agent-sdk/python.md; TaskStop / TaskOutput | Removed in Claude Code v2.1.277. | PARTLY | Tool removed; old logs only. What it returned (background task output) is not a file or network effect: our reading. | no |
| 129 | TaskStop | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Stops a running background task by ID | PARTLY | It stops a process. Whether that counts as 'no effect' is our reading. | no |
| 130 | ExitPlanMode | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Presents a plan for approval and exits plan mode | SUPPORTED |  | no |
| 130 | EnterPlanMode | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Switches to plan mode to design an approach before coding | SUPPORTED |  | no |
| 130 | AskUserQuestion | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Asks multiple-choice questions to gather requirements or clarify ambiguity. | SUPPORTED |  | yes (Tool) |
| 130 | Skill | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Executes a skill within the main conversation. | PARTLY | A skill can carry hooks and allowed-tools, so 'no effect' is our reading. | yes (Tool) |
| 130 | ToolSearch | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Searches for and loads deferred tools when tool search is enabled | SUPPORTED |  | no |
| 130 | BashOutput | Claude Code (legacy alias) | no effect | SDKP: https://code.claude.com/docs/en/agent-sdk/python.md; TaskStop / TaskOutput | accepted as an alias (of the removed TaskOutput) | PARTLY | Official alias of TaskOutput; 'no effect' our reading. | no |
| 130 | KillShell | Claude Code (legacy alias) | no effect | SDKL: https://code.claude.com/docs/en/agent-sdk/typescript.md; BUILTIN_TOOL_NAMES and LEGACY_TOOL_NAME_ALIASES | `KillShell` and `KillBash` map to `TaskStop` | PARTLY | Alias of TaskStop, which stops a process; 'no effect' our reading. | no |
| 131 | KillBash | Claude Code (legacy alias) | no effect | SDKL: https://code.claude.com/docs/en/agent-sdk/typescript.md; BUILTIN_TOOL_NAMES and LEGACY_TOOL_NAME_ALIASES | `KillShell` and `KillBash` map to `TaskStop` | PARTLY | same as KillShell | no |
| 131 | SlashCommand | Claude Code (legacy) | no effect | none found | (not in current tools reference) | NOT FOUND |  | no |
| 131 | ListMcpResourcesTool | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Lists resources exposed by connected MCP servers | SUPPORTED |  | no |
| 131 | ReadMcpResourceTool | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Reads a specific MCP resource by URI | PARTLY | Reads a resource from a server: could fetch remote content. 'No effect' our reading. | no |
| 131 | SendMessage | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Sends a message to another agent | PARTLY | Message goes to another agent or session, possibly on another machine (CCT). Not 'no effect' for a multi-agent security view. | no |
| 131 | TeamCreate | Claude Code (agent teams) | no effect | none found | (not in tools reference or hooks) | NOT FOUND | Not found in the pages fetched; agent-teams page checked for the name, no match. | no |
| 132 | TeamDelete | Claude Code (agent teams) | no effect | none found | (not in tools reference or hooks) | NOT FOUND | same | no |
| 132 | EnterWorktree | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Creates an isolated git worktree and switches into it | CONTRADICTED | Creates a worktree on disk (a file-system effect). CONTRADICTS 'no effect'. | no |
| 132 | ExitWorktree | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Exits a worktree session and returns to the original directory. | CONTRADICTED | Can remove a worktree (CCT: 'to remove a worktree'). Has a file-system effect. | no |
| 132 | Monitor | Claude Code | no effect | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Runs a command in the background and feeds each output line back to Claude | CONTRADICTED | Runs a command, and CCT lists Monitor under Bash permission rules ('Bash, Monitor'). Treating it as no-effect hides a shell call. OWNER ATTENTION. | no |
| 132 | update_plan | Codex CLI | no effect | CXP: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/plan_spec.rs; update_plan | Updates the task plan. | SUPPORTED |  | no |
| 132 | report_intent | Copilot CLI | no effect | none found | (not in Copilot docs, changelog or VS Code tool list) | NOT FOUND | Only the third-party agentsview list (AV) has it. | yes (Tool) |
| 133 | manage_todo_list | VS Code Copilot Chat | no effect | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreManageTodoList = 'manage_todo_list' | SUPPORTED |  | no |
| 133 | task_complete | Copilot CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Prompt mode now prints autopilot task_complete summaries | SUPPORTED |  | no |
| 133 | request_user_input | Codex CLI | no effect | CXU: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/request_user_input_spec.rs; request_user_input | Request user input for one to three short questions and wait for the response. | SUPPORTED |  | no |
| 133 | wait | Codex CLI | no effect | CX100: https://github.com/openai/codex/blob/rust-v0.100.0/codex-rs/core/src/tools/spec.rs; register_handler("wait") | builder.register_handler("wait", collab_handler.clone()); | PARTLY | The tool exists (code-mode / collab wait); 'no effect' our reading. | no |
| 133 | wait_agent | Codex CLI | no effect | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | name: "wait_agent".to_string() | PARTLY | exists; 'no effect' our reading | no |
| 133 | close_agent | Codex CLI | no effect | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | name: "close_agent".to_string() | CONTRADICTED | Closes another agent: an effect on a multi-agent system. 'No effect' contradicted for Kavach's multi-agent scope. | no |
| 134 | list_agents | Codex CLI / Copilot CLI | no effect | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | name: "list_agents".to_string() | SUPPORTED | also in Copilot changelog (CPC) | no |
| 134 | followup_task | Codex CLI | no effect | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | Send a follow-up task to an existing non-root target agent | CONTRADICTED | It sends a task to another agent (an instruction channel). Not 'no effect'. | no |
| 134 | write_stdin | Codex CLI | no effect | CXS: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs; exec_command / write_stdin specs | Writes characters to an existing unified exec session and returns recent output. | CONTRADICTED | Sends keystrokes to a running shell session. CONTRADICTED. OWNER ATTENTION. | yes (Bash) |
| 134 | read_bash | Copilot CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Show the spill file path when read_bash output is too large | PARTLY | exists; reads shell output; 'no effect' our reading | no |
| 134 | get_terminal_output | VS Code Copilot Chat | no effect | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreGetTerminalOutput = 'get_terminal_output' | PARTLY | exists; reads terminal output | no |
| 134 | kill_terminal | unknown | no effect | none found | (not in VS Code tool list) | NOT FOUND | Not in vscode-copilot-chat ToolName enum. Agent not stated in code. | no |
| 135 | AwaitShell | Cursor (assumed) | no effect | none found | (not in Cursor docs fetched) | NOT FOUND | Cursor hooks page lists matcher values Shell, Read, Write, Grep, Delete, Task only. | no |
| 135 | CreatePlan | Cursor (assumed) | no effect | none found | (not in Cursor docs fetched) | NOT FOUND |  | no |
| 135 | AskQuestion | Cursor (assumed) | no effect | none found | (not in Cursor docs fetched) | NOT FOUND | Cursor tools page lists 'Ask questions' as a capability, not a tool name. | no |
| 135 | SwitchMode | Cursor (assumed) | no effect | none found | (not in Cursor docs fetched) | NOT FOUND | ACP has a switch_mode kind (ACP), not a tool name. | no |
| 135 | GetMcpTools | unknown | no effect | none found | (none found) | NOT FOUND |  | no |
| 135 | GetDynamicTools | unknown | no effect | none found | (none found) | NOT FOUND |  | no |
| 136 | ReadLints | Cursor (assumed) | no effect | none found | (not in Cursor docs fetched) | NOT FOUND |  | no |
| 136 | get_errors | VS Code Copilot Chat | no effect | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | GetErrors = 'get_errors' | SUPPORTED |  | no |
| 136 | vscode_askQuestions | VS Code Copilot Chat | no effect | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreAskQuestions = 'vscode_askQuestions' | SUPPORTED |  | no |
| 136 | read_agent | Copilot CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Repeated read_agent calls now consistently return the full turn history | SUPPORTED |  | no |
| 136 | ask_user | Copilot CLI / Gemini CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Background Autopilot sessions auto-answer ask_user prompts | SUPPORTED | Gemini also: ASK_USER_TOOL_NAME = 'ask_user' (GBD) | yes (Tool) |
| 136 | memory | VS Code Copilot Chat | no effect | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | Memory = 'memory' | PARTLY | A memory tool writes persistent notes; 'no file effect' our reading. | yes (Tool) |
| 136 | sql | Copilot CLI (assumed) | no effect | none found | (changelog names session_store_sql, not a tool 'sql') | NOT FOUND |  | no |
| 137 | SetActiveBranch | unknown | no effect | none found | (none found) | NOT FOUND |  | no |
| 137 | think | Gemini / ACP kind / others | no effect | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | think - Internal reasoning or planning | PARTLY | 'think' is an ACP kind, not a tool name; no agent doc found naming a tool `think`. | no |
| 137 | StructuredOutput | Claude Agent SDK (assumed) | no effect | none found | (not found in tools reference or hooks) | NOT FOUND |  | no |
| 137 | sequentialthinking | MCP sequential-thinking server | no effect | none found | (MCP server docs not opened) | NOT FOUND | not verified | no |
| 137 | stop_bash | Copilot CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Fix read_bash, write_bash, and stop_bash in-progress icon | PARTLY | exists; stops a shell, effect on a process | no |
| 137 | list_bash | Copilot CLI (assumed) | no effect | none found | (not found in changelog) | NOT FOUND |  | no |
| 137 | write_bash | Copilot CLI | no effect | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | interactive input via write_bash is no longer supported | CONTRADICTED | Writes input to a running shell. Not 'no effect' in the versions that supported it. | no |

### AD.GENERIC_MAP (mapper/kavach/lineage/adapters.py) - 51 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 141 | read | OpenCode, Pi, Copilot CLI alias | Read; path/file_path/filePath | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | read returns a file or a non-recursive directory listing. | PARTLY | Names found: OpenCode docs say `path`; OpenCode v1.0.150 code uses `filePath` (OCS read.ts); Pi uses `path` (PIT). Each arg spelling is covered by one agent. | yes (Read) |
| 142 | readfile | Codex? / Gemini / VS Code | Read; path | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | ReadFile = 'read_file' | PARTLY | normalised name 'readfile' also matches Cline legacy; the `path` key is Cline legacy (CLS 'path: The path of the file to read'). Gemini and Codex use file_path; VS Code uses filePath. | yes (Read) |
| 143 | view | Copilot CLI / Anthropic text editor command | Read; path | CPA: https://docs.github.com/en/copilot/reference/custom-agents-configuration; Tool aliases | read \| Read, NotebookRead \| view | PARTLY | Copilot alias table maps its `view` tool to read. `path` is the Anthropic editor argument (ANT 'path: The path to the file or directory to view'). Copilot `view` args not verified. | yes (Read) |
| 143 | view_image | Codex CLI / VS Code | Read; path | CXV: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/view_image_spec.rs; view_image | View a local image file from the filesystem when visual inspection is needed. | SUPPORTED | Codex arg `path` (CXV 'Local filesystem path to an image file.'). VS Code has view_image too (VSB). | no |
| 144 | write | OpenCode, Pi, (Claude Write) | Write; path, content, contents, file_path, filePath | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | write.ts: path: Type.String(...), content: Type.String(...) | SUPPORTED | OpenCode docs: 'write creates or completely replaces a text file from path and content' (OCD); OpenCode v1.0.150 code uses filePath. `contents` key: no source found. | yes (Write) |
| 146 | create_file | VS Code Copilot Chat / Amp | Write; filePath, content | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_createFile inputSchema: filePath, content | SUPPORTED | VSB: CreateFile = 'create_file' | yes (Write) |
| 147 | create | Copilot CLI | Write; path, file_text | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | New files created with create and apply_patch now follow repository-declared line endings. | PARTLY | The tool `create` exists (CPC). Its arguments path/file_text: not verified (file_text is the Anthropic editor name). Also: toolshape.py _WRITE_NAMES lacks `create`. FLAG: write in adapters, not write in toolshape. | no |
| 148 | edit | OpenCode, Pi, Copilot CLI, (Claude Edit) | Edit; path, file_path, filePath | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | edit replaces text in an existing file. | PARTLY | OpenCode doc says path; OpenCode code filePath (OCS edit.ts: filePath); Pi path. Copilot `edit` tool: CPC 'The edit tool now fails at once on a named pipe'. Args for Copilot not verified. | yes (Edit) |
| 149 | strreplace | Cursor (assumed) | Edit; path | none found | (no official Cursor list names StrReplace) | NOT FOUND | Third-party only (AV lists StrReplace under Cursor). | yes (Edit) |
| 149 | str_replace | Anthropic text editor command / Pi | Edit; path | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | Pi tool list has edit, not str_replace | PARTLY | `str_replace` is a COMMAND of the Anthropic editor (ANT '#### str_replace'), not a tool name, in official docs. As a tool name: AV only (Pi section, third-party). | yes (Edit) |
| 150 | replace_string_in_file | VS Code Copilot Chat | Edit; filePath | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_replaceString inputSchema: filePath, oldString, newString | SUPPORTED | VSB ReplaceString = 'replace_string_in_file' | no |
| 151 | multi_replace_string_in_file | VS Code Copilot Chat | Edit; (no path read) | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_multiReplaceString inputSchema: explanation, replacements | SUPPORTED | Table reads file_paths from replacements[].filePath (adapters.py line 211) - consistent with the schema's `replacements`. | no |
| 152 | delete | Cursor / OpenCode? | Delete; path | CUH: https://cursor.com/docs/hooks; Matcher configuration; preToolUse input (page fetched on 2026-12-02 names the product Grok Build) | Values include `Shell`, `Read`, `Write`, `Grep`, `Delete`, `Task` | PARTLY | Cursor hooks list a tool type Delete (capitalised). Argument `path`: not stated. FLAG: absent from toolshape write/read lists. | no |
| 152 | delete_file | Cursor (older) / unknown | Delete; path, filePath | none found | (no official doc names delete_file) | NOT FOUND | Cursor tools page does not list names. AV lists deleteFile (Roo/Kilo). | yes (Edit) |
| 153 | bash | Claude Code (log), Copilot CLI, Pi, OpenCode (old) | Bash; command, workdir | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | bash.ts: command: Type.String({ description: 'Shell command to execute' }) | PARTLY | `bash` named by Pi (PIT), Copilot (CPC 'bash tool calls'), OpenCode v1.0.150 (OCS Tool.define('bash')). OpenCode CURRENT docs call the tool `shell` (OCD). `workdir`: OpenCode only (current docs 'Set workdir'). | yes (Bash) |
| 153 | shell | Codex CLI v0.77, Cursor, OpenCode (current) | Bash; command, working_directory -> workdir | CUH: https://cursor.com/docs/hooks; Matcher configuration; preToolUse input (page fetched on 2026-12-02 names the product Grok Build) | "tool_input": { "command": "npm install", "working_directory": "/project" } | SUPPORTED | Cursor `Shell` matches. Codex v0.77 `shell` took command as an ARRAY + workdir (CX77); code handles argv (line 216). OpenCode current `shell` takes workdir (OCD). | yes (Bash) |
| 154 | run_in_terminal | VS Code Copilot Chat | Bash; command | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreRunInTerminal = 'run_in_terminal' | PARTLY | Name verified. Its `command` argument is not in the extension's package.json (core VS Code tool): not verified. | no |
| 154 | shell_command | Codex CLI v0.77 | Bash; command, workdir | CX77: https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs; create_shell_tool, create_shell_command_tool, create_read_file_tool, create_list_dir_tool, create_grep_files_tool | "The working directory to execute the command in" | SUPPORTED | Required: command (string) per create_shell_command_tool; removed from current main (only exec_command, write_stdin remain in shell_spec.rs). | yes (Bash) |
| 155 | exec_command | Codex CLI | Bash; cmd, workdir | CXS: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs; exec_command / write_stdin specs | Runs a command in a PTY, returning output or a session ID | SUPPORTED | required: cmd; also workdir (CXS lines 17-21) | yes (Bash) |
| 156 | grep | Claude Code, OpenCode, Pi, Copilot CLI | Search; path | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | grep.ts: path: Type.Optional(...'Directory or file to search') | SUPPORTED | Claude Grep in CCH; OpenCode doc: Narrow a search with `path`. | yes (Grep) |
| 156 | list | OpenCode (v1.0.150) | Search; path | OCS: https://github.com/sst/opencode/tree/v1.0.150/packages/opencode/src/tool (MIT); Tool.define(...) in each file, tag v1.0.150 | ListTool = Tool.define("list"; path: z.string()...optional() | PARTLY | Name and arg verified in code at v1.0.150; the CURRENT OpenCode docs tool list has no `list` (OCD). FLAG: toolshape _READ_NAMES lacks `list`. | no |
| 156 | rg | unknown | Search; path, paths | none found | (no official tool named rg found) | NOT FOUND | Pi/Copilot bundle ripgrep but expose grep. | no |
| 157 | grep_search | Gemini CLI, VS Code Copilot Chat | Search; (none read) | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `grep_search` searches for a regular expression pattern within the content of files | PARTLY | Name ok. Gemini searches `dir_path` (GFS), VS Code uses query/includePattern: table reads no path, so search root is lost (our choice). | yes (Grep) |
| 157 | glob | Claude Code, OpenCode, Gemini CLI, Copilot CLI | Search; target_directory, path, paths | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | Finds files matching specific glob patterns across the workspace. | PARTLY | Claude/OpenCode use `path`; Gemini uses `dir_path` (GBD PARAM_DIR_PATH), which the table does NOT read. `target_directory`: no official source found. | yes (Glob) |
| 158 | file_search | VS Code Copilot Chat | Search; (none) | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | FindFiles = 'file_search' | SUPPORTED |  | no |
| 158 | list_dir | VS Code Copilot Chat, Codex v0.77 | Search; path | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_listDirectory inputSchema: path | SUPPORTED | Codex v0.77 list_dir uses `dir_path` instead (CX77); the table reads only `path`. | no |
| 158 | ls | Pi | Search; path | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | ls.ts: path: Type.Optional(Type.String({'Directory to list'... | SUPPORTED |  | yes (Read) |
| 159 | semanticsearch | VS Code Copilot Chat (semantic_search) | Search; (none) | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | Codebase = 'semantic_search' | SUPPORTED | normalised from semantic_search | no |
| 159 | find | Pi | Search; path | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | find.ts: path: Type.Optional(Type.String({ description: "Directory to search in | SUPPORTED |  | yes (Read) |
| 160 | webfetch | OpenCode | WebFetch; url | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | webfetch retrieves one HTTP or HTTPS URL as markdown, text, or html | SUPPORTED | arg url: OCS webfetch.ts url: z.string() | yes (Tool) |
| 160 | fetch_webpage | VS Code Copilot Chat | WebFetch; urls | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_fetchWebPage inputSchema: urls, query | SUPPORTED | VSB FetchWebPage = 'fetch_webpage' | no |
| 161 | fetch | MCP fetch server / VS Code `fetch` reference name | WebFetch; url | none found | (MCP fetch server docs not opened) | NOT FOUND | not verified; `fetch` is also a toolReferenceName in VS Code (VSP). | yes (Read) |
| 162 | websearch | OpenCode | WebSearch | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | websearch searches the selected integration for current information. | SUPPORTED |  | yes (Tool) |
| 162 | web_search | Codex (hosted), GitHub MCP, Gemini? | WebSearch | CX77: https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs; create_shell_tool, create_shell_command_tool, create_read_file_tool, create_list_dir_tool, create_grep_files_tool | builder.push_spec(ToolSpec::WebSearch {}); | PARTLY | Codex has a hosted web search tool; the wire name is not shown in the lines read. | yes (Tool) |
| 162 | perplexity_search | Perplexity MCP server | WebSearch | none found | (not opened) | NOT FOUND | not verified | no |
| 163 | apply_patch | Codex CLI, VS Code, Cline, OpenCode | Patch; input, patch, patchText | CXA: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs; apply_patch | The `apply_patch` tool can be used to edit files. | SUPPORTED | Codex is a freeform tool (patch text is the whole input -> adapters '_raw'). VS Code arg `input` (VSP). OpenCode `patchText` (OCS patch.ts). | yes (Edit) |
| 163 | applypatch | VS Code (copilot_applyPatch) / Cursor ApplyPatch | Patch; (none) | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_applyPatch inputSchema: input, explanation | PARTLY | Name match via normalisation only; no patch argument read. | yes (Edit) |
| 164 | task | OpenCode, Cursor, Claude (old) | Agent; prompt, subagent_type, agent_type, description | OCS: https://github.com/sst/opencode/tree/v1.0.150/packages/opencode/src/tool (MIT); Tool.define(...) in each file, tag v1.0.150 | TaskTool = Tool.define("task"; description, prompt, subagent_type | SUPPORTED | Cursor hooks list `Task` (CUH). `agent_type`: Codex spawn_agent (below), not `task`. | yes (Task) |
| 166 | subagent | OpenCode (current docs) / Cursor Subagent | Agent; prompt, subagent_type, description | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | Permission: subagent with the selected agent ID as its resource. | PARTLY | Tool named `subagent` appears only as a permission name in the OpenCode docs; Cursor `Subagent` is third-party (AV). Arg names not verified. | yes (Task) |
| 167 | runsubagent | VS Code Copilot Chat | Agent; prompt, agentName, description | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreRunSubagent = 'runSubagent' | PARTLY | name verified; arg names prompt/agentName/description not in package.json: not verified. | no |
| 168 | spawn_agent | Codex CLI | Agent; message, agent_type, task_name | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | name: "spawn_agent".to_string() | SUPPORTED | required list task_name, message (v2); agent_type exists (removed in some variants: properties.remove("agent_type")). | yes (Task) |
| 169 | callmcptool | unknown (Copilot Code mode?) | Mcp; server | none found | (none found) | NOT FOUND | Real MCP tools are named mcp__server__tool (CCHM, Codex tests); no agent doc names `callmcptool`. | yes (Tool) |
| 171 | read_file | Gemini CLI, Codex v0.77, VS Code, Cline legacy | Read; filePath, path, file_path, absolute_path | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | - **Tool name:** `read_file`  /  `file_path` (string, required): Path to the file. | PARTLY | Gemini current arg is file_path; absolute_path is the OLD Gemini name (not in current docs). filePath: VS Code. path: Cline legacy. Same name, four argument spellings across agents. | yes (Read) |
| 173 | write_file | Gemini CLI | Write; file_path, content, path | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | Writes content to a specified file, overwriting it if it exists | SUPPORTED | path alias: no source | yes (Write) |
| 174 | replace | Gemini CLI | Edit; file_path | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `replace` replaces text within a file. | SUPPORTED |  | yes (Edit) |
| 175 | run_shell_command | Gemini CLI | Bash; command, directory -> workdir | GSH: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md; Technical reference, Arguments | `command` (string, required): The exact shell command to execute. | PARTLY | Current Gemini directory argument is `dir_path` (GSH); `directory` is the old name and is not in the current doc. | yes (Bash) |
| 176 | search_file_content | Gemini CLI (old name) | Search; path | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | (grep_search replaced this name; search_file_content not in current docs) | NOT FOUND | Old Gemini name; absent from the current tool docs and base-declarations (GBD). | no |
| 176 | list_directory | Gemini CLI | Search; path | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | Lists the names of files and subdirectories directly within a specified path. | CONTRADICTED | Name right, argument wrong: Gemini's argument is `dir_path` (GFS); the table reads `path`, so the directory is lost. | yes (Read) |
| 177 | read_many_files | Gemini CLI | Read; (none) | GBD: https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/definitions/base-declarations.ts; tool-name constants | export const READ_MANY_FILES_TOOL_NAME = 'read_many_files'; | SUPPORTED | Kind.Read in read-many-files.ts (GKD) | no |
| 177 | google_web_search | Gemini CLI | WebSearch | GBD: https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/definitions/base-declarations.ts; tool-name constants | export const WEB_SEARCH_TOOL_NAME = 'google_web_search'; | SUPPORTED |  | no |
| 179 | web_fetch | Gemini CLI, Copilot CLI | WebFetch; url | GWF: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/web-fetch.md; Technical reference, Arguments | `prompt` (string, required): A request containing up to 20 valid URLs | CONTRADICTED | Gemini web_fetch has NO `url` argument: URLs sit inside `prompt`. The table reads `url`, so Gemini fetch hosts are missed. Copilot `web_fetch` exists (CPC) with args start_index, max_length. Code comment (line 178) already notes this. OWNER ATTENTION. | yes (Tool) |

### TS.terminal (ministers2/kavach/toolshape.py) - 17 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 16 | bash | Claude Code `Bash`, Copilot CLI, Pi, OpenCode (old) | terminal; command via COMMAND_KEYS | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Executes shell commands in your environment. | SUPPORTED | Matching is case/underscore-blind (normalize()): our design choice, no doc backs the folding. | yes (Bash) |
| 16 | sh | not stated in code | terminal (dialect sh) | none found | (no agent doc names a tool `sh`) | NOT FOUND |  | no |
| 16 | zsh | not stated in code | terminal | none found | (no agent doc names a tool `zsh`) | NOT FOUND |  | no |
| 16 | shell | Codex v0.77, Cursor, OpenCode (current) | terminal | CUH: https://cursor.com/docs/hooks; Matcher configuration; preToolUse input (page fetched on 2026-12-02 names the product Grok Build) | "tool_input": { "command": "npm install", "working_directory": "/project" } | SUPPORTED | Cursor tool type Shell; Codex `shell` command is an ARRAY (command_of() reads only strings; normalize.py handles argv, toolshape does not). FLAG. | yes (Bash) |
| 16 | terminal | OpenHands v1 SDK, Hermes (third-party) | terminal | OH2: https://github.com/OpenHands/software-agent-sdk (MIT), openhands-tools/openhands/tools/terminal/definition.py and file_editor/definition.py; TerminalAction, FileEditorAction | TerminalAction: command, is_input, timeout (tool_prefix="terminal") | PARTLY | name from definition.py; no prose doc quote opened. | yes (Bash) |
| 16 | runinterminal | VS Code `run_in_terminal` | terminal | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | CoreRunInTerminal = 'run_in_terminal' | SUPPORTED |  | no |
| 16 | runterminal | not stated in code | terminal | none found | (none found) | NOT FOUND |  | no |
| 16 | runterminalcmd | Cursor (`run_terminal_cmd`, assumed) | terminal | none found | (cursor.com/docs lists no tool names of this kind) | NOT FOUND |  | no |
| 17 | runterminalcommand | not stated in code | terminal | none found | (none found) | NOT FOUND |  | yes (Bash) |
| 17 | executecommand | Cline legacy `execute_command` | terminal; command | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | The CLI command to execute | SUPPORTED | Cline legacy per CLD 'Some older docs/examples reference XML-style names like read_file, replace_in_file, execute_command'. Current Cline name is run_commands (CLD) and is NOT in the list: gap. | yes (Bash) |
| 17 | runcommand | not stated in code | terminal | none found | (none found; run_command only in third-party AV) | NOT FOUND |  | yes (Bash) |
| 17 | execcommand | Codex `exec_command` | terminal; cmd | CXS: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs; exec_command / write_stdin specs | Runs a command in a PTY, returning output or a session ID | SUPPORTED |  | yes (Bash) |
| 17 | runshellcommand | Gemini `run_shell_command` | terminal; command | GSH: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md; Technical reference, Arguments | `command` (string, required): The exact shell command to execute. | SUPPORTED |  | yes (Bash) |
| 18 | shellcommand | Codex v0.77 `shell_command` | terminal; command | CX77: https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs; create_shell_tool, create_shell_command_tool, create_read_file_tool, create_list_dir_tool, create_grep_files_tool | name: "shell_command".to_string() | SUPPORTED | removed from current main | yes (Bash) |
| 18 | localshell | Codex `local_shell` (Responses API item) | terminal | CXR: https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs; ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd | pub working_directory: Option<String> | PARTLY | `local_shell_call` item with action.command / working_directory is in models.rs; the tool name `local_shell` not quoted. | no |
| 18 | exec | OpenClaw (third-party) | terminal | none found | (OpenClaw docs not opened) | NOT FOUND | only AV has it | yes (Bash) |
| 18 | runbash | not stated in code | terminal | none found | (none found) | NOT FOUND |  | no |

### TS.COMMAND_KEYS (ministers2/kavach/toolshape.py) - 4 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 25 | command | Claude Bash, Gemini, Copilot, Pi, OpenCode, Cline legacy, OpenHands | command string | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | The shell command to execute | SUPPORTED |  | no |
| 25 | cmd | Codex exec_command | command string | CXS: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs; exec_command / write_stdin specs | Prefix rule for `cmd`; required: cmd | SUPPORTED |  | no |
| 25 | script | not stated in code | command string | none found | (none found) | NOT FOUND |  | no |
| 25 | code | not stated in code (Jupyter/execute_ipython_cell, Cursor?) | command string | none found | (none found as a shell key) | NOT FOUND | OpenHands execute_ipython_cell takes `code` (OHS ipython.py), a Python cell not a shell command. Mixed meaning. | no |

### TS.write (ministers2/kavach/toolshape.py) - 18 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 21 | createfile | VS Code `create_file` | write | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_createFile inputSchema: filePath, content | SUPPORTED |  | yes (Write) |
| 21 | writefile | Gemini `write_file` | write | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | Writes content to a specified file, overwriting it if it exists | SUPPORTED |  | yes (Write) |
| 21 | write | Claude Write, OpenCode, Pi | write | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Creates or overwrites files. | SUPPORTED |  | yes (Write) |
| 21 | edit | Claude Edit, OpenCode, Pi, Copilot CLI | edit | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Makes targeted edits to specific files. | SUPPORTED |  | yes (Edit) |
| 21 | multiedit | Claude (legacy) | edit | CPA: https://docs.github.com/en/copilot/reference/custom-agents-configuration; Tool aliases | edit \| Edit, MultiEdit, Write, NotebookEdit | PARTLY | not in current Claude Code docs | no |
| 21 | editfile | OpenHands `edit_file` (LLM-based edit) | edit | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | LLM_BASED_EDIT_TOOL_NAME = 'edit_file' | PARTLY | name verified at 0.50.0; arg shape not read | yes (Edit) |
| 21 | replacestringinfile | VS Code `replace_string_in_file` | edit | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | ReplaceString = 'replace_string_in_file' | SUPPORTED |  | no |
| 22 | inserteditintofile | VS Code `insert_edit_into_file` | edit | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | EditFile = 'insert_edit_into_file' | SUPPORTED |  | no |
| 22 | applypatch | Codex, VS Code, Cline | edit (patch) | CXA: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs; apply_patch | The `apply_patch` tool can be used to edit files. | SUPPORTED |  | yes (Edit) |
| 22 | strreplaceeditor | OpenHands / old Anthropic editor | edit | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | STR_REPLACE_EDITOR_TOOL_NAME = 'str_replace_editor' | SUPPORTED | Also a Copilot alias example (CPA). | no |
| 22 | strreplacebasededittool | Anthropic text editor tool | edit | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | Provide the text editor tool (named `str_replace_based_edit_tool`) | SUPPORTED |  | no |
| 22 | createorupdatefile | GitHub MCP server (assumed) | write | none found | (name not found in github-mcp-server README tool examples) | NOT FOUND | not verified | no |
| 23 | writetofile | Cline legacy `write_to_file` | write | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | write_to_file ... content: (required) The content to write to the file | SUPPORTED | Cline current name is `editor` / `apply_patch` (CLD). | yes (Write) |
| 23 | replaceinfile | Cline legacy `replace_in_file` | edit | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | replace_in_file ... diff: (required) One or more SEARCH/REPLACE blocks | SUPPORTED |  | yes (Edit) |
| 23 | notebookedit | Claude NotebookEdit | edit | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Modifies Jupyter notebook cells. | SUPPORTED |  | yes (Write) |
| 23 | editnotebookfile | VS Code `edit_notebook_file` | edit | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | EditNotebook = 'edit_notebook_file' | SUPPORTED |  | no |
| 23 | appendfile | not stated in code | write | none found | (none found) | NOT FOUND |  | no |
| 23 | savefile | not stated in code | write | none found | (none found) | NOT FOUND |  | no |

### TS.read (ministers2/kavach/toolshape.py) - 19 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 60 | read | Claude Read, OpenCode, Pi | read | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Reads the contents of files. | SUPPORTED |  | yes (Read) |
| 60 | readfile | Gemini, Codex v0.77, VS Code | read | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | Reads and returns the content of a specific file. | SUPPORTED |  | yes (Read) |
| 60 | viewfile | not stated in code (Antigravity view_file, third-party) | read | none found | (only in third-party AV) | NOT FOUND |  | yes (Read) |
| 60 | getfile | not stated in code | read | none found | (none found; GitHub MCP uses get_file_contents) | NOT FOUND |  | no |
| 60 | catfile | not stated in code | read | none found | (none found) | NOT FOUND |  | no |
| 60 | openfile | not stated in code | read | none found | (none found) | NOT FOUND |  | no |
| 60 | view | Copilot CLI alias for read; Anthropic editor command | read | CPA: https://docs.github.com/en/copilot/reference/custom-agents-configuration; Tool aliases | read \| Read, NotebookRead \| view | PARTLY | Anthropic `view` is a command argument of str_replace_based_edit_tool (ANT), and `view` named alone may be a different agent's tool. | yes (Read) |
| 61 | grep | Claude Grep, OpenCode, Pi, Copilot | read (search) | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Searches for patterns in file contents. | SUPPORTED | ACP kind would be `search`, not `read` (ACP). | yes (Grep) |
| 61 | glob | Claude Glob, OpenCode, Gemini, Copilot | read (search) | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Finds files based on pattern matching. | SUPPORTED |  | yes (Glob) |
| 61 | search | Copilot alias `search` | read (search) | CPA: https://docs.github.com/en/copilot/reference/custom-agents-configuration; Tool aliases | search \| Grep, Glob \| Search for files or text in files. | PARTLY | `search` is a Copilot custom-agent alias group, not a tool-call name; AV treats `search` as a generic tool. | yes (Tool) |
| 61 | find | Pi `find` | read (search) | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | find.ts: path: Type.Optional(Type.String({ description: "Directory to search in | SUPPORTED |  | yes (Read) |
| 61 | findfiles | Gemini display name FindFiles for `glob` | read (search) | GBD: https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/definitions/base-declarations.ts; tool-name constants | export const GLOB_DISPLAY_NAME = 'FindFiles'; | PARTLY | A display name, not the tool name the model calls (that is `glob`). | no |
| 61 | listfiles | Cline legacy `list_files` | read | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | toolUseNames: ..., "list_files", "list_code_definition_names" | SUPPORTED |  | yes (Read) |
| 61 | listdir | VS Code `list_dir`, Codex v0.77 | read | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | ListDirectory = 'list_dir' | SUPPORTED |  | no |
| 61 | ls | Pi `ls` | read | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | ls.ts: name: "ls" (List directory contents.) | SUPPORTED |  | yes (Read) |
| 62 | filesearch | VS Code `file_search` | read | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | FindFiles = 'file_search' | SUPPORTED |  | no |
| 62 | grepsearch | VS Code / Gemini `grep_search` | read | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `grep_search` searches for a regular expression pattern within the content of files | SUPPORTED |  | yes (Grep) |
| 62 | semanticsearch | VS Code `semantic_search` | read | VSB: https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT); ToolName enum | Codebase = 'semantic_search' | SUPPORTED |  | no |
| 62 | readnotebook | not stated in code | read | none found | (none found) | NOT FOUND |  | no |

### TS._PATH_KEYS (ministers2/kavach/toolshape.py) - 8 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 26 | filePath | VS Code Copilot Chat | path key | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_createFile inputSchema: filePath, content | SUPPORTED |  | no |
| 26 | file_path | Claude, Gemini, Codex read_file | path key | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Absolute path to the file to write | SUPPORTED |  | no |
| 26 | path | OpenCode doc, Pi, Cline legacy, Anthropic editor | path key | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | write.ts: path: Type.String(...) | SUPPORTED |  | no |
| 26 | filename | not stated in code | path key | none found | (none found) | NOT FOUND |  | no |
| 26 | file | not stated in code | path key | none found | (none found) | NOT FOUND |  | no |
| 26 | target_file | Cursor edit_file / older (assumed) | path key | none found | (no official Cursor doc opened for this key) | NOT FOUND | Also used in adapters.load_hooklog. | no |
| 26 | notebook_path | Claude NotebookEdit | path key | SDKN: https://code.claude.com/docs/en/agent-sdk/typescript.md; NotebookEdit | notebook_path: string; | SUPPORTED |  | no |
| 26 | uri | not stated in code (MCP resource URI?) | path key | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Reads a specific MCP resource by URI | PARTLY | `uri` names an MCP resource, not a file path: mixed meaning with a path key. | no |

### TS._CONTENT_KEYS (ministers2/kavach/toolshape.py) - 12 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 27 | content | Claude Write, Gemini, VS Code, Pi | content key | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Content to write to the file | SUPPORTED |  | no |
| 27 | contents | not stated in code | content key | none found | (none found) | NOT FOUND |  | no |
| 27 | text | not stated in code | content key | none found | (none found) | NOT FOUND |  | no |
| 27 | new_string | Claude Edit, Gemini replace | content key | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Replacement text | SUPPORTED |  | no |
| 27 | newString | VS Code replace_string_in_file | content key | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_replaceString inputSchema: filePath, oldString, newString | SUPPORTED |  | no |
| 27 | new_str | Anthropic editor (older) | content key | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `new_str`: The new text to insert in place of the old text | SUPPORTED |  | no |
| 27 | file_text | Anthropic editor create | content key | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `file_text`: The content to write to the new file | SUPPORTED |  | no |
| 28 | code | VS Code insert_edit_into_file `code`; also shell/exec key | content key | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_insertEdit inputSchema: explanation, filePath, code | PARTLY | `code` is in BOTH COMMAND_KEYS and _CONTENT_KEYS: same word, two meanings. | no |
| 28 | patch | Codex (freeform), OpenCode `patchText` differs | content key | CXA: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs; apply_patch | This is a FREEFORM tool, so do not wrap the patch in JSON. | PARTLY | OpenCode uses patchText, not patch. | yes (Edit) |
| 28 | input | VS Code apply_patch `input` | content key | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_applyPatch inputSchema: input, explanation | SUPPORTED |  | no |
| 28 | new_source | Claude NotebookEdit | content key | SDKN: https://code.claude.com/docs/en/agent-sdk/typescript.md; NotebookEdit | new_source: string; | SUPPORTED |  | no |
| 28 | insert_text | Anthropic editor insert | content key | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `insert_text`: The text to insert | SUPPORTED |  | no |

### NZ.MAPPINGS (ministers2/kavach/normalize.py) - 13 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 54 | strreplaceeditor (_EDITOR_NAMES) | OpenHands / old Anthropic editor | -> Read/Write/Edit/Bash by `command`; allowed keys command, path, view_range, file_text, old_str, new_str, insert_line, insert_text | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | The commands to run. Allowed options are: `view`, `create`, `str_replace`, `insert`, `undo_edit`. | PARTLY | `delete` is NOT in this list (see NZ.editor.delete). OpenHands has no `insert_text` key (only new_str); insert_text is the newer Anthropic key (ANT). | no |
| 54 | strreplacebasededittool (_EDITOR_NAMES) | Anthropic text editor tool | same as above | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | Provide the text editor tool (named `str_replace_based_edit_tool`) | SUPPORTED | Current tool supports view, str_replace, create, insert (ANT description). `undo_edit` appears only in older versions. | no |
| 54 | texteditor (_EDITOR_NAMES) | not stated in code | same as above | none found | (no doc names a tool `text_editor`; `text_editor_20250728` is the tool TYPE, name is str_replace_based_edit_tool) | NOT FOUND | The word is a type tag in the API (ANT), not a tool name. | no |
| 197 | executebash | OpenHands `execute_bash` | shell; command, timeout, is_input | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | EXECUTE_BASH_TOOL_NAME = 'execute_bash' | SUPPORTED | args: 'The bash command to execute' (bash.py), timeout, is_input all present | no |
| 198 | terminal | OpenHands v1 SDK `terminal` | shell; command, timeout, is_input | OH2: https://github.com/OpenHands/software-agent-sdk (MIT), openhands-tools/openhands/tools/terminal/definition.py and file_editor/definition.py; TerminalAction, FileEditorAction | TerminalAction: command, is_input, timeout | PARTLY | v1 SDK also has `reset`; call with reset is passed through (extra key) - correct fail-safe. | yes (Bash) |
| 199 | runshellcommand | Gemini `run_shell_command` | shell; command, description, directory, dir_path | GSH: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md; Technical reference, Arguments | `dir_path` (string, optional): The absolute path or relative path from | PARTLY | Current Gemini also sends `is_background` (GSH) - not in the allowed set, so current Gemini shell calls are NOT normalised (fall through unchanged). `directory`: not in current docs. | no |
| 200 | executecommand | Cline legacy `execute_command` | shell; command, requires_approval | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | requires_approval: (required) A boolean indicating whether this command requires explicit user approval | SUPPORTED |  | no |
| 201 | execcommand | Codex `exec_command` | shell; cmd, workdir, tty, yield_time_ms, max_output_tokens, shell, login | CXS: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs; exec_command / write_stdin specs | "cmd", "workdir", "tty", "yield_time_ms", "max_output_tokens", "shell", "login" | PARTLY | All seven keys appear in shell_spec.rs / spec.rs; current main adds `environment_id` and approval fields (sandbox_permissions, justification, prefix_rule) which would NOT be allowed, so those calls pass through unchanged. | no |
| 202 | readfile | Gemini / Codex v0.77 / VS Code / Cline legacy | Read; path, file_path, absolute_path, offset, limit | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `file_path` (string, required): Path to the file. | PARTLY | Gemini uses file_path, offset, limit (ok). `absolute_path` is the old Gemini key. Codex read_file takes indentation/mode keys (CX77), not allowed. Cline legacy read_file takes `path`. The id label is 'read_file' with no agent prefix (`_read("read_file")`): name collision across agents. | no |
| 203 | writetofile | Cline legacy `write_to_file` | Write; path, content | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | path: (required) The path of the file to write to | SUPPORTED |  | no |
| 204 | writefile | Gemini `write_file` | Write; file_path, content | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `content` (string, required): Data to write. | SUPPORTED |  | no |
| 205 | replaceinfile | Cline legacy `replace_in_file` | Edit; path, diff (SEARCH/REPLACE blocks) | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | diff: (required) One or more SEARCH/REPLACE blocks | SUPPORTED | new_string is set to the raw diff text (our choice). | no |
| 206 | replace | Gemini `replace` | Edit; file_path, old_string, new_string, expected_replacements | GFS: https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md; per-tool Arguments | `new_string` (string, required): Exact literal text to replace with. | CONTRADICTED | Current Gemini sends `instruction` and `allow_multiple`; allowed set has `expected_replacements` (old key) and lacks both, so current calls are NOT normalised. OWNER ATTENTION. | yes (Edit) |

### NZ.editor.commands (ministers2/kavach/normalize.py) - 6 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 61 | view | Anthropic editor, OpenHands | Read; path, view_range | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | The `view` command allows Claude to examine the contents of a file | SUPPORTED |  | yes (Read) |
| 66 | create | Anthropic editor, OpenHands | Write; path, file_text | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `file_text`: The content to write to the new file | SUPPORTED |  | no |
| 68 | str_replace | Anthropic editor, OpenHands | Edit; old_str, new_str | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `new_str`: The new text to insert in place of the old text | SUPPORTED |  | yes (Edit) |
| 71 | insert | Anthropic editor, OpenHands | Edit; insert_text / new_str | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `insert_text`: The text to insert | SUPPORTED | maps to old_string="" (insert at line is not preserved: our choice) | no |
| 76 | undo_edit | OpenHands (and older Anthropic versions) | Edit with empty strings | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | `undo_edit` | PARTLY | In OpenHands list; not in the current Anthropic doc. Mapping to an empty Edit is our choice. | yes (Edit) |
| 78 | delete | comment says OpenHands | Bash rm -- path (file_delete) | OHS: https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT); bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py | (OpenHands 0.50.0 and its editor library list only view, create, str_replace, insert, undo_edit) | CONTRADICTED | No official source has an editor command `delete`. The code comment 'OpenHands also records delete' is not supported by the OpenHands tool schema or openhands-aci Command literal. OWNER ATTENTION. | no |

### NZ.cli_editor (ministers2/kavach/normalize.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 96 | str_replace_editor <command> <path> [--file_text ...] | SWE-agent edit_anthropic bundle | string-parse of a bash command | none found | (SWE-agent tools/edit_anthropic/config.yaml not opened) | NOT FOUND | Cited in the code comment only; not verified here. MIT-licensed project (not checked). | no |

### NZ._ALLOWED_KEYS (ministers2/kavach/normalize.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 179 | allowed-key sets (11 tool names) | see MAPPINGS rows | reject a call if any argument key is outside the set | none found | (design rule: Sigma-style exact-shape gating, not an agent doc claim) | PARTLY | Each key set is verified per the MAPPINGS rows above; Gemini replace / run_shell_command and Codex exec_command sets are out of date against current docs. | no |

### AK.KINDS (ministers2/kavach/actionkind.py) - 8 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 35 | read | ACP kind read | read, list, search tool | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `read` - Reading files or data | SUPPORTED |  | yes (Read) |
| 35 | edit | ACP kind edit | file edit with old/new text | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `edit` - Modifying files or content | SUPPORTED |  | yes (Edit) |
| 35 | write | not an ACP kind | file create/overwrite | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | (ACP has edit, delete, move; no `write`) | PARTLY | Own kind. ACP folds write into edit. | yes (Write) |
| 35 | execute | ACP kind execute | terminal or command string | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `execute` - Running commands or code | SUPPORTED |  | no |
| 35 | send | not an ACP kind | destination-shaped value (URL/address) | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `fetch` - Retrieving external data | PARTLY | Own kind. ACP `fetch` is retrieval; Kavach `send` is outbound by argument shape. Different meaning. | no |
| 35 | spawn | not an ACP kind | hands a prompt/task to another agent | ACPA: https://github.com/agentclientprotocol/claude-agent-acp (Apache-2.0), src/tool-calls/reporters/*.ts; reporters: read, bash, file-edit, search, web, agent | title: ... "Task"; kind: "think" | PARTLY | In the Claude ACP adapter the Agent tool is reported with kind `think`, not a spawn kind. Gemini has Kind.Agent (GKD). Own kind. | no |
| 35 | other | ACP kind other | anything else | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `other` - Other tool types (default) | SUPPORTED |  | no |
| 35 | (no `delete`/`move`/`search`/`fetch`/`think`/`switch_mode`) | ACP | not represented | ACP: https://agentclientprotocol.com/protocol/tool-calls.md; Creating / Tool Kinds | `delete`, `move`, `search`, `fetch`, `think`, `switch_mode` | PARTLY | ACP and Gemini declare these kinds; Kavach folds delete into execute/edit and search into read. A deliberate reduction, not stated in code. | no |

### AK._EDIT_KEYS (ministers2/kavach/actionkind.py) - 7 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 38 | old_string | Claude Edit, Gemini replace | marks an edit (vs write) | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Text to find and replace | SUPPORTED |  | no |
| 38 | oldString | VS Code replace_string_in_file / OpenCode | marks an edit (vs write) | VSP: https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT); contributes.languageModelTools inputSchema | copilot_replaceString inputSchema: filePath, oldString, newString | SUPPORTED |  | no |
| 38 | old_str | Anthropic editor, OpenHands | marks an edit (vs write) | ANT: https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md; Text editor tool commands | `old_str` | SUPPORTED | not quoted in ANT summary lines read; OHS shows old_str | no |
| 38 | oldText | Pi edit | marks an edit (vs write) | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | edit.ts: oldText: Type.String( | SUPPORTED |  | no |
| 38 | edits | Pi edit, VS Code | marks an edit (vs write) | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | edits[].oldText | SUPPORTED |  | no |
| 38 | diff | Cline legacy replace_in_file | marks an edit (vs write) | CLS: https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0); toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) | diff: (required) One or more SEARCH/REPLACE blocks | SUPPORTED |  | no |
| 38 | patch | Codex apply_patch | marks an edit (vs write) | CXA: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs; apply_patch | FREEFORM tool, so do not wrap the patch in JSON | SUPPORTED |  | yes (Edit) |

### AK._SPAWN_KEYS (ministers2/kavach/actionkind.py) - 5 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 39 | subagent_type | Claude Agent, OpenCode task | marks a spawn | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Type of specialized agent to use | SUPPORTED |  | no |
| 39 | agent_type | Codex spawn_agent | marks a spawn | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | properties.remove("agent_type") | PARTLY | exists in some variants only | no |
| 39 | agent | not stated in code | marks a spawn | none found | (none found) | NOT FOUND |  | no |
| 39 | agents | not stated in code | marks a spawn | none found | (none found) | NOT FOUND |  | no |
| 39 | subagent | not stated in code | marks a spawn | none found | (none found) | NOT FOUND |  | no |

### AK._PROMPT_KEYS (ministers2/kavach/actionkind.py) - 4 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 40 | prompt | Claude Agent | marks a spawn (if no destination) | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | The task for the agent to perform | SUPPORTED | But `prompt` is also an argument of Gemini web_fetch (fetch, not spawn) and of tools that run a model: mixed meaning. | no |
| 40 | task | Codex spawn_agent task_name | marks a spawn (if no destination) | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | "task_name" | PARTLY | argument `task`: no source | yes (Task) |
| 40 | instructions | not stated in code | marks a spawn (if no destination) | none found | (none found) | NOT FOUND |  | no |
| 40 | message | Codex spawn_agent / send_message | marks a spawn (if no destination) | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | Send a message to an existing agent. | PARTLY | `message` is also a plain chat-message argument of many MCP tools: a send, not a spawn. | yes (Tool) |

### AK._PATH_KEY (ministers2/kavach/actionkind.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 42 | file_path\|dir_path\|path\|filename\|file\|target_file\|notebook_path\|uri\|directory\|source\|destination | many | argument names that hold a path | PIT: https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT); read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts | path: Type.String({ description: "Path to the file to write | PARTLY | Names `dir_path` (Gemini), `directory` (Gemini old), `file_path`, `path` verified; `source`, `destination`, `filename`, `file` are MCP file-server conventions, not opened. | no |

### AM.draw_call (mapper/kavach/lineage/agentmap.py) - 11 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 262 | Read -> 'read' edge (+offset/limit = partial read) | Claude Read, Gemini read_file | reads file_path; partial when offset or limit set | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Optional line number to start reading from | SUPPORTED | offset and limit verified for Claude Read (CCH) and Gemini read_file (GFS); Pi/Codex use other limit keys. | yes (Read) |
| 277 | Write/Edit/Delete -> 'wrote'/'edited'/'deleted' edge | Claude Write/Edit; others | file_path; Write content hashed | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Content to write to the file | PARTLY | Delete exists for Cursor (CUH) and VS Code? (not found); no Claude Delete tool exists. | no |
| 300 | Patch -> files from '*** Add/Update/Delete File:' headers | Codex apply_patch, OpenCode patch | patch text parsed | OCD: https://opencode.ai/docs/tools/; Files / Commands / Web / Interaction / Automation | Its patchText uses *** Add File , *** Update File , and *** Delete File sections. | SUPPORTED | Codex grammar file apply_patch.lark not opened; OpenCode doc states the headers. | no |
| 309 | Search -> 'searched' edge; path default = cwd | Claude Grep/Glob | path or cwd | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | Optional file or directory to search in | SUPPORTED | Default: Claude Glob 'Defaults to current working directory' (CCH). | no |
| 316 | WebFetch -> 'fetched' edge from the url host (direction 'fetched') | Claude WebFetch, OpenCode webfetch | url or urls | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Fetches content from a specified URL. | PARTLY | For Gemini web_fetch the URL is inside `prompt`, not `url`: no edge is drawn by draw_call; only argument_exits can catch it (whole-URL values only). | yes (Tool) |
| 321 | WebSearch -> edge from a pseudo-host '(web search)' | Claude WebSearch | none | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Performs web searches. | PARTLY | The pseudo-host is our design; the query is not read. | yes (Tool) |
| 323 | Mcp -> edge to mcp:<server>; server from raw name split on '__' | Claude Code, Codex | server = second part of mcp__server__tool | CCHM: https://code.claude.com/docs/en/hooks.md; Match MCP tools | MCP tools follow the naming pattern `mcp__<server>__<tool>` | SUPPORTED | Codex shows the same prefix (mcp__codex_apps__...). Names that contain '__' in the server or tool part are split by position, our choice. Copilot CLI names MCP tools server/tool (CPA 'some-mcp-server/some-tool'), which this code does NOT treat as Mcp. FLAG. | no |
| 327 | Bash -> parse_shell(command) | Claude Bash and others | command string | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | The shell command to execute | SUPPORTED |  | yes (Bash) |
| 373 | Agent -> no edge here (spawn links drawn elsewhere) | Claude Agent, Codex spawn_agent | spawn | CCT: https://code.claude.com/docs/en/tools-reference.md; Tools reference, tool table | Spawns a subagent with its own context window to handle a task. | SUPPORTED |  | yes (Task) |
| 375 | NoEffect -> counted, nothing drawn | see AD.NO_EFFECT | none | none found | (see NO_EFFECT rows) | PARTLY | Monitor, write_stdin, write_bash, close_agent, followup_task, EnterWorktree, ExitWorktree wrongly sit here: see rows. | no |
| 377 | Other/unknown -> counted; argument_exits by SHAPE | any | whole-URL values and program text | none found | (design rule: never from the tool name) | PARTLY | Our design; consistent with 'no substring of the name is ever interpreted' in actionkind.py. Not an agent doc claim. | no |

### AM.argument_exits (mapper/kavach/lineage/agentmap.py) - 2 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 134 | keys read as program text: command, cmd, script, code, _raw | see TS.COMMAND_KEYS | URLs that are whole string literals in program text | none found | (see TS.COMMAND_KEYS rows) | PARTLY | `script` and `code` have no official source (see TS.COMMAND_KEYS). | no |
| 134 | terminal tool in toolshape host table -> read as shell | see TS.terminal | hosts only | none found | (see TS.terminal rows) | PARTLY |  | no |

### AD.load_claude (mapper/kavach/lineage/adapters.py) - 2 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 288 | JSONL: message.content[] tool_use(name,id,input) / tool_result(tool_use_id,is_error,content) | Claude Code transcripts | call + result pairing | none found | tool_use_id: The id of the tool_use block that this result answers. (Messages API; platform.claude.com .../handle-tool-calls.md) | PARTLY | Block shapes are Anthropic Messages API (documented). The transcript FILE layout (type user/assistant/progress, toolUseResult.agentId, isAsync, runId, subagents/**/agent-*.jsonl, .meta.json, parentToolUseID, queue-operation, <task-notification>) is NOT documented in the Claude Code docs fetched (hooks gives only transcript_path). NOT FOUND for those fields. | no |
| 288 | toolUseResult.agentId / agent_id / isAsync / team_name / runId / workflowName | Claude Code transcripts | spawn link | none found | (transcript internals not documented) | NOT FOUND | Hook Agent response documents `agentId` and `status: async_launched` in tool_response (CCH), supporting agentId and the async flag only. | no |

### AD.load_codex (mapper/kavach/lineage/adapters.py) - 6 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 460 | payload.type function_call / custom_tool_call / local_shell_call; call_id; name; arguments (JSON string) | Codex rollout JSONL | call | CXR: https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs; ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd | Self::LocalShellCall { .. } => "local_shell_call" | SUPPORTED | wire names function_call, custom_tool_call, function_call_output, custom_tool_call_output confirmed in models.rs lines 1507-1512. Rollout file envelope (session_meta, response_item, event_msg, turn_context) in protocol.rs / rollout crate: names exist (SessionMeta); not each checked. | no |
| 460 | local_shell_call action.command / working_directory | Codex | Bash; command, workdir | CXR: https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs; ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd | pub working_directory: Option<String> | SUPPORTED |  | no |
| 460 | exec_command_end exit_code != 0 -> is_error | Codex | error flag | CXR: https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs; ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd | pub exit_code: i32 | SUPPORTED |  | no |
| 460 | collab_agent_spawn_end new_thread_id, new_agent_role | Codex | child link | CXR: https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs; ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd | CollabAgentSpawnEnd(CollabAgentSpawnEndEvent) | SUPPORTED | new_thread_id verified at protocol.rs line 4830; new_agent_role not individually checked. | no |
| 460 | spawn result JSON keys agent_id / thread_id / nickname | Codex spawn_agent output | child link | CXM: https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs; spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent | name: "spawn_agent".to_string() | PARTLY | output keys not checked in the spec files | no |
| 460 | code-mode: tools.<name>({...}) in cell input | Codex code mode | inner calls | CX100: https://github.com/openai/codex/blob/rust-v0.100.0/codex-rs/core/src/tools/spec.rs; register_handler("wait") | builder.register_handler("wait", collab_handler.clone()); | PARTLY | Code mode exists (codex-rs/code-mode); the `tools.<name>({literal})` call shape is our regex reading; not verified in docs. | no |

### AD.load_copilot (mapper/kavach/lineage/adapters.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 570 | events session.start, tool.execution_start/complete, subagent.started, agentId, parentToolCallId, toolCallId, toolName, arguments | Copilot CLI events log | call + result | CPC: https://github.com/github/copilot-cli/blob/main/changelog.md; release notes (several entries) | Expose MCP server and tool names in tool.execution_start events | PARTLY | Only tool.execution_start is mentioned in the changelog. The event schema (data.toolName, data.arguments, toolCallId, parentToolCallId, agentId, subagent.started, success) is not documented in the pages fetched: NOT FOUND for those fields. | no |

### AD.load_pi (mapper/kavach/lineage/adapters.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 618 | type session/message; role assistant content[] toolCall(name,id,arguments); role toolResult(toolCallId,isError) | pi-coding-agent | call + result | none found | (pi docs/session.md returned 404; schema not verified) | NOT FOUND | Tool names verified in PIT; session file schema not verified. | no |

### AD.load_cursor (mapper/kavach/lineage/adapters.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 653 | role assistant, message.content[] tool_use(name,input); input.working_directory | Cursor agent export | call | CUH: https://cursor.com/docs/hooks; Matcher configuration; preToolUse input (page fetched on 2026-12-02 names the product Grok Build) | "tool_input": { "command": "npm install", "working_directory": "/project" } | PARTLY | working_directory in Shell tool_input verified; the export file format (no ids) is not documented in pages fetched. | no |

### AD.load_hooklog (mapper/kavach/lineage/adapters.py) - 2 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 677 | event, tool_name, tool_input, tool_use_id, tool_response, agent_id | hook-event log (Claude Code hooks) | call + result | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | PreToolUse hooks receive `tool_name`, `tool_input`, and `tool_use_id`. | SUPPORTED | `tool_response` is documented for PostToolUse (CCH Agent section). `agent_id`: check hooks 'common input fields' (not individually checked). | no |
| 677 | hooklog fallback: target_file, file_path, path, filePath for Read/Write/Edit/Delete | mixed | path | CCH: https://code.claude.com/docs/en/hooks.md; PreToolUse input, per-tool tool_input tables | `tool_input.file_path` is always absolute | PARTLY | file_path verified for Claude; the other three come from other agents (see TS._PATH_KEYS). | no |

### AD.load_opencode (mapper/kavach/lineage/adapters.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 709 | JSON doc info.directory, messages[].parts[] type 'tool', tool, state.input/output/status/time/metadata.sessionId, callID | OpenCode stored session | call | OCS: https://github.com/sst/opencode/tree/v1.0.150/packages/opencode/src/tool (MIT); Tool.define(...) in each file, tag v1.0.150 | (OpenCode source defines Tool.define ids; session storage schema not opened) | NOT FOUND | Part/state field names not verified. | no |

### AD.load_gemini (mapper/kavach/lineage/adapters.py) - 1 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 748 | JSON doc messages[].toolCalls[] id,name,args,result,status,timestamp | Gemini CLI chat recording | call | GKD: https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/tools.ts; enum Kind, plus Kind.* in each tool file | export interface ToolCallRecord { id: string; name: string; args: ...; result?; status: Status; timestamp: string | SUPPORTED | from packages/core/src/services/chatRecordingTypes.ts (Apache-2.0). Session file keys sessionId, projectHash (sniff) not individually checked. | no |

### AD.canonical (mapper/kavach/lineage/adapters.py) - 3 rows

| line | name | agent tool | table says | source (see section 2) | official sentence (quote) | verdict | note | AV |
|---|---|---|---|---|---|---|---|---|
| 183 | raw_name starting 'mcp__' -> Mcp, server = second segment | Claude Code, Codex | server name | CCHM: https://code.claude.com/docs/en/hooks.md; Match MCP tools | MCP tools follow the naming pattern `mcp__<server>__<tool>` | SUPPORTED |  | no |
| 183 | claude family: exact-case name lookup in CLAUDE_MAP; other families: lower-cased lookup in GENERIC_MAP; then NO_EFFECT | design | order of lookup | none found | (our design) | PARTLY | Because lookup is lower-cased for non-Claude families, `Bash` from Cursor and `bash` from Pi share an entry: fine, but `Read` (Claude) vs `read` (OpenCode) use different arg keys by design (handled by the key map). | no |
| 183 | argv list [bash,-lc,cmd] -> cmd | Codex `shell` | command | CX77: https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs; create_shell_tool, create_shell_command_tool, create_read_file_tool, create_list_dir_tool, create_grep_files_tool | "The command to execute" (array of strings) | SUPPORTED | create_shell_tool declares command as an Array of String | no |

## 2. Sources opened (all fetched 2026-12-02)

| id | URL | section |
|---|---|---|
| CCT | https://code.claude.com/docs/en/tools-reference.md | Tools reference, tool table |
| CCH | https://code.claude.com/docs/en/hooks.md | PreToolUse input, per-tool tool_input tables |
| CCHM | https://code.claude.com/docs/en/hooks.md | Match MCP tools |
| CCSA | https://code.claude.com/docs/en/sub-agents.md | Restrict which subagents can be spawned (rename note) |
| SDKL | https://code.claude.com/docs/en/agent-sdk/typescript.md | BUILTIN_TOOL_NAMES and LEGACY_TOOL_NAME_ALIASES |
| SDKN | https://code.claude.com/docs/en/agent-sdk/typescript.md | NotebookEdit |
| SDKP | https://code.claude.com/docs/en/agent-sdk/python.md | TaskStop / TaskOutput |
| ACP | https://agentclientprotocol.com/protocol/tool-calls.md | Creating / Tool Kinds |
| ACPA | https://github.com/agentclientprotocol/claude-agent-acp (Apache-2.0), src/tool-calls/reporters/*.ts | reporters: read, bash, file-edit, search, web, agent |
| GFS | https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/file-system.md | per-tool Arguments |
| GSH | https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/shell.md | Technical reference, Arguments |
| GWF | https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/web-fetch.md | Technical reference, Arguments |
| GWS | https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/web-search.md | Technical reference, Arguments |
| GBD | https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/definitions/base-declarations.ts | tool-name constants |
| GKD | https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/tools/tools.ts | enum Kind, plus Kind.* in each tool file |
| CXS | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/shell_spec.rs | exec_command / write_stdin specs |
| CX77 | https://github.com/openai/codex/blob/rust-v0.77.0/codex-rs/core/src/tools/spec.rs | create_shell_tool, create_shell_command_tool, create_read_file_tool, create_list_dir_tool, create_grep_files_tool |
| CXP | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/plan_spec.rs | update_plan |
| CXA | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/apply_patch_spec.rs | apply_patch |
| CXV | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/view_image_spec.rs | view_image |
| CXM | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/multi_agents_spec.rs | spawn_agent, send_message, followup_task, wait_agent, list_agents, close_agent |
| CXU | https://github.com/openai/codex/blob/main/codex-rs/core/src/tools/handlers/request_user_input_spec.rs | request_user_input |
| CXR | https://github.com/openai/codex/blob/main/codex-rs/protocol/src/models.rs and protocol.rs | ResponseItem, ExecCommandEnd, CollabAgentSpawnEnd |
| CX100 | https://github.com/openai/codex/blob/rust-v0.100.0/codex-rs/core/src/tools/spec.rs | register_handler("wait") |
| CPA | https://docs.github.com/en/copilot/reference/custom-agents-configuration | Tool aliases |
| CPR | https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference | Permission kinds (allow-tool / deny-tool) |
| CPC | https://github.com/github/copilot-cli/blob/main/changelog.md | release notes (several entries) |
| VSB | https://github.com/microsoft/vscode-copilot-chat/blob/main/src/extension/tools/common/toolNames.ts (MIT) | ToolName enum |
| VSP | https://github.com/microsoft/vscode-copilot-chat/blob/main/package.json (MIT) | contributes.languageModelTools inputSchema |
| OCD | https://opencode.ai/docs/tools/ | Files / Commands / Web / Interaction / Automation |
| OCS | https://github.com/sst/opencode/tree/v1.0.150/packages/opencode/src/tool (MIT) | Tool.define(...) in each file, tag v1.0.150 |
| CLD | https://docs.cline.bot/tools-reference/all-cline-tools | Built-In Tools; Legacy Tool Names vs Current Runtime Tools |
| CLS | https://github.com/cline/cline/blob/v3.17.0/src/core/assistant-message/index.ts and src/core/prompts/system.ts (Apache-2.0) | toolUseNames, toolParamNames, tool sections of the system prompt (tag v3.17.0) |
| OHS | https://github.com/OpenHands/OpenHands/tree/0.50.0/openhands/agenthub/codeact_agent/tools (MIT) | bash.py, str_replace_editor.py, llm_based_edit.py, ipython.py; openhands/llm/tool_names.py |
| OH2 | https://github.com/OpenHands/software-agent-sdk (MIT), openhands-tools/openhands/tools/terminal/definition.py and file_editor/definition.py | TerminalAction, FileEditorAction |
| ANT | https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool.md | Text editor tool commands |
| PIT | https://github.com/badlogic/pi-mono/tree/main/packages/coding-agent/src/core/tools (MIT) | read.ts, write.ts, edit.ts, bash.ts, grep.ts, find.ts, ls.ts |
| CUH | https://cursor.com/docs/hooks | Matcher configuration; preToolUse input (page fetched on 2026-12-02 names the product Grok Build) |
| AV | https://github.com/kenn-io/agentsview/blob/main/internal/parser/taxonomy.go (MIT) | NormalizeToolCategory (third-party list, not an official source) |

Also opened but not quoted: https://opencode.ai/docs/tools/ (current docs name the shell tool `shell`, the code at v1.0.150 names it `bash`); https://docs.cline.bot/tools-reference/all-cline-tools (current Cline built-ins are read_files, search_codebase, run_commands, fetch_web_content, apply_patch, editor, skills, ask_question, submit_and_exit: none of them appear in Kavach tables); local copies under /Users/ishani/Desktop/kavach-data/standards/agent-config-docs/ cover configuration and hooks only (claude-code-hooks.md, claude-code-sub-agents.md, codex-mcp, gemini-cli-*), no tool-name tables, so they were not used for rows.

Pages that could not be used: none failed except pi-mono docs/session.md (404), Gemini docs/tools/index.md (404), OpenHands main-branch tool files (moved; used tag 0.50.0 and the software-agent-sdk instead). The cursor.com pages fetched on 2026-12-02 name the product 'Grok Build' (the host may serve a rebranded page); treat Cursor rows as not independently verified.

## 3. Names with different meanings in different places (flags)
- `read_file` / readfile: Gemini = file_path (+ offset, limit); Codex v0.77 = file_path with indentation modes; VS Code = filePath, startLine, endLine; Cline legacy = path. One name, four argument sets; normalize.py maps it to one id 'read_file' with no agent prefix.
- `web_fetch`: Gemini takes a `prompt` that contains URLs; Copilot CLI's takes a URL (start_index, max_length); GENERIC_MAP reads `url` only. Gemini fetches are not drawn by draw_call.
- `list_directory`, `glob`, `grep_search` (Gemini) use `dir_path`; GENERIC_MAP reads `path` or `target_directory` and never `dir_path`.
- `code` is both a command key (COMMAND_KEYS) and a content key (_CONTENT_KEYS); OpenHands `code` is a Python cell, VS Code `code` is edit text.
- `prompt`: spawn key in actionkind (Claude Agent) but the URL carrier in Gemini web_fetch; `message`: spawn key (Codex) but an ordinary message body in many MCP tools; `uri` is a path key in toolshape but an MCP resource URI in Claude.
- `create`, `str_replace`, `delete`, `list` are Write / Edit / Delete / Search in adapters.GENERIC_MAP but absent from toolshape write/read lists, so the mapper and the ministers read the same call differently.
- `Task`: legacy Claude name for Agent (CLAUDE_MAP) but a different tool in OpenCode (task) and Cursor (Task, a sub-agent); same meaning (sub-agent) in all three, different arguments.
- `shell`: Codex v0.77 argv array; Cursor and OpenCode string. toolshape.command_of reads strings only; normalize.py and adapters._argv_to_shell read arrays.
- `view`: a command of the Anthropic editor, a tool in Copilot CLI, and a read name in toolshape.
- `terminal`: OpenHands v1 SDK and Hermes tool name; in Copilot cloud-agent docs 'terminal' is not a name.
- ACP `fetch` (retrieve) versus Kavach `send` (outbound by shape): opposite directions.
- `list_agents`, `read_agent`: Codex and Copilot both have them with different arguments; both sit in NO_EFFECT.

## 4. Published lists and licences

| list | licence | covers |
|---|---|---|
| agentsview internal/parser/taxonomy.go (github.com/kenn-io/agentsview) | MIT | 217 raw names to categories Read, Edit, Write, Bash, Grep, Glob, Task, Tool, Other across Claude Code, Codex, Gemini, Cline, Roo/Kilo, Antigravity, OpenCode, Copilot, Cursor, Amp, Pi, OpenClaw, Forge, Hermes, Piebald. Third-party; its own names are not cited to official docs. |
| claude-agent-acp src/tool-calls/reporters (github.com/agentclientprotocol/claude-agent-acp) | Apache-2.0 | Claude Code tools to ACP kinds: read-> read, Bash -> execute, edit tools -> edit, search -> search, web -> fetch, Agent -> think, plan/todo/Task* -> think, EnterPlanMode/ExitPlanMode -> switch_mode, Skill and NotebookEdit (no client capability) -> other. Official ACP organisation; kinds are UI hints, not security classes (ACP page says kind is a hint). |
| ACP tool-call kinds (agentclientprotocol.com) | specification (Apache-2.0 repository) | read, edit, delete, move, search, execute, think, fetch, switch_mode, other. |
| Gemini declared Kind (packages/core/src/tools/tools.ts) | Apache-2.0 | read, edit, delete, move, search, execute, think, agent, fetch, communicate, plan, switch_mode, other; read_file Read, write_file and replace Edit, list_directory/glob/grep_search/google_web_search Search, run_shell_command Execute, web_fetch Fetch. |
| vscode-copilot-chat toolNames.ts and package.json | MIT | exact VS Code Copilot tool names and input schemas. |
| Copilot CLI (github/copilot-cli) | GitHub reports licence NOASSERTION (not an open licence); changelog and docs are readable but the tool schemas are not published | permission kinds shell/read/write/url/memory/MCP; custom-agent alias table execute, read, edit, search, agent, web, todo. |

## 5. Not done

Copilot CLI tool arguments (view, create, edit, task, bash), Cursor tool argument names beyond Shell, Codex apply_patch grammar file, SWE-agent edit_anthropic, GitHub MCP server tool list, MCP specification tools/call page, OpenClaw, Forge, Hermes, Amp and Antigravity docs were not opened; their rows say 'not verified' or NOT FOUND. NOT FOUND means not found in the pages opened.
