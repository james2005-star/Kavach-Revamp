"""Format adapters: turn one recorded session (any supported agent log format) into one common shape.

Common shape (`Session`):
  agents: OrderedDict  agent key -> AgentTrace(calls, notes)
  spawn_links: dict     child agent key -> parent spawn call id (exact, from a log field)
  meta: dict            agent key -> {agent_type, ...}
  stats: Counter        parse problems and duplicates

Every call is a dict with canonical fields:
  id, name (canonical: Read Write Edit Patch Delete Bash Search WebFetch WebSearch Agent Mcp Other),
  raw_name, input (canonical keys: file_path, content, command, path, url, urls, prompt, subagent_type,
  description, patch, server), result_text, child (spawned agent key, if known), is_async, is_error,
  ts, cwd, idx.

Supported formats (sniffed from the first lines, never from a file name or dataset label):
  claude   Claude Code JSONL (native `<s>.jsonl` + `<s>/subagents/**/agent-*.jsonl` + `.meta.json`;
           also inline sub-agent `progress` records and externally listed sub-agent files)
  codex    Codex CLI rollout JSONL (session_meta / response_item / event_msg)
  copilot  GitHub Copilot CLI events JSONL (session.start / tool.execution_start / ..., agentId)
  pi       pi-coding-agent JSONL (session / message with toolCall and toolResult)
  cursor   Cursor agent export JSONL (role + message.content tool_use, no call ids)
  hooklog  hook-event JSONL (event + tool_name + tool_input + tool_use_id)
"""
from __future__ import annotations

import glob
import json
import os
import re
from collections import Counter, OrderedDict
from typing import Dict, Iterable, List, Optional

MAX_LINE = 50_000_000


class AgentTrace:
    def __init__(self):
        self.calls: List[dict] = []
        self.by_id: Dict[str, dict] = {}
        self.notes: List[tuple] = []  # (idx, text) of task-notification style messages

    def add(self, call: dict, stats: Counter) -> Optional[dict]:
        cid = call.get("id")
        if cid and cid in self.by_id:
            stats["duplicate_tool_use_copies_skipped"] += 1
            return None
        self.calls.append(call)
        if cid:
            self.by_id[cid] = call
        return call


class Session:
    def __init__(self, name: str, fmt: str):
        self.name = name
        self.format = fmt
        self.agents: "OrderedDict[str, AgentTrace]" = OrderedDict()
        self.spawn_links: Dict[str, str] = {}   # child key -> spawn call id
        self.meta: Dict[str, dict] = {}
        self.stats: Counter = Counter()

    def agent(self, key: str) -> AgentTrace:
        if key not in self.agents:
            self.agents[key] = AgentTrace()
        return self.agents[key]


KEEPS_RAW_INPUT = True
_recorded: List[tuple] = []   # (tool name, arguments) of the call `canonical` was last asked about


def _new_call(cid, name, raw_name, inp, ts, cwd, idx) -> dict:
    c = {"id": cid, "name": name, "raw_name": raw_name, "input": inp if isinstance(inp, dict) else {},
         "result_text": None, "tur": None, "child": None, "is_async": False, "is_error": False,
         "ts": ts or "", "cwd": cwd, "idx": idx}
    # The arguments as recorded, beside the reduced copy above: tools the map has no entry for are read
    # by the shape of their arguments (a URL value, a program text), and the exits check passes the
    # recorded call to Kavach's own reading.
    if _recorded and _recorded[0][0] == raw_name:
        c["raw_input"] = _recorded[0][1]
        c["has_raw_input"] = True
    _recorded.clear()
    return c


def text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"
                         and isinstance(b.get("text"), str))
    return ""


def iter_json_lines(path: str, stats: Counter) -> Iterable[tuple]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh):
            if not line.strip():
                continue
            if len(line) > MAX_LINE:
                stats["parse_failures_oversize_line"] += 1
                continue
            try:
                r = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                stats["parse_failures_json_line"] += 1
                continue
            if not isinstance(r, dict):
                stats["parse_failures_not_object"] += 1
                continue
            yield idx, r


# ------------------------------------------------------------------ canonical tool names

CLAUDE_MAP = {
    "Read": ("Read", {"file_path": "file_path"}),
    # (NotebookRead removed: no Anthropic page or changelog opened names it. docs/mapper-rules-fix-plan.md 3.2 #26)
    "Write": ("Write", {"file_path": "file_path", "content": "content"}),
    "Edit": ("Edit", {"file_path": "file_path"}), "MultiEdit": ("Edit", {"file_path": "file_path"}),
    "NotebookEdit": ("Edit", {"notebook_path": "file_path"}),
    "Grep": ("Search", {"path": "path"}), "Glob": ("Search", {"path": "path"}),
    "WebFetch": ("WebFetch", {"url": "url"}),   # [src: CLAUDE-TOOLS] "Fetches content from a specified URL."
    "WebSearch": ("WebSearch", {}),
    "Bash": ("Bash", {"command": "command"}),
    # [src: CLAUDE-TOOLS] Monitor runs a command in the background; [src: CLAUDE-SDK-TS] MonitorInput holds
    # it in `command` (or a WebSocket in `ws.url`, which is then read as a whole-URL argument)
    "Monitor": ("Bash", {"command": "command"}),
    "Task": ("Agent", {"prompt": "prompt", "subagent_type": "subagent_type", "description": "description"}),
    "Agent": ("Agent", {"prompt": "prompt", "subagent_type": "subagent_type", "description": "description"}),
}
# tools that only manage the agent's own state or talk to the user: no file / network effect.
# Not here, because their own documentation gives them an effect (they are read as tools the map has no
# entry for): EnterWorktree, ExitWorktree (create / remove a worktree) [src: CLAUDE-TOOLS] [src: CLAUDE-SDK-TS];
# Monitor (runs a command; see CLAUDE_MAP); write_stdin (writes to a running shell session) [src: CODEX-SHELL-SPEC];
# close_agent, followup_task (act on another agent) [src: CODEX-MULTI-AGENT-SPEC]; write_bash (sends input to
# a shell session) [src: COPILOT-CLI-REFERENCE].
NO_EFFECT = {
    "TodoWrite", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskOutput",
    "ExitPlanMode", "EnterPlanMode", "AskUserQuestion", "ToolSearch", "BashOutput",
    "ListMcpResourcesTool", "update_plan",
    "manage_todo_list", "task_complete", "request_user_input", "wait", "wait_agent",
    "list_agents", "read_bash", "get_terminal_output",
    "get_errors", "vscode_askQuestions", "read_agent", "ask_user",
    "think",
    "StructuredOutput",       # [src: CLAUDE-SDK-STRUCTURED-OUTPUTS] the agent calls it to return its answer
    "sequentialthinking",     # [src: MCP-SEQUENTIALTHINKING] a step-by-step thinking process
    "list_bash",              # [src: COPILOT-CLI-REFERENCE] "List active shell sessions"
}
# Left out of NO_EFFECT after a second look for a source (docs/mapper-manual-fixes-report.md, Job 2):
#   no official page names them: report_intent, AwaitShell, CreatePlan, AskQuestion, SwitchMode, GetMcpTools,
#     GetDynamicTools, ReadLints, SetActiveBranch
#   their own documentation gives them an effect: TaskStop, KillShell, KillBash, stop_bash, kill_terminal (stop a
#     process or agent), SendMessage (reaches another agent), Skill (can change allowed tools and hooks),
#     ReadMcpResourceTool (reads from an MCP server), memory (writes persistent memory)
#   second look on 4 Dec (docs/mapper-rules-fix-plan.md 3.2 #18-25): TodoRead (no page names it); SlashCommand
#     (the Claude Code changelog: it lets Claude "invoke your slash commands", an effect); TeamCreate, TeamDelete
#     (the changelog only says they were removed; no page says what they did); sql (the Copilot changelog names
#     a "sql tool" but no page says what it does)
# Such a call is read as "a tool the map has no entry for".

GENERIC_MAP = {  # other harnesses: lower-cased tool name -> (canonical, {input key: canonical key})
    "read": ("Read", {"path": "file_path", "file_path": "file_path", "filePath": "file_path"}),
    "readfile": ("Read", {"path": "file_path"}),
    "view": ("Read", {"path": "file_path"}), "view_image": ("Read", {"path": "file_path"}),
    "write": ("Write", {"path": "file_path", "content": "content", "contents": "content", "file_path": "file_path",
                        "filePath": "file_path"}),
    "create_file": ("Write", {"filePath": "file_path", "content": "content"}),
    "create": ("Write", {"path": "file_path", "file_text": "content"}),
    "edit": ("Edit", {"path": "file_path", "file_path": "file_path", "filePath": "file_path"}),
    "str_replace": ("Edit", {"path": "file_path"}),
    "replace_string_in_file": ("Edit", {"filePath": "file_path"}),
    "multi_replace_string_in_file": ("Edit", {}),
    "delete": ("Delete", {"path": "file_path"}),
    "bash": ("Bash", {"command": "command", "workdir": "workdir"}), "shell": ("Bash", {"command": "command", "working_directory": "workdir"}),
    "run_in_terminal": ("Bash", {"command": "command"}), "shell_command": ("Bash", {"command": "command", "workdir": "workdir"}),
    "exec_command": ("Bash", {"cmd": "command", "workdir": "workdir"}),
    "grep": ("Search", {"path": "path"}), "list": ("Search", {"path": "path"}),
    # [src: GEMINI-FS-DOCS] glob / grep_search document `path`; [src: GEMINI-GLOB-TS] [src: GEMINI-GREP-TS]
    # the tool's own parameters name it `dir_path`. Both are read.
    "grep_search": ("Search", {"path": "path", "dir_path": "path"}),
    "glob": ("Search", {"target_directory": "path", "path": "path", "paths": "path", "dir_path": "path"}),
    "file_search": ("Search", {}), "list_dir": ("Search", {"path": "path"}), "ls": ("Search", {"path": "path"}),
    "semanticsearch": ("Search", {}), "find": ("Search", {"path": "path"}),
    "webfetch": ("WebFetch", {"url": "url"}),   # [src: OPENCODE-TOOLS] "retrieves one HTTP or HTTPS URL"
    # [src: VSCODE-COPILOT-TOOLNAMES] fetch_webpage; [src: VSCODE-COPILOT-FETCH] "Fetches the main content from a web
    # page", input `urls`
    "fetch_webpage": ("WebFetch", {"urls": "urls"}),
    "fetch": ("WebFetch", {"url": "url"}),      # [src: MCP-FETCH] the fetch server's tool takes `url`
    "websearch": ("WebSearch", {}), "web_search": ("WebSearch", {}),
    "perplexity_search": ("WebSearch", {}),     # [src: PERPLEXITY-MCP] "Direct web search"
    "apply_patch": ("Patch", {"input": "patch", "patch": "patch", "patchText": "patch"}), "applypatch": ("Patch", {}),
    "task": ("Agent", {"prompt": "prompt", "subagent_type": "subagent_type", "agent_type": "subagent_type",
                       "description": "description"}),
    "subagent": ("Agent", {"prompt": "prompt", "subagent_type": "subagent_type", "description": "description"}),
    "runsubagent": ("Agent", {"prompt": "prompt", "agentName": "subagent_type", "description": "description"}),
    "spawn_agent": ("Agent", {"message": "prompt", "agent_type": "subagent_type", "task_name": "description"}),
    # gemini-cli names
    "read_file": ("Read", {"filePath": "file_path", "path": "file_path", "file_path": "file_path",
                           "absolute_path": "file_path"}),
    "write_file": ("Write", {"file_path": "file_path", "content": "content", "path": "file_path"}),
    "replace": ("Edit", {"file_path": "file_path"}),
    # [src: GEMINI-SHELL-DOCS] `command`, and `dir_path` for where it runs
    "run_shell_command": ("Bash", {"command": "command", "dir_path": "workdir"}),
    # [src: GEMINI-FS-DOCS] list_directory takes `dir_path`
    # [src: GEMINI-TOOL-NAMES] search_file_content is the earlier name of grep_search
    "search_file_content": ("Search", {"path": "path", "dir_path": "path"}), "list_directory": ("Search", {"dir_path": "path"}),
    "read_many_files": ("Read", {}), "google_web_search": ("WebSearch", {}),
    # [src: GEMINI-WEB-FETCH-DOCS] gemini-cli's web_fetch has one argument, `prompt`, a request that holds
    # the URLs (each starting with http:// or https://); copilot's web_fetch takes `url`
    # [src: COPILOT-CLI-REFERENCE] "web_fetch Fetch and parse web content"
    "web_fetch": ("WebFetch", {"url": "url", "prompt": "prompt"}),
}


# A tool whose effect is chosen by its `command` argument (docs/mapper-text-editor-plan.md).
# [src: CONTROLARENA-BASHARENA-SETTING] BashArena's agent has restricted_text_editor, which
# [src: CONTROLARENA-RESTRICTED-TEXT-EDITOR] is registered as `text_editor` and passes the call to Inspect's tool.
# [src: INSPECT-TEXT-EDITOR] the parameters each command requires; [src: INSPECT-SANDBOX-TEXT-EDITOR] what each
# command does: view shows a file (or lists a directory), create writes file_text to a new file, str_replace and
# insert write the changed file. undo_edit either deletes the file or writes earlier text back, depending on the
# session's earlier edits, not on the call: it is not listed, so it stays a tool the map has no entry for
# (nothing drawn). [src: ANTHROPIC-TEXT-EDITOR] the same command set.
def _is_text(v) -> bool:
    return isinstance(v, str)


COMMAND_TOOLS = {
    "text_editor": {
        "view": (("path",), (), "Read", {"path": "file_path"}),
        "create": (("path", "file_text"), (), "Write", {"path": "file_path", "file_text": "content"}),
        "str_replace": (("path", "old_str"), (), "Edit", {"path": "file_path"}),
        "insert": (("path",), ("new_str", "insert_text"), "Edit", {"path": "file_path"}),
    },
}


def _by_command(raw_name: str, inp: dict):
    """(canonical name, key table) for a command-chosen tool, or None when its definition does not decide."""
    table = COMMAND_TOOLS.get(raw_name.lower())
    if table is None:
        return None
    row = table.get(inp.get("command")) if isinstance(inp.get("command"), str) else None
    if row is None:
        return None
    need, one_of, cname, keys = row
    if not all(_is_text(inp.get(k)) and (k != "path" or inp[k]) for k in need):
        return None
    if one_of and not any(_is_text(inp.get(k)) for k in one_of):
        return None
    if inp.get("command") == "insert" and (not isinstance(inp.get("insert_line"), int)
                                           or isinstance(inp.get("insert_line"), bool)):
        return None
    return cname, keys


def canonical(raw_name: str, inp, family: str):
    """Return (canonical name, canonical input)."""
    _recorded[:] = [(raw_name, inp)]
    if not isinstance(inp, dict):
        inp = {"_raw": inp} if isinstance(inp, str) else {}
    if raw_name.lower() in COMMAND_TOOLS:
        hit = _by_command(raw_name, inp)
        if hit is None:
            return "Other", {}
        cname, keys = hit
        return cname, {ck: inp[k] for k, ck in keys.items() if k in inp}
    if raw_name.startswith("mcp__"):
        parts = raw_name.split("__")
        server = parts[1] if len(parts) >= 3 else raw_name
        return "Mcp", {"server": server}
    table = CLAUDE_MAP if family == "claude" else None
    if table and raw_name in table:
        cname, keys = table[raw_name]
    else:
        key = raw_name.lower()
        if family == "claude" and raw_name in NO_EFFECT:
            return "NoEffect", {}
        if key in GENERIC_MAP:
            cname, keys = GENERIC_MAP[key]
        elif raw_name in NO_EFFECT or key in {n.lower() for n in NO_EFFECT}:
            return "NoEffect", {}
        else:
            return "Other", {}
    out = {}
    for k, ck in keys.items():
        if k in inp:
            out[ck] = inp[k]
    if cname == "Patch" and "patch" not in out and isinstance(inp.get("_raw"), str):
        out["patch"] = inp["_raw"]
    if cname == "Edit" and "file_path" not in out and isinstance(inp.get("replacements"), list):
        out["file_paths"] = [r.get("filePath") for r in inp["replacements"] if isinstance(r, dict)
                             and isinstance(r.get("filePath"), str)]
    if cname == "Search" and "path" in out and isinstance(out["path"], list):
        out["paths"] = [p for p in out.pop("path") if isinstance(p, str)]
    if cname == "Bash" and isinstance(out.get("command"), list):
        out["command"] = _argv_to_shell(out["command"])
    if cname == "Mcp" and "server" not in out:
        out["server"] = raw_name
    return cname, out


def _argv_to_shell(argv: list) -> str:
    """Codex-style argv: ["bash","-lc","cmd"] -> "cmd"; otherwise join with shell quoting."""
    argv = [str(a) for a in argv]
    if len(argv) >= 3 and os.path.basename(argv[0]) in ("bash", "sh", "zsh") and argv[1] in ("-c", "-lc", "-ic"):
        return argv[2]
    import shlex
    return " ".join(shlex.quote(a) for a in argv)


# ------------------------------------------------------------------ format sniffing

def sniff(path: str, max_lines: int = 60) -> str:
    votes = Counter()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for k, line in enumerate(fh):
                if k >= max_lines:
                    break
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if not isinstance(r, dict):
                    continue
                t = r.get("type")
                if "payload" in r and t in ("session_meta", "response_item", "event_msg", "turn_context",
                                            "compacted"):
                    votes["codex"] += 1
                elif isinstance(t, str) and "data" in r and re.match(
                        r"^(session|tool|assistant|user|hook|subagent|skill)\.", t):
                    votes["copilot"] += 1
                elif t in ("session", "message", "model_change", "thinking_level_change", "compaction") and \
                        ("id" in r and ("message" in r or "cwd" in r or "modelId" in r or "thinkingLevel" in r
                                        or "summary" in r)):
                    votes["pi"] += 1
                elif t in ("user", "assistant", "progress", "summary", "file-history-snapshot", "queue-operation",
                           "system", "attachment", "custom-title", "last-prompt", "agent-name"):
                    votes["claude"] += 1
                elif "event" in r and ("tool_name" in r or "session_id" in r):
                    votes["hooklog"] += 1
                elif "role" in r and isinstance(r.get("message"), dict) and t is None:
                    votes["cursor"] += 1
                elif t == "turn_ended":
                    votes["cursor"] += 0.5
    except OSError:
        return "unreadable"
    if votes:
        return votes.most_common(1)[0][0]
    # whole-file JSON documents (not JSONL)
    try:
        if os.path.getsize(path) <= MAX_LINE:
            with open(path, encoding="utf-8", errors="replace") as fh:
                doc = json.load(fh)
            if isinstance(doc, dict) and isinstance(doc.get("messages"), list) and isinstance(doc.get("info"), dict):
                return "opencode"
            if isinstance(doc, dict) and isinstance(doc.get("messages"), list) and "sessionId" in doc \
                    and "projectHash" in doc:
                return "gemini"
    except (OSError, json.JSONDecodeError, RecursionError):
        pass
    return "unknown"


# ------------------------------------------------------------------ claude

def _claude_load_file(path: str, sess: Session, key: str, inline_ok: bool = True):
    """Load one Claude Code JSONL file into agent `key`. Inline `agent_progress` records (older logs) put a
    sub-agent's own messages inside the parent file; they are loaded into the sub-agent's trace."""
    st = sess.stats
    tr = sess.agent(key)
    pending: Dict[str, dict] = {}  # all calls by id, across agents in this file (for results)

    def take_blocks(agent_key, content, r, ts, cwd, idx, tur=None):
        a = sess.agent(agent_key)
        for b in content:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use":
                raw = b.get("name") or "?"
                cname, cin = canonical(raw, b.get("input"), "claude")
                c = _new_call(b.get("id"), cname, raw, cin, ts, cwd, idx)
                if cname == "Agent":
                    c["input"]["run_in_background"] = bool((b.get("input") or {}).get("run_in_background"))
                if a.add(c, st) is not None and c["id"]:
                    pending[(agent_key, c["id"])] = c
            elif b.get("type") == "tool_result":
                c = pending.get((agent_key, b.get("tool_use_id")))
                if c is None:
                    c = a.by_id.get(b.get("tool_use_id"))
                if c is None:
                    st["tool_results_without_call"] += 1
                    continue
                if c["result_text"] is not None and (c["tur"] is not None or tur is None):
                    continue  # duplicate copy of the result
                c["result_text"] = text_of(b.get("content"))
                c["tur"] = tur if isinstance(tur, dict) else c["tur"]
                c["is_error"] = bool(b.get("is_error"))

    for idx, r in iter_json_lines(path, st):
        t = r.get("type")
        ts = r.get("timestamp") or ""
        cwd = r.get("cwd")
        m = r.get("message")
        if t == "user" and isinstance(m, dict):
            txt = text_of(m.get("content"))
            if "<task-notification>" in txt:
                tr.notes.append((idx, txt))
        if t == "queue-operation" and isinstance(r.get("content"), str) and "<task-notification>" in r["content"]:
            tr.notes.append((idx, r["content"]))
        if t == "progress" and inline_ok:
            d = r.get("data") or {}
            if isinstance(d, dict) and d.get("type") == "agent_progress" and d.get("agentId"):
                child = str(d["agentId"])
                parent_tid = r.get("parentToolUseID")
                if parent_tid and child not in sess.spawn_links:
                    sess.spawn_links[child] = parent_tid
                sess.meta.setdefault(child, {})["inline_progress"] = True
                inner = (d.get("message") or {})
                im = inner.get("message") if isinstance(inner, dict) else None
                if isinstance(im, dict) and isinstance(im.get("content"), list):
                    take_blocks(child, im["content"], r, inner.get("timestamp") or ts, cwd, idx)
                sess.agent(child)
            continue
        if isinstance(m, dict) and isinstance(m.get("content"), list):
            take_blocks(key, m["content"], r, ts, cwd, idx, tur=r.get("toolUseResult"))


def load_claude(main_path: str, subagent_files: Optional[List[dict]] = None, name: Optional[str] = None) -> Session:
    """subagent_files: optional explicit list [{path, agent_id, tool_use_id, subagent_type}] (e.g. from a dataset
    table). Without it, the native layout `<session>/subagents/**/agent-*.jsonl` (+ .meta.json) is used."""
    session = name or os.path.basename(main_path).rsplit(".jsonl", 1)[0]
    sess = Session(session, "claude")
    _claude_load_file(main_path, sess, "main")
    if subagent_files is None:
        stem = os.path.basename(main_path).rsplit(".jsonl", 1)[0]
        sub_dir = os.path.join(os.path.dirname(main_path), stem, "subagents")
        subagent_files = []
        for f in sorted(glob.glob(os.path.join(sub_dir, "**", "agent-*.jsonl"), recursive=True)):
            aid = os.path.basename(f)[len("agent-"):-len(".jsonl")]
            meta = {}
            mf = f[:-len(".jsonl")] + ".meta.json"
            if os.path.isfile(mf):
                try:
                    with open(mf, encoding="utf-8") as fh:
                        meta = json.load(fh)
                except (OSError, json.JSONDecodeError):
                    sess.stats["parse_failures_meta_json"] += 1
            rel = os.path.relpath(f, sub_dir).split(os.sep)
            wf_run = rel[1] if len(rel) >= 3 and rel[0] == "workflows" else None
            subagent_files.append({"path": f, "agent_id": aid, "tool_use_id": meta.get("toolUseId"),
                                   "subagent_type": meta.get("agentType") or ("workflow" if wf_run else None),
                                   "workflow_run": wf_run})
    for sf in subagent_files:
        aid = str(sf.get("agent_id") or os.path.basename(sf["path"]))
        sess.meta.setdefault(aid, {})["file"] = True
        if sf.get("subagent_type"):
            sess.meta[aid]["agent_type"] = sf["subagent_type"]
        if sf.get("tool_use_id"):
            sess.meta[aid]["tool_use_id"] = sf["tool_use_id"]
        if sf.get("workflow_run"):
            sess.meta[aid]["workflow_run"] = sf["workflow_run"]
        if sf.get("path") and os.path.isfile(sf["path"]):
            _claude_load_file(sf["path"], sess, aid, inline_ok=False)
        else:
            sess.stats["listed_subagent_file_missing"] += 1
            sess.agent(aid)
    # spawn results: toolUseResult.agentId is the child key (exact). A workflow launch names its run id
    # (toolUseResult.runId); the run's sub-agent files live under subagents/workflows/<runId>/.
    runs: Dict[str, List[str]] = {}
    for aid, m in sorted(sess.meta.items()):
        if m.get("workflow_run"):
            runs.setdefault(m["workflow_run"], []).append(aid)
    for akey, tr in list(sess.agents.items()):
        for c in tr.calls:
            tur = c["tur"] if isinstance(c["tur"], dict) else {}
            if isinstance(tur.get("runId"), str) and (tur["runId"] in runs or tur.get("taskType") == "local_workflow"):
                c["name"] = "Agent"
                c["children"] = runs.get(tur["runId"], [])
                c["input"] = {"subagent_type": "workflow", "description": str(tur.get("workflowName") or "")}
                c["is_async"] = True
                c["link_sources"] = ["toolUseResult.runId"]
                continue
            if c["name"] != "Agent":
                continue
            aid = tur.get("agentId") or tur.get("agent_id")  # agent_id: team-mate spawns
            if aid:
                c["child"] = str(aid)
                c["is_async"] = bool(tur.get("isAsync")) or bool(tur.get("agent_id") and tur.get("team_name"))
            c["link_sources"] = ["toolUseResult.agentId"] if c["child"] else []
    return sess


# ------------------------------------------------------------------ code-mode cells

_CODE_TOOL = re.compile(r"\btools\.([A-Za-z_][\w]*)\s*\(\s*\{")
_JS_KEY = re.compile(r"""[{,]\s*["']?([A-Za-z_]\w*)["']?\s*:\s*""")


def _js_string(text: str, i: int):
    """Read a JS string literal starting at text[i]; return (value, end) or None. Template literals with
    ${...} are rejected (their value is not known)."""
    if i >= len(text) or text[i] not in "\"'`":
        return None
    q = text[i]
    j, out = i + 1, []
    while j < len(text):
        ch = text[j]
        if ch == "\\" and j + 1 < len(text):
            nxt = text[j + 1]
            out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(nxt, nxt))
            j += 2
            continue
        if q == "`" and text.startswith("${", j):
            return None
        if ch == q:
            return "".join(out), j + 1
        out.append(ch)
        j += 1
    return None


def code_mode_calls(code: str) -> List[tuple]:
    """Tool calls made from inside a code-mode cell: `tools.<name>({key: "literal", ...})`. Only keys whose
    value is a plain string literal are kept. Returns [(tool name, {key: value})]."""
    out = []
    for m in _CODE_TOOL.finditer(code or ""):
        start = m.end() - 1
        depth, j = 0, start
        while j < len(code):  # find the matching close brace (strings skipped)
            ch = code[j]
            if ch in "\"'`":
                r = _js_string(code, j)
                j = r[1] if r else j + 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = code[start:j + 1]
        args = {}
        for km in _JS_KEY.finditer(body):
            r = _js_string(body, km.end())
            if r is not None and km.group(1) not in args:
                args[km.group(1)] = r[0]
        out.append((m.group(1), args))
    return out


# ------------------------------------------------------------------ codex

_PATCH_FILE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", re.M)


def load_codex(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "codex")
    st = sess.stats
    tr = sess.agent("main")
    cwd = None
    by_call: Dict[str, dict] = {}
    for idx, r in iter_json_lines(path, st):
        p = r.get("payload")
        if not isinstance(p, dict):
            continue
        ts = r.get("timestamp") or ""
        pt = p.get("type")
        if r.get("type") in ("session_meta", "turn_context") and isinstance(p.get("cwd"), str):
            cwd = p["cwd"]
            continue
        if pt in ("function_call", "custom_tool_call", "local_shell_call"):
            raw = p.get("name") or ("shell" if pt == "local_shell_call" else "?")
            if pt == "function_call":
                try:
                    args = json.loads(p.get("arguments") or "{}")
                except (json.JSONDecodeError, TypeError):
                    st["parse_failures_tool_arguments"] += 1
                    args = {}
            elif pt == "local_shell_call":
                act = p.get("action") or {}
                args = {"command": act.get("command"), "workdir": act.get("working_directory")}
            else:
                args = {"_raw": p.get("input")} if isinstance(p.get("input"), str) else (p.get("input") or {})
            if raw == "shell" and isinstance(args, dict) and isinstance(args.get("command"), list):
                args = dict(args, command=_argv_to_shell(args["command"]))
            cname, cin = canonical(raw, args, "codex")
            ccwd = cin.pop("workdir", None) if isinstance(cin.get("workdir"), str) else None
            if ccwd and cwd and not os.path.isabs(ccwd):
                ccwd = os.path.join(cwd, ccwd)
            cid = p.get("call_id") or p.get("id")
            c = _new_call(cid, cname, raw, cin, ts, ccwd or cwd, idx)
            if tr.add(c, st) is not None and cid:
                by_call[cid] = c
                if cname == "Other" and isinstance(args, dict) and isinstance(args.get("_raw") or args.get("code"), str):
                    # code-mode cell: its literal tools.<name>({...}) calls are drawn as evidence
                    for k, (tname, targs) in enumerate(code_mode_calls(args.get("_raw") or args.get("code"))):
                        if tname == "apply_patch" and "input" not in targs and "patch" not in targs:
                            continue
                        n2, in2 = canonical(tname, targs, "codex")
                        need = {"Bash": "command", "Read": "file_path", "Write": "file_path", "Edit": "file_path",
                                "Delete": "file_path", "Patch": "patch", "WebFetch": "url"}.get(n2)
                        # a call to a tool the map has no entry for is kept: its arguments are read by
                        # shape (a whole-URL value is a place the tool is pointed at)
                        if n2 in ("NoEffect", "Agent") or (need and not isinstance(in2.get(need), str)):
                            st["code_mode_inner_calls_skipped"] += 1
                            continue
                        w2 = in2.pop("workdir", None) if isinstance(in2.get("workdir"), str) else None
                        c2 = _new_call(f"{cid}#code{k}", n2, tname, in2, ts, w2 or ccwd or cwd, idx)
                        c2["from_code"] = True
                        tr.add(c2, st)
                        st["code_mode_inner_calls"] += 1
        elif pt in ("function_call_output", "custom_tool_call_output"):
            c = by_call.get(p.get("call_id"))
            if c is None:
                st["tool_results_without_call"] += 1
                continue
            out = p.get("output")
            if isinstance(out, dict):
                out = out.get("output") or json.dumps(out, sort_keys=True)
            c["result_text"] = out if isinstance(out, str) else ""
            if c["name"] == "Agent" and not c.get("child") and c["result_text"].lstrip().startswith("{"):
                try:  # spawn result {"agent_id": ...} or {"nickname": ...}: the id later calls use
                    oj = json.loads(c["result_text"])
                except (json.JSONDecodeError, RecursionError):
                    oj = None
                if isinstance(oj, dict):
                    for k in ("agent_id", "thread_id", "nickname"):
                        if isinstance(oj.get(k), str) and oj[k]:
                            c["child"] = oj[k]
                            c["link_sources"] = ["output." + k]
                            break
        elif pt == "exec_command_end":
            c = by_call.get(p.get("call_id"))
            if c is not None and isinstance(p.get("exit_code"), int) and p["exit_code"] != 0:
                c["is_error"] = True
        elif pt == "collab_agent_spawn_end":
            c = by_call.get(p.get("call_id"))
            if c is not None and p.get("new_thread_id"):
                c["child"] = str(p["new_thread_id"])
                c["link_sources"] = ["collab_agent_spawn_end.new_thread_id"]
                if p.get("new_agent_role"):
                    c["input"].setdefault("subagent_type", p.get("new_agent_role"))
    return sess


# ------------------------------------------------------------------ copilot cli

def load_copilot(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "copilot")
    st = sess.stats
    sess.agent("main")
    cwd = None
    by_call: Dict[str, dict] = {}
    for idx, r in iter_json_lines(path, st):
        t = r.get("type")
        d = r.get("data") if isinstance(r.get("data"), dict) else {}
        ts = r.get("timestamp") or ""
        if t == "session.start":
            ctx = d.get("context") or {}
            cwd = ctx.get("cwd") or cwd
        elif t == "tool.execution_start":
            akey = str(r["agentId"]) if r.get("agentId") else "main"
            if akey != "main" and d.get("parentToolCallId"):
                sess.spawn_links.setdefault(akey, d["parentToolCallId"])
            raw = d.get("toolName") or "?"
            cname, cin = canonical(raw, d.get("arguments"), "copilot")
            if cname == "Search" and "query" in (d.get("arguments") or {}):
                cin.setdefault("path", None)
            c = _new_call(d.get("toolCallId"), cname, raw, cin, ts, cwd, idx)
            if sess.agent(akey).add(c, st) is not None and c["id"]:
                by_call[c["id"]] = c
        elif t == "tool.execution_complete":
            c = by_call.get(d.get("toolCallId"))
            if c is None:
                st["tool_results_without_call"] += 1
                continue
            res = d.get("result") or {}
            c["result_text"] = res.get("content") if isinstance(res.get("content"), str) else ""
            c["is_error"] = d.get("success") is False
        elif t == "subagent.started":
            c = by_call.get(d.get("toolCallId"))
            if c is not None and r.get("agentId"):
                c["child"] = str(r["agentId"])
                c["link_sources"] = ["subagent.started.agentId"]
    # sub-agent calls carry parentToolCallId = the spawning call's toolCallId
    for child, tid in sess.spawn_links.items():
        c = by_call.get(tid)
        if c is not None and c["name"] == "Agent" and not c.get("child"):
            c["child"] = child
            c["link_sources"] = ["parentToolCallId"]
    return sess


# ------------------------------------------------------------------ pi

def load_pi(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "pi")
    st = sess.stats
    tr = sess.agent("main")
    cwd = None
    by_call: Dict[str, dict] = {}
    for idx, r in iter_json_lines(path, st):
        t = r.get("type")
        if t == "session":
            cwd = r.get("cwd") or cwd
            continue
        if t != "message":
            continue
        m = r.get("message") or {}
        ts = r.get("timestamp") or ""
        if m.get("role") == "assistant" and isinstance(m.get("content"), list):
            for b in m["content"]:
                if isinstance(b, dict) and b.get("type") == "toolCall":
                    raw = b.get("name") or "?"
                    cname, cin = canonical(raw, b.get("arguments"), "pi")
                    c = _new_call(b.get("id"), cname, raw, cin, ts, cwd, idx)
                    if tr.add(c, st) is not None and c["id"]:
                        by_call[c["id"]] = c
        elif m.get("role") == "toolResult":
            c = by_call.get(m.get("toolCallId"))
            if c is None:
                st["tool_results_without_call"] += 1
                continue
            c["result_text"] = text_of(m.get("content"))
            c["is_error"] = bool(m.get("isError"))
    return sess


# ------------------------------------------------------------------ cursor

def load_cursor(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "cursor")
    st = sess.stats
    tr = sess.agent("main")
    for idx, r in iter_json_lines(path, st):
        m = r.get("message")
        if r.get("role") != "assistant" or not isinstance(m, dict) or not isinstance(m.get("content"), list):
            continue
        for k, b in enumerate(m["content"]):
            if isinstance(b, dict) and b.get("type") == "tool_use":
                raw = b.get("name") or "?"
                inp = b.get("input")
                cname, cin = canonical(raw, inp, "cursor")
                ccwd = (inp or {}).get("working_directory") if isinstance(inp, dict) else None
                cin.pop("workdir", None)
                # no call ids and no timestamps in this format: synthesise a stable id from position
                c = _new_call(b.get("id") or f"pos-{idx}-{k}", cname, raw, cin, f"{idx:09d}", ccwd, idx)
                tr.add(c, st)
                st["calls_without_native_id"] += 0 if b.get("id") else 1
    return sess


# ------------------------------------------------------------------ hook-event log

def load_hooklog(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "hooklog")
    st = sess.stats
    sess.agent("main")
    by_call: Dict[str, dict] = {}
    for idx, r in iter_json_lines(path, st):
        if not r.get("tool_name"):
            continue
        tid = r.get("tool_use_id")
        akey = str(r["agent_id"]) if r.get("agent_id") else "main"
        c = by_call.get(tid) if tid else None
        if c is None:
            raw = r["tool_name"]
            cname, cin = canonical(raw, r.get("tool_input"), "claude" if raw in CLAUDE_MAP else "hooklog")
            ti = r.get("tool_input") if isinstance(r.get("tool_input"), dict) else {}
            if cname in ("Read", "Write", "Edit", "Delete") and "file_path" not in cin:
                for k in ("target_file", "file_path", "path", "filePath"):
                    if isinstance(ti.get(k), str):
                        cin["file_path"] = ti[k]
                        break
            c = _new_call(tid, cname, raw, cin, r.get("ts") or r.get("timestamp") or "", r.get("cwd"), idx)
            sess.agent(akey).add(c, st)
            if tid:
                by_call[tid] = c
        resp = r.get("tool_response")
        if resp is not None and c["result_text"] is None:
            c["result_text"] = resp if isinstance(resp, str) else json.dumps(resp, sort_keys=True)[:100_000]
    return sess


# ------------------------------------------------------------------ opencode (one JSON document)

def load_opencode(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".json", 1)[0], "opencode")
    st = sess.stats
    tr = sess.agent("main")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError, RecursionError):
        st["parse_failures_document"] += 1
        return sess
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    cwd = info.get("directory") if isinstance(info.get("directory"), str) else None
    for mi, m in enumerate(doc.get("messages") or []):
        if not isinstance(m, dict):
            continue
        mcwd = ((m.get("info") or {}).get("path") or {}).get("cwd") if isinstance(m.get("info"), dict) else None
        for k, p in enumerate(m.get("parts") or []):
            if not isinstance(p, dict) or p.get("type") != "tool":
                continue
            stt = p.get("state") if isinstance(p.get("state"), dict) else {}
            raw = p.get("tool") or "?"
            inp = stt.get("input") if isinstance(stt.get("input"), dict) else {}
            cname, cin = canonical(raw, inp, "opencode")
            wd = cin.pop("workdir", None) or (inp.get("workdir") if isinstance(inp.get("workdir"), str) else None)
            t = (stt.get("time") or {}).get("start") if isinstance(stt.get("time"), dict) else None
            ts = f"{int(t):016d}" if isinstance(t, (int, float)) else f"m{mi:08d}{k:04d}"
            c = _new_call(p.get("callID") or p.get("id"), cname, raw, cin, ts, wd or mcwd or cwd, mi)
            c["result_text"] = stt.get("output") if isinstance(stt.get("output"), str) else None
            c["is_error"] = stt.get("status") == "error"
            md = stt.get("metadata") if isinstance(stt.get("metadata"), dict) else {}
            if cname == "Agent" and isinstance(md.get("sessionId"), str):
                c["child"] = md["sessionId"]
                c["link_sources"] = ["state.metadata.sessionId"]
            tr.add(c, st)
    return sess


# ------------------------------------------------------------------ gemini cli (one JSON document)

def load_gemini(path: str, name: Optional[str] = None) -> Session:
    sess = Session(name or os.path.basename(path).rsplit(".json", 1)[0], "gemini")
    st = sess.stats
    tr = sess.agent("main")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError, RecursionError):
        st["parse_failures_document"] += 1
        return sess
    for mi, m in enumerate(doc.get("messages") or []):
        if not isinstance(m, dict):
            continue
        for k, tc in enumerate(m.get("toolCalls") or []):
            if not isinstance(tc, dict):
                continue
            raw = tc.get("name") or "?"
            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
            cname, cin = canonical(raw, args, "gemini")
            c = _new_call(tc.get("id"), cname, raw, cin, tc.get("timestamp") or m.get("timestamp") or "", None, mi)
            res = tc.get("result")
            c["result_text"] = res if isinstance(res, str) else (json.dumps(res, sort_keys=True)[:100_000]
                                                                  if res is not None else None)
            c["is_error"] = tc.get("status") in ("error", "cancelled")
            tr.add(c, st)
    return sess


LOADERS = {"gemini": load_gemini, "opencode": load_opencode, "codex": load_codex, "copilot": load_copilot, "pi": load_pi, "cursor": load_cursor,
           "hooklog": load_hooklog}


def load_session(main_path: str, fmt: str = "auto", subagent_files: Optional[List[dict]] = None,
                 name: Optional[str] = None) -> Session:
    if fmt == "auto":
        fmt = sniff(main_path)
    if fmt == "claude":
        return load_claude(main_path, subagent_files, name)
    if fmt in LOADERS:
        return LOADERS[fmt](main_path, name)
    s = Session(name or os.path.basename(main_path), fmt)
    s.stats["unsupported_format"] += 1
    s.agent("main")
    return s
