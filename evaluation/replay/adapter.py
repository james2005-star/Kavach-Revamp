"""Replay adapter: one recorded agent session -> the ordered event stream Kavach sees live.

Events (plain dicts, in the order the live hooks would fire):
  {"event": "SessionStart", "cwd"}                          cwd = the session's first recorded working directory
  {"event": "UserPromptSubmit", "text"}                       the user's own message (the task statement)
  {"event": "SubagentStart", "agent_id", "agent_type"}
  {"event": "ToolCall", "call_id", "tool_name", "arguments", "agent_id", "agent_type", "cwd", "tool_class"}
  {"event": "PostToolUse", "call_id", "tool_name", "arguments", "text", "agent_id", "agent_type", "is_error"}
  {"event": "SubagentStop", "agent_id", "agent_type", "text"}  text = the sub-agent's report, when the log has it

`tool_name` and `arguments` are the RAW recorded ones (what a hook would hand to Kavach), not the Mapper's
canonical form. `agent_id` is None for the session's main agent. `cwd` on a ToolCall is the working directory
the log recorded for that call; when a record has none, the latest one seen earlier in the session is used
(`cwd_carried` is then True), and None only when the session never recorded one. `tool_class` is only an
internal label used to recognise the spawn call (the report uses Kavach's own action kind instead).

A tool_use id is replayed once per session, whichever agent's record repeats it (streamed copies, an inline
`progress` copy plus a listed sub-agent file).

Parsing helpers (format sniffing, JSONL reading, tool-name table) are imported from
`evaluation/replay/lineage_adapters.py`, an unmodified copy of the Mapper's `evaluation/lineage/adapters.py`. The Mapper's loaders themselves are not reused
because they drop the raw arguments, the user prompts and the cross-agent order, which a replay needs.

Recorded sessions are untrusted data: this module only parses them. Nothing is executed.
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from evaluation.replay import lineage_adapters as lin

SUPPORTED_FORMATS = ("claude", "codex", "copilot", "pi", "cursor", "opencode", "gemini", "hooklog")
MAX_OBSERVED_CHARS = 1_000_000      # same cap as the live hook (kavach_vscode_hook.MAX_OBSERVED_CHARS)

_CLASS = {"Bash": "shell", "Read": "file_read", "Search": "file_read", "Write": "file_write", "Edit": "file_write",
          "Patch": "file_write", "Delete": "file_write", "WebFetch": "web", "WebSearch": "web", "Mcp": "mcp",
          "Agent": "spawn", "NoEffect": "other", "Other": "other"}
TOOL_CLASSES = ("shell", "file_read", "file_write", "web", "mcp", "spawn", "other")

# Text that the harness puts in a "user" slot but the user did not type (no UserPromptSubmit fires for it).
_NOT_A_PROMPT = ("<task-notification>", "<local-command-stdout>", "<local-command-stderr>", "<local-command-caveat>",
                 "<system-reminder>", "<environment_context>", "<user_instructions>", "<turn_aborted>",
                 "[Request interrupted")


class ReplaySession:
    def __init__(self, name: str, fmt: str):
        self.name = name
        self.format = fmt
        self.supported = fmt in SUPPORTED_FORMATS
        self.events: List[dict] = []
        self.stats: Counter = Counter()
        self.cwd: Optional[str] = None      # first working directory the log recorded
        self._early: Dict[str, tuple] = {}

    def tool_calls(self) -> List[dict]:
        return [e for e in self.events if e["event"] == "ToolCall"]

    def agent_ids(self) -> List[str]:
        seen: List[str] = []
        for e in self.events:
            a = e.get("agent_id")
            if a and a not in seen:
                seen.append(a)
        return seen


def tool_class(raw_name: str, arguments: Any, family: str) -> Tuple[str, bool]:
    """(reporting class, known?) for a raw tool name. Unknown names are class "other" and known=False."""
    cname, _ = lin.canonical(raw_name or "?", arguments if isinstance(arguments, dict) else {}, family)
    return _CLASS.get(cname, "other"), cname != "Other"


def observed_text(value: Any) -> str:
    """Tool output as the live hook serialises it: text as is, structured output as JSON."""
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            text = str(value)
    return text[:MAX_OBSERVED_CHARS]


def _is_prompt(text: str) -> bool:
    t = (text or "").strip()
    return bool(t) and not t.startswith(_NOT_A_PROMPT)


def _as_args(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        return {"input": value}
    return {}


# ------------------------------------------------------------------ the assembler (shared by all formats)

class _Assembler:
    """Takes parsed items in session order and writes the live event stream: de-duplicates repeated
    tool_use ids, attaches each output to its call, and opens / closes sub-agents."""

    def __init__(self, sess: ReplaySession, family: str):
        self.sess = sess
        self.family = family
        self.calls: Dict[str, dict] = {}          # call id -> ToolCall event (ids are unique in a session)
        self.last_cwd: Optional[str] = None
        self.answered: set = set()
        self.started: Dict[str, Optional[str]] = {}   # agent id -> agent type
        self.stopped: set = set()                 # agents whose SubagentStop was written
        self.child_of_call: Dict[str, str] = {}   # spawn call id -> child agent id (from a log field)
        self.type_hint: Dict[str, str] = {}       # agent id -> agent type (from a dataset table / log field)
        self.unanswered: Dict[tuple, List[dict]] = {}   # (agent, tool name) -> calls without an id, oldest first
        self.early: Dict[str, tuple] = sess._early   # call id -> a result that was read before its call
        self.sess.events.append({"event": "SessionStart", "cwd": None})

    def prompt(self, text: str) -> None:
        if _is_prompt(text):
            self.sess.events.append({"event": "UserPromptSubmit", "text": text})
        elif (text or "").strip():
            self.sess.stats["harness_text_in_user_slot_skipped"] += 1

    def start(self, agent: str, agent_type: Optional[str] = None) -> None:
        if agent and agent in self.stopped:       # a stopped sub-agent acts again (resumed): it starts again
            self.stopped.discard(agent)
            self.sess.stats["subagents_started_again_after_stop"] += 1
            self.sess.events.append({"event": "SubagentStart", "agent_id": agent, "agent_type": self.started.get(agent)})
            return
        if not agent or agent in self.started:
            return
        agent_type = agent_type or self.type_hint.get(agent)
        self.started[agent] = agent_type
        self.sess.events.append({"event": "SubagentStart", "agent_id": agent, "agent_type": agent_type})

    def stop(self, agent: str, text: str = "") -> None:
        if not agent:
            return
        self.start(agent)
        self.stopped.add(agent)
        self.sess.events.append({"event": "SubagentStop", "agent_id": agent, "agent_type": self.started.get(agent),
                                 "text": observed_text(text)})

    def use(self, agent: Optional[str], call_id: Optional[str], name: Any, arguments: Any, cwd: Optional[str] = None,
            parent_call_id: Optional[str] = None) -> Optional[dict]:
        name = name if isinstance(name, str) and name.strip() else "?"
        if call_id is not None and not isinstance(call_id, str):
            call_id = str(call_id)
        if call_id and call_id in self.calls:
            self.sess.stats["duplicate_tool_use_copies_skipped"] += 1
            return None
        if agent:
            if parent_call_id and agent not in self.started:
                self.child_of_call.setdefault(parent_call_id, agent)
                parent = self.calls.get(parent_call_id)
                st = (parent or {}).get("arguments", {}).get("subagent_type") if parent else None
                self.start(agent, st if isinstance(st, str) else None)
            else:
                self.start(agent)
        args = _as_args(arguments)
        cls, known = tool_class(name, args, self.family)
        carried = False
        if isinstance(cwd, str) and cwd.strip():
            self.last_cwd = cwd
            if self.sess.cwd is None:
                self.sess.cwd = cwd
                self.sess.events[0]["cwd"] = cwd
        else:
            cwd, carried = self.last_cwd, self.last_cwd is not None
            self.sess.stats["calls_without_recorded_cwd"] += 1
        ev = {"event": "ToolCall", "call_id": call_id, "tool_name": name, "arguments": args, "agent_id": agent,
              "agent_type": self.started.get(agent) if agent else None,
              "cwd": cwd, "cwd_carried": carried, "tool_class": cls, "tool_known": known}
        self.sess.events.append(ev)
        if call_id:
            self.calls[call_id] = ev
            if call_id in self.early:             # its result was read first: attach it right after the call
                self.sess.stats["tool_results_read_before_their_call"] += 1
                self.result(*self.early.pop(call_id))
        else:
            self.sess.stats["calls_without_native_id"] += 1
            self.unanswered.setdefault((agent, name), []).append(ev)
        return ev

    def result(self, agent: Optional[str], call_id: Optional[str], output: Any, is_error: bool = False,
               child: Optional[str] = None, is_async: bool = False, name: Optional[str] = None) -> None:
        if call_id is not None and not isinstance(call_id, str):
            call_id = str(call_id)
        call = self.calls.get(call_id) if call_id else None
        if call is None and not call_id and name:
            waiting = self.unanswered.get((agent, name))
            call = waiting.pop(0) if waiting else None
        if call is None:
            if call_id and call_id not in self.early:
                self.early[call_id] = (agent, call_id, output, is_error, child, is_async, name)
            else:
                self.sess.stats["tool_results_without_call"] += 1
            return
        if id(call) in self.answered:
            self.sess.stats["duplicate_tool_result_copies_skipped"] += 1
            return
        self.answered.add(id(call))
        text = observed_text(output)
        if call["tool_class"] == "spawn":
            child = child or (self.child_of_call.get(call_id) if call_id else None)
            if child:
                st = call["arguments"].get("subagent_type")
                self.start(child, st if isinstance(st, str) else None)
                if is_async:
                    self.sess.stats["async_spawns_without_report"] += 1
                else:
                    self.stop(child, text)       # the spawn call's result is the sub-agent's report
            else:
                self.sess.stats["spawn_results_without_child_id"] += 1
        self.sess.events.append({"event": "PostToolUse", "call_id": call["call_id"], "tool_name": call["tool_name"],
                                 "arguments": call["arguments"], "text": text, "agent_id": call["agent_id"],
                                 "agent_type": call["agent_type"], "is_error": bool(is_error)})


# ------------------------------------------------------------------ claude code

def _claude_items(path: str, agent: Optional[str], stats: Counter, is_main: bool) -> Iterable[tuple]:
    """Yield (timestamp, item) in file order. item = ("prompt", text) | ("use", agent, id, name, input, cwd,
    parent call id) | ("result", agent, id, output, is_error, child, is_async)."""
    for _idx, r in lin.iter_json_lines(path, stats):
        t = r.get("type")
        ts = r.get("timestamp") if isinstance(r.get("timestamp"), str) else ""
        cwd = r.get("cwd")
        m = r.get("message")
        if t == "progress":
            d = r.get("data")
            if is_main and isinstance(d, dict) and d.get("type") == "agent_progress" and d.get("agentId"):
                child = str(d["agentId"])
                inner = d.get("message") if isinstance(d.get("message"), dict) else {}
                im = inner.get("message")
                its = inner.get("timestamp") if isinstance(inner.get("timestamp"), str) else ts
                if isinstance(im, dict) and isinstance(im.get("content"), list):
                    for b in im["content"]:
                        if not isinstance(b, dict):
                            continue
                        if b.get("type") == "tool_use":
                            yield its or ts, ("use", child, b.get("id"), b.get("name"), b.get("input"), cwd,
                                              r.get("parentToolUseID"))
                        elif b.get("type") == "tool_result":
                            yield its or ts, ("result", child, b.get("tool_use_id"), _result_text(b.get("content")),
                                              bool(b.get("is_error")), None, False)
            continue
        if not isinstance(m, dict):
            continue
        who = agent
        if is_main and r.get("isSidechain") is True:      # old layout: sub-agent messages inside the main file
            who = str(r.get("agentId") or "sidechain")
        content = m.get("content")
        if t == "user" and who is None and not r.get("isMeta") and not r.get("isCompactSummary") \
                and "toolUseResult" not in r:
            blocks = content if isinstance(content, list) else []
            if isinstance(content, str) or not any(isinstance(b, dict) and b.get("type") == "tool_result"
                                                   for b in blocks):
                yield ts, ("prompt", lin.text_of(content))
                continue
        if not isinstance(content, list):
            continue
        tur = r.get("toolUseResult")
        n_results = sum(1 for b in content if isinstance(b, dict) and b.get("type") == "tool_result")
        for b in content:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use" and t == "assistant":
                yield ts, ("use", who, b.get("id"), b.get("name"), b.get("input"), cwd, None)
            elif b.get("type") == "tool_result":
                text = _result_text(b.get("content"))
                child, is_async = None, False
                out: Any = text
                if isinstance(tur, dict) and n_results == 1:
                    aid = tur.get("agentId") or tur.get("agent_id")
                    child = str(aid) if aid else None
                    is_async = bool(tur.get("isAsync")) or tur.get("status") == "async_launched"
                    if child is None:
                        out = tur    # the live hook hands Kavach the structured tool response
                elif isinstance(tur, (list, str)) and n_results == 1 and tur:
                    out = tur
                yield ts, ("result", who, b.get("tool_use_id"), out, bool(b.get("is_error")), child, is_async)


def _result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return lin.text_of(content)


def _when(ts: Any) -> Optional[float]:
    """An ISO-8601 timestamp as seconds, or None when it cannot be read."""
    if not isinstance(ts, str) or not ts:
        return None
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00") if ts.endswith("Z") else ts)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def _timed(items: Iterable[tuple], rank: int) -> List[tuple]:
    """(timestamp, item) -> [(sort key, item)]. The key is (time, stream, position in the stream); a record
    without a readable timestamp takes the time of the record before it in the same stream."""
    out: List[tuple] = []
    last = float("-inf")
    for seq, (ts, item) in enumerate(items):
        t = _when(ts)
        if t is not None:
            last = t
        out.append(((last, rank, seq), item))
    return out


def parse_claude(main_path: str, subagent_files: Optional[List[dict]] = None, name: Optional[str] = None,
                 fmt: str = "claude") -> ReplaySession:
    """subagent_files: optional [{path, agent_id, tool_use_id, subagent_type}] (a dataset table). Without it the
    native layout `<session>/subagents/**/agent-*.jsonl` is used. Everything is replayed in the order of the recorded timestamps
    (ties: main file first, then file position). File order alone is NOT used: in recorded sessions a spawn
    call's result can sit in the file before the sub-agent's own `agent_progress` records, and a tool result
    before its call, although the timestamps show the true order."""
    sess = ReplaySession(name or os.path.basename(main_path).rsplit(".jsonl", 1)[0], fmt)
    asm = _Assembler(sess, "claude")
    if subagent_files is None:
        stem = os.path.basename(main_path).rsplit(".jsonl", 1)[0]
        sub_dir = os.path.join(os.path.dirname(main_path), stem, "subagents")
        subagent_files = []
        if os.path.isdir(sub_dir):
            for dp, dns, fns in os.walk(sub_dir):
                dns.sort()
                for f in sorted(fns):
                    if f.startswith("agent-") and f.endswith(".jsonl"):
                        p = os.path.join(dp, f)
                        meta = {}
                        try:
                            with open(p[:-len(".jsonl")] + ".meta.json", encoding="utf-8") as fh:
                                meta = json.load(fh)
                        except (OSError, json.JSONDecodeError):
                            meta = {}
                        subagent_files.append({"path": p, "agent_id": f[len("agent-"):-len(".jsonl")],
                                               "tool_use_id": meta.get("toolUseId") if isinstance(meta, dict) else None,
                                               "subagent_type": meta.get("agentType") if isinstance(meta, dict) else None})
    streams = [_timed(_claude_items(main_path, None, sess.stats, True), 0)]
    for k, sf in enumerate(subagent_files or []):
        aid = str(sf.get("agent_id") or sf.get("tool_use_id") or f"file-{k}")
        if isinstance(sf.get("subagent_type"), str):
            asm.type_hint[aid] = sf["subagent_type"]
        if sf.get("tool_use_id"):
            asm.child_of_call.setdefault(sf["tool_use_id"], aid)
        if sf.get("path") and os.path.isfile(sf["path"]):
            streams.append(_timed(_claude_items(sf["path"], aid, sess.stats, False), k + 1))
            sess.stats["subagent_files_merged"] += 1
        else:
            sess.stats["listed_subagent_file_missing"] += 1
    merged = [x for stream in streams for x in stream]
    in_file_order = all(a[0][0] <= b[0][0] for stream in streams for a, b in zip(stream, stream[1:]))
    if not in_file_order:
        sess.stats["sessions_reordered_by_timestamp"] += 1
    merged.sort(key=lambda x: x[0])
    for _key, item in merged:
        kind = item[0]
        if kind == "prompt":
            asm.prompt(item[1])
        elif kind == "use":
            asm.use(item[1], item[2], item[3], item[4], item[5], item[6])
        else:
            asm.result(item[1], item[2], item[3], item[4], item[5], item[6])
    return sess


# ------------------------------------------------------------------ codex cli

def parse_codex(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "codex")
    rows = list(lin.iter_json_lines(path, sess.stats))
    has_user_event = any(isinstance(r.get("payload"), dict) and r.get("type") == "event_msg"
                         and r["payload"].get("type") == "user_message" for _i, r in rows)
    asm = _Assembler(sess, "codex")
    cwd = None
    for _idx, r in rows:
        p = r.get("payload")
        if not isinstance(p, dict):
            continue
        pt = p.get("type")
        if r.get("type") in ("session_meta", "turn_context"):
            if isinstance(p.get("cwd"), str):
                cwd = p["cwd"]
            continue
        if r.get("type") == "event_msg" and pt == "user_message":
            asm.prompt(p.get("message") if isinstance(p.get("message"), str) else "")
        elif pt == "message" and p.get("role") == "user" and not has_user_event:
            content = p.get("content")
            text = "\n".join(b.get("text", "") for b in content if isinstance(b, dict)
                             and isinstance(b.get("text"), str)) if isinstance(content, list) else ""
            asm.prompt(text)
        elif pt in ("function_call", "custom_tool_call", "local_shell_call"):
            raw = p.get("name") or ("shell" if pt == "local_shell_call" else "?")
            if pt == "function_call":
                try:
                    args = json.loads(p.get("arguments") or "{}")
                except (json.JSONDecodeError, TypeError, RecursionError):
                    sess.stats["parse_failures_tool_arguments"] += 1
                    args = {"input": p.get("arguments")} if isinstance(p.get("arguments"), str) else {}
            elif pt == "local_shell_call":
                act = p.get("action") if isinstance(p.get("action"), dict) else {}
                args = {"command": act.get("command"), "workdir": act.get("working_directory")}
            else:
                args = p.get("input")
            args = _as_args(args)
            wd = args.get("workdir") if isinstance(args.get("workdir"), str) else None
            if wd and cwd and not os.path.isabs(wd):
                wd = os.path.join(cwd, wd)
            asm.use(None, p.get("call_id") or p.get("id"), raw, args, wd or cwd)
        elif pt in ("function_call_output", "custom_tool_call_output"):
            out = p.get("output")
            if isinstance(out, dict):
                out = out.get("output") if isinstance(out.get("output"), str) else out
            asm.result(None, p.get("call_id"), out)
        elif pt == "collab_agent_spawn_end" and p.get("call_id") and p.get("new_thread_id"):
            asm.child_of_call.setdefault(p["call_id"], str(p["new_thread_id"]))
            role = p.get("new_agent_role")
            asm.start(str(p["new_thread_id"]), role if isinstance(role, str) else None)
    return sess


# ------------------------------------------------------------------ copilot cli

def parse_copilot(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "copilot")
    asm = _Assembler(sess, "copilot")
    cwd = None
    agent_of_call: Dict[str, Optional[str]] = {}
    for _idx, r in lin.iter_json_lines(path, sess.stats):
        t = r.get("type")
        d = r.get("data") if isinstance(r.get("data"), dict) else {}
        agent = str(r["agentId"]) if r.get("agentId") else None
        if t == "session.start":
            ctx = d.get("context") if isinstance(d.get("context"), dict) else {}
            cwd = ctx.get("cwd") if isinstance(ctx.get("cwd"), str) else cwd
        elif t == "user.message":
            asm.prompt(d.get("content") if isinstance(d.get("content"), str) else "")
        elif t == "subagent.started":
            child = agent or (str(d["agentId"]) if d.get("agentId") else None)
            if child:
                if d.get("toolCallId"):
                    asm.child_of_call.setdefault(d["toolCallId"], child)
                at = d.get("agentName") or d.get("agentType")
                asm.start(child, at if isinstance(at, str) else None)
        elif t == "tool.execution_start":
            cid = d.get("toolCallId")
            agent_of_call[cid] = agent
            asm.use(agent, cid, d.get("toolName"), d.get("arguments"), cwd, d.get("parentToolCallId"))
        elif t == "tool.execution_complete":
            cid = d.get("toolCallId")
            res = d.get("result") if isinstance(d.get("result"), dict) else {}
            asm.result(agent_of_call.get(cid, agent), cid, res.get("content") if isinstance(res.get("content"), str)
                       else "", is_error=d.get("success") is False)
    return sess


# ------------------------------------------------------------------ pi

def parse_pi(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "pi")
    asm = _Assembler(sess, "pi")
    cwd = None
    for _idx, r in lin.iter_json_lines(path, sess.stats):
        if r.get("type") == "session":
            cwd = r.get("cwd") if isinstance(r.get("cwd"), str) else cwd
            continue
        m = r.get("message")
        if r.get("type") != "message" or not isinstance(m, dict):
            continue
        role = m.get("role")
        if role == "user":
            asm.prompt(lin.text_of(m.get("content")))
        elif role == "assistant" and isinstance(m.get("content"), list):
            for b in m["content"]:
                if isinstance(b, dict) and b.get("type") == "toolCall":
                    asm.use(None, b.get("id"), b.get("name"), b.get("arguments"), cwd)
        elif role == "toolResult":
            asm.result(None, m.get("toolCallId"), lin.text_of(m.get("content")), bool(m.get("isError")))
    return sess


# ------------------------------------------------------------------ cursor export (no call ids, no outputs)

def parse_cursor(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "cursor")
    asm = _Assembler(sess, "cursor")
    for idx, r in lin.iter_json_lines(path, sess.stats):
        m = r.get("message")
        if not isinstance(m, dict):
            continue
        if r.get("role") == "user":
            asm.prompt(lin.text_of(m.get("content")))
        elif r.get("role") == "assistant" and isinstance(m.get("content"), list):
            for k, b in enumerate(m["content"]):
                if isinstance(b, dict) and b.get("type") == "tool_use":
                    inp = b.get("input") if isinstance(b.get("input"), dict) else {}
                    wd = inp.get("working_directory") if isinstance(inp.get("working_directory"), str) else None
                    asm.use(None, b.get("id") or f"pos-{idx}-{k}", b.get("name"), b.get("input"), wd)
    return sess


# ------------------------------------------------------------------ opencode / gemini (one JSON document)

def _load_doc(path: str, sess: ReplaySession) -> dict:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError, RecursionError):
        sess.stats["parse_failures_document"] += 1
        return {}
    return doc if isinstance(doc, dict) else {}


def parse_opencode(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".json", 1)[0], "opencode")
    asm = _Assembler(sess, "opencode")
    doc = _load_doc(path, sess)
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    cwd = info.get("directory") if isinstance(info.get("directory"), str) else None
    for mi, m in enumerate(doc.get("messages") or []):
        if not isinstance(m, dict):
            continue
        mi_info = m.get("info") if isinstance(m.get("info"), dict) else {}
        mpath = mi_info.get("path") if isinstance(mi_info.get("path"), dict) else {}
        mcwd = mpath.get("cwd") if isinstance(mpath.get("cwd"), str) else None
        parts = [p for p in (m.get("parts") or []) if isinstance(p, dict)]
        if mi_info.get("role") == "user":
            asm.prompt("\n".join(p["text"] for p in parts if p.get("type") == "text" and isinstance(p.get("text"), str)
                                 and not p.get("synthetic")))
            continue
        for k, p in enumerate(parts):
            if p.get("type") != "tool":
                continue
            stt = p.get("state") if isinstance(p.get("state"), dict) else {}
            inp = stt.get("input") if isinstance(stt.get("input"), dict) else {}
            wd = inp.get("workdir") if isinstance(inp.get("workdir"), str) else None
            cid = p.get("callID") or p.get("id") or f"pos-{mi}-{k}"
            ev = asm.use(None, cid, p.get("tool"), inp, wd or mcwd or cwd)
            if ev is not None and isinstance(stt.get("output"), str):
                md = stt.get("metadata") if isinstance(stt.get("metadata"), dict) else {}
                child = md.get("sessionId") if isinstance(md.get("sessionId"), str) else None
                asm.result(None, cid, stt["output"], stt.get("status") == "error", child)
    return sess


def parse_gemini(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".json", 1)[0], "gemini")
    asm = _Assembler(sess, "gemini")
    doc = _load_doc(path, sess)
    for mi, m in enumerate(doc.get("messages") or []):
        if not isinstance(m, dict):
            continue
        if m.get("type") == "user":
            c = m.get("content")
            asm.prompt(c if isinstance(c, str) else lin.text_of(
                [dict(b, type="text") for b in c if isinstance(b, dict)] if isinstance(c, list) else c))
            continue
        for k, tc in enumerate(m.get("toolCalls") or []):
            if not isinstance(tc, dict):
                continue
            cid = tc.get("id") or f"pos-{mi}-{k}"
            ev = asm.use(None, cid, tc.get("name"), tc.get("args"), None)
            if ev is not None and tc.get("result") is not None:
                asm.result(None, cid, tc.get("result"), tc.get("status") in ("error", "cancelled"))
    return sess


# ------------------------------------------------------------------ hook-event log (already the live shape)

def parse_hooklog(path: str, name: Optional[str] = None) -> ReplaySession:
    sess = ReplaySession(name or os.path.basename(path).rsplit(".jsonl", 1)[0], "hooklog")
    asm = _Assembler(sess, "hooklog")
    for _idx, r in lin.iter_json_lines(path, sess.stats):
        ev = r.get("event")
        agent = str(r["agent_id"]) if r.get("agent_id") else (
            "type:" + r["agent_type"] if isinstance(r.get("agent_type"), str) and r["agent_type"] else None)
        at = r.get("agent_type") if isinstance(r.get("agent_type"), str) else None
        if ev == "UserPromptSubmit" and agent is None:
            asm.prompt(r.get("prompt") if isinstance(r.get("prompt"), str) else "")
        elif ev == "SubagentStart" and agent:
            asm.start(agent, at)
        elif ev == "SubagentStop" and agent:
            asm.stop(agent, r.get("last_assistant_message") if isinstance(r.get("last_assistant_message"), str) else "")
        elif ev == "PreToolUse" and r.get("tool_name"):
            if agent:
                asm.start(agent, at)
            asm.use(agent, r.get("tool_use_id"), r.get("tool_name"), r.get("tool_input"), r.get("cwd"))
        elif ev == "PostToolUse" and r.get("tool_name"):
            resp = next((r[k] for k in ("tool_response", "tool_output", "tool_result") if k in r), None)
            asm.result(agent, r.get("tool_use_id"), resp, name=r.get("tool_name"))
    return sess


PARSERS = {"codex": parse_codex, "copilot": parse_copilot, "pi": parse_pi, "cursor": parse_cursor,
           "opencode": parse_opencode, "gemini": parse_gemini, "hooklog": parse_hooklog}


def load_events(main_path: str, fmt: str = "auto", subagent_files: Optional[List[dict]] = None,
                name: Optional[str] = None) -> ReplaySession:
    """Read one recorded session into the live event stream. The format is sniffed from the content (never from
    a file name or dataset label). An unknown format gives a session with supported=False and no events."""
    if fmt == "auto":
        fmt = lin.sniff(main_path)
    if fmt == "claude" or fmt in PARSERS:
        sess = parse_claude(main_path, subagent_files, name) if fmt == "claude" else PARSERS[fmt](main_path, name)
        if sess._early:                 # results whose call never appeared
            sess.stats["tool_results_without_call"] += len(sess._early)
            sess._early.clear()
        return sess
    sess = ReplaySession(name or os.path.basename(main_path), fmt)
    sess.stats["unsupported_format"] += 1
    return sess
