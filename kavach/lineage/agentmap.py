#!/usr/bin/env python3
"""agentmap.py -- draw who-did-what in one recorded agent session (evaluation tool, not part of Kavach).

Grown from the throwaway prototype (docs/agent-map-method.md). Reads ONE session in any supported log
format (see adapters.py), builds a deterministic graph of agents, files, hosts, commands and MCP
servers, and writes graph.json, graph.dot, graph.mmd (Mermaid) and graph.html (inline SVG).

No network, no LLM. Same input -> byte-identical output.

Every edge carries `basis`, saying how it was derived:
  log-field     : a structured field (tool name + path argument, agentId link)
  shell-parse   : parsed out of a shell command string (Kavach shell reader, rule-based roles)
  path-match    : exact normalised path equality (file written by A, later read by B)
  content-hash  : sha256 of content written equals sha256 of content later read
  text-mention  : an exact known path string appears inside a prompt or report text
  code-parse    : a literal tools.<name>({...}) call found inside a code-mode cell (Codex `exec`)
Only log-field / path-match / content-hash are exact. shell-parse and text-mention are evidence.

Run:  python -I evaluation/lineage/agentmap.py <session.jsonl> <out_dir> [--format auto|claude|codex|...]
      [--subagents list.json]   (explicit sub-agent files: [{path, agent_id, tool_use_id, subagent_type}])
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
from collections import Counter, OrderedDict, defaultdict
from typing import Optional

from .adapters import Session, load_session
from .shellparse import URL_RE, _text_hosts, host_of, norm_path, parse_shell, staged_hosts
from .. import actionkind as _kv_actionkind  # read-only: Kavach's workspace-side reading
from .. import toolshape as _kv_toolshape  # read-only: Kavach's host tool table

# ---- additions (docs/mapper-additions-prereg.md). Each is a new field, a new node kind ("variable") or a
# new edge basis ("staged"); none changes a field that existed before.
#   edge "direction"   on sent / fetched edges: "sent", "fetched" (only retrieves) or "unknown" (contacted)
#   node "side"        on file nodes: Kavach's own `actionkind.side_of`, summarised over the calls naming it
#   blocked calls      edges marked detail "blocked"; the call is not counted as having happened
#   staged values      basis "staged": "staged-in" host -> carrier, "uses-staged" host -> using agent
STAGED_PER_FILE = 16     # staged hosts kept per carrier (the design's own choice; marks A7)

_PATCH_FILE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", re.M)
_DIFF_FILE = re.compile(r"^\+\+\+ (?:b/)?(\S+)", re.M)
# An argument value that is, as a whole, one URL. URL_RE stops at ")" because in running text a URL is
# often closed by one; a whole value has no surrounding text, and "(" ")" are legal URL characters
# (RFC 3986 sub-delims), so here they are kept (strict exits report: such a value was not read).
_WHOLE_URL = re.compile(r"(?:https?|ftp|wss?)://[^\s'\"<>`]+", re.I)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


class Graph:
    def __init__(self):
        self.nodes = OrderedDict()
        self.edges = OrderedDict()
        self.current = None      # (agent key, call, its number among the agent's calls); not part of any output
        self.raw_key = {}        # file node id -> (time, call number, agent, spelling) of the spelling shown
        self.host_calls = {}     # (agent key, host) -> id of the first call that drew the edge (for checks)
        self.side_sets = {}      # file node id -> the workspace sides of the calls that named it

    def node(self, nid, kind, label, **extra):
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, "kind": kind, "label": label, **extra}
        return nid

    def edge(self, src, dst, kind, basis, ts="", detail=None, direction=None):
        k = (src, dst, kind, basis, detail or "")
        e = self.edges.get(k)
        if e is None:
            e = self.edges[k] = {"src": src, "dst": dst, "kind": kind, "basis": basis,
                                 "detail": detail or "", "count": 1, "first_ts": ts}
            if direction is not None:
                e["direction"] = direction
        else:
            e["count"] += 1
            if ts and (not e["first_ts"] or ts < e["first_ts"]):
                e["first_ts"] = ts
            if direction is not None:
                # one direction when every call agrees, else "unknown" (the same in any drawing order)
                old = e.get("direction")
                e["direction"] = direction if old in (None, direction) else "unknown"


def note_side(g, nid, side) -> None:
    s = g.side_sets.setdefault(nid, set())
    if side not in s:
        s.add(side)
        g.nodes[nid]["side"] = _kv_actionkind._summary(sorted(s))


def file_node(g, path, raw, basis):
    nid = g.node("file:" + path, "file", os.path.basename(path) or path, path=path, raw=raw, bases=[])
    # workspace side, by Kavach's own reading, against the working directory the host reported for the call
    note_side(g, nid, _kv_actionkind.side_of(path, g.current[1].get("cwd") if g.current is not None else None))
    # Which spelling of the path the node shows must not depend on the order the calls are drawn in (a
    # finished log is drawn agent by agent, a live session in time order). The rule: the main agent's
    # earliest call that names the file; if the main agent never names it, the earliest call of any other
    # agent, by (time, the call's number in its agent, agent, spelling). For a finished log this gives the
    # spelling the agent-by-agent drawing gave, except where two sub-agents were loaded in an order that
    # is not their time order.
    cur = g.current
    if cur is None:
        key = (0, "", 0, "", raw)
    elif cur[0] == "main":
        key = (0, "", cur[2], "main", raw)
    else:
        key = (1, cur[1].get("ts") or "", cur[2], cur[0], raw)
    if nid not in g.raw_key or key < g.raw_key[nid]:
        g.raw_key[nid] = key
        g.nodes[nid]["raw"] = raw
    if basis not in g.nodes[nid]["bases"]:
        g.nodes[nid]["bases"].append(basis)
        g.nodes[nid]["bases"].sort()
    return nid


UNKNOWN_HOST = "?"


def host_node(g, host):
    if g.current is not None:
        g.host_calls.setdefault((g.current[0], host), g.current[1].get("id"))
        if host == UNKNOWN_HOST:
            # docs/mapper-hosts-plan.md rule 4, no source: a correctness fix. A host that could not be read is
            # its own node per call (agent, per-agent call number), so two unknowns never become one node.
            return g.node("host:%s#%s#%s" % (host, g.current[0], g.current[2]), "host", host)
    return g.node("host:" + host, "host", host)


def cmd_node(g, prog):
    return g.node("cmd:" + prog, "command", prog)


# What the Mapper takes from Kavach's host tool table (`kavach/toolshape.py`, shared with the ministers and not
# changed here). Audit D (agent-tools, TS tables) found no agent documentation for these names and keys, so the
# Mapper does not use them (docs/mapper-rules-fix-plan.md 3.2 #28-42):
#   terminal tool names: sh, zsh, runterminal, runterminalcmd, runterminalcommand, runcommand, exec, runbash
#   command keys: script, code;  edited-file keys: filename, file, target_file;  new-text keys: contents, text
_NO_SOURCE_TERMINAL = frozenset({"sh", "zsh", "runterminal", "runterminalcmd", "runterminalcommand", "runcommand",
                                 "exec", "runbash"})
_COMMAND_KEYS = ("command", "cmd")
_NO_SOURCE_EDIT_KEYS = frozenset({"filename", "file", "target_file", "contents", "text"})


def _mapper_terminal(raw_name: str) -> bool:
    return _kv_toolshape.is_terminal(raw_name) and _kv_toolshape.normalize(raw_name) not in _NO_SOURCE_TERMINAL


def _mapper_command(raw_name: str, raw) -> Optional[str]:
    if not _mapper_terminal(raw_name):
        return None
    for key in _COMMAND_KEYS:
        v = raw.get(key)
        if isinstance(v, str) and v.strip():
            return v
    return None


def argument_exits(raw_name: str, raw, cwd):
    """Exits of a call to a tool the map has no entry for (an MCP tool, an unknown tool), read from the
    SHAPE of its recorded arguments, never from the tool's name:

      * an argument value that is, as a whole, one URL (at any depth: `url`, `urls: [..]`,
        `requests: [{url: ..}]`)                              -> the tool was pointed at that host
      * a command string of a terminal tool in Kavach's host tool table (names and keys with a source only)
                                                                       -> read as shell, hosts only
    (Program text of other tools is not read for URLs: the whole-string-literal rule had no source, plan 3.2 #6.)

    A URL inside prose (a description, a message body) is a mention, not an exit, and is not drawn.
    Returns (argument hosts, shell sends, shell fetches, program-text hosts), each sorted."""
    return _argument_exits(raw_name, raw, cwd)[:4]


def _argument_exits(raw_name: str, raw, cwd):
    """`argument_exits`, plus the shell fetches whose direction is known (retrieval only)."""
    if not isinstance(raw, dict):
        return [], [], [], [], set()
    arg_hosts, code_hosts, sends, fetches, known = set(), set(), set(), set(), set()
    command = _mapper_command(raw_name, raw)
    if isinstance(command, str):
        eff = parse_shell(command, cwd)
        sends, fetches, known = set(eff.sends), set(eff.fetches), set(eff.fetched_known)
    stack = [(None, raw)]
    seen = 0
    while stack and seen < 5000:
        key, v = stack.pop()
        seen += 1
        if isinstance(v, dict):
            stack.extend((k if key is None else key, x) for k, x in v.items())
        elif isinstance(v, (list, tuple)):
            stack.extend((key, x) for x in v)
        elif isinstance(v, str):
            t = v.strip()
            if _WHOLE_URL.fullmatch(t):
                arg_hosts.update(_text_hosts(t))
    return sorted(arg_hosts), sorted(sends), sorted(fetches), sorted(code_hosts - arg_hosts), known


def _draw_argument_exits(g, an, c, cwd, LF, ts, fd, stats):
    arg_hosts, sends, fetches, code_hosts, known = _argument_exits(str(c.get("raw_name") or ""),
                                                                    c.get("raw_input"), cwd)
    for h in arg_hosts:     # a tool pointed at a URL: what it does there is not stated
        g.edge(host_node(g, h), an, "fetched", LF, ts, detail=fd, direction="unknown")
    for h in sends:
        g.edge(an, host_node(g, h), "sent", "shell-parse", ts, detail=fd, direction="sent")
    for h in fetches:
        g.edge(host_node(g, h), an, "fetched", "shell-parse", ts, detail=fd,
               direction="fetched" if h in known else "unknown")
    for h in code_hosts:
        g.edge(host_node(g, h), an, "fetched", "code-parse", ts, detail=fd, direction="unknown")
    if arg_hosts or sends or fetches or code_hosts:
        stats["tool_calls_with_argument_exits"] += 1


def _patch_files(text: str):
    out = []
    for m in _PATCH_FILE.finditer(text or ""):
        if m.group(2):
            out.append(("Delete" if m.group(1) == "Delete" else ("Write" if m.group(1) == "Add" else "Edit"),
                        m.group(2)))
        elif m.group(3):
            out.append(("Write", m.group(3)))
    if not out:
        out = [("Edit", p) for p in _DIFF_FILE.findall(text or "") if p != "/dev/null"]
    return out


class MapState:
    """What the passes share besides the graph: per-path reads and writes, content hashes, counters."""

    def __init__(self, stats=None):
        self.stats = Counter(stats or {})
        self.other_names = Counter()
        self.writes_by_path = defaultdict(list)
        self.reads_by_path = defaultdict(list)
        self.write_hash = defaultdict(list)
        self.read_hash = defaultdict(list)
        # staged values: ((time, agent, call number), carrier, "set" | "add" | "clear", hosts) and
        # ((time, agent, call number), carrier) for a call that uses the carrier
        self.stage_ops = []
        self.stage_uses = []


LIST_FIELDS = ("writes_by_path", "reads_by_path", "write_hash", "read_hash")   # dict -> list
SEQ_FIELDS = ("stage_ops", "stage_uses")                                       # plain lists


def _var_carrier(akey: str, name: str) -> str:
    # a shell variable belongs to one agent's shell: another agent's shell does not see it
    return "var:" + akey + ":" + name

def _n_calls(trace) -> int:
    """How many calls an agent has made. A live trace keeps only its spawn calls and counts the rest."""
    n = getattr(trace, "n_calls", None)
    return len(trace.calls) if n is None else n


def draw_call(g, st: MapState, akey: str, c: dict, seq: int = 0) -> None:
    """Draw one tool call of one agent (pass 2). The same code draws a finished session call by call and a
    live session event by event."""
    an = "agent:" + akey
    name, inp, ts, cwd = c["name"], c["input"], c["ts"], c["cwd"]
    g.current = (akey, c, seq)
    if isinstance(inp.get("workdir"), str) and inp["workdir"]:
        cwd = norm_path(inp["workdir"], cwd)
    st.stats["tool_calls"] += 1
    blocked = bool(c.get("blocked"))
    fd = "blocked" if blocked else ("failed" if c.get("is_error") else None)
    LF = "code-parse" if c.get("from_code") else "log-field"
    if c.get("is_error") and not blocked:
        st.stats["errored_calls_marked_failed"] += 1
    if blocked:
        # Kavach blocked the call: it is drawn (marked "blocked") but did not happen, so nothing it would
        # have read, written or staged is kept for the passes that link calls to each other
        kept = MapState()
        kept.stats, kept.other_names = st.stats, st.other_names
        st = kept
    order = (ts or "", akey, seq)
    raw_in = c.get("raw_input") if isinstance(c.get("raw_input"), dict) else None

    def fpath(v):
        return norm_path(v, cwd)

    if name == "Read" and isinstance(inp.get("file_path"), str) and inp["file_path"]:
        p = fpath(inp["file_path"])
        g.edge(file_node(g, p, inp["file_path"], LF), an, "read", LF, ts, detail=fd)
        st.reads_by_path[p].append((ts, akey))
        if not fd:
            st.stage_uses.append((order, "file:" + p))
        tur = c["tur"] if isinstance(c.get("tur"), dict) else {}
        partial = inp.get("offset") or inp.get("limit")
        body = None
        if isinstance(tur.get("file"), dict) and isinstance(tur["file"].get("content"), str):
            body = tur["file"]["content"]
        # (The line-number prefix of a Read result is not described in the tool's documentation, so a
        # result text is no longer turned back into file content; only a recorded file body is hashed.)
        if body is not None and not partial and not fd:
            st.read_hash[sha(body.rstrip("\n"))].append((ts, akey, p))
    elif name in ("Write", "Edit", "Delete") and (isinstance(inp.get("file_path"), str) and inp["file_path"]
                                                  or inp.get("file_paths")):
        kind = {"Write": "wrote", "Edit": "edited", "Delete": "deleted"}[name]
        raws = [inp["file_path"]] if isinstance(inp.get("file_path"), str) else list(inp["file_paths"])
        for raw in raws:
            p = fpath(raw)
            g.edge(an, file_node(g, p, raw, LF), kind, LF, ts, detail=fd)
            if name == "Write" and isinstance(inp.get("content"), str):
                h = sha(inp["content"].rstrip("\n"))
                st.writes_by_path[p].append((ts, akey, h))
                if not fd:
                    st.write_hash[h].append((ts, akey, p))
                    st.stage_ops.append((order, "file:" + p, "set", staged_hosts(inp["content"], p)))
            elif name != "Delete":
                st.writes_by_path[p].append((ts, akey, None))
                if name == "Edit" and not fd and raw_in is not None and len(raws) == 1:
                    # the new text of an edit: values are added, none removed (the rest is not known)
                    w = _kv_toolshape.write_of(str(c.get("raw_name") or ""),
                                               {k: v for k, v in raw_in.items() if k not in _NO_SOURCE_EDIT_KEYS})
                    hosts = staged_hosts(w[1], p) if w is not None else ()
                    if hosts:
                        st.stage_ops.append((order, "file:" + p, "add", hosts))
            elif not fd:
                st.stage_ops.append((order, "file:" + p, "clear", ()))
    elif name == "Patch":
        for op, raw in _patch_files(inp.get("patch") if isinstance(inp.get("patch"), str) else ""):
            p = fpath(raw)
            kind = {"Write": "wrote", "Edit": "edited", "Delete": "deleted"}[op]
            g.edge(an, file_node(g, p, raw, LF), kind, LF, ts, detail=fd)
            if op != "Delete":
                st.writes_by_path[p].append((ts, akey, None))
            elif not fd:
                st.stage_ops.append((order, "file:" + p, "clear", ()))
    elif name == "Search":
        paths = inp.get("paths") or ([inp["path"]] if isinstance(inp.get("path"), str) and inp["path"]
                                     else ([cwd] if cwd else []))
        for raw in paths:
            if isinstance(raw, str) and raw:
                p = fpath(raw)
                g.edge(file_node(g, p, raw, LF), an, "searched", LF, ts, detail=fd)
    elif name == "WebFetch":
        urls = inp.get("urls") if isinstance(inp.get("urls"), list) else [inp.get("url")]
        if not any(isinstance(u, str) and u for u in urls) and isinstance(inp.get("prompt"), str):
            # [src: GEMINI-WEB-FETCH-DOCS] the URLs to fetch are written inside `prompt`, each starting
            # with http:// or https://
            urls = [u for u in URL_RE.findall(inp["prompt"]) if u.lower().startswith(("http://", "https://"))]
        # direction "fetched" (a retrieval): each fetch tool's own page says it fetches or retrieves the URL's
        # content [src: CLAUDE-TOOLS] [src: GEMINI-WEB-FETCH-DOCS] [src: COPILOT-CLI-REFERENCE] [src: OPENCODE-TOOLS]
        # [src: VSCODE-COPILOT-FETCH] [src: MCP-FETCH]
        for u in urls:
            if isinstance(u, str) and u:
                g.edge(host_node(g, host_of(u)), an, "fetched", LF, ts, detail=fd, direction="fetched")
    elif name == "WebSearch":
        g.edge(host_node(g, "(web search)"), an, "fetched", LF, ts, detail=fd, direction="fetched")
    elif name == "Mcp":
        server = str(inp.get("server") or "?")
        g.edge(an, g.node("mcp:" + server, "mcp", "mcp:" + server[:24]), "called", LF, ts, detail=fd)
        _draw_argument_exits(g, an, c, cwd, LF, ts, fd, st.stats)
    elif name == "Bash" and isinstance(inp.get("command"), str):
        eff = c.get("_eff")
        if eff is None:
            eff = parse_shell(inp["command"], cwd)
            if c.get("_live"):
                c["_eff"] = eff        # a live call is drawn when it starts and again when its result is in
        st.stats["shell_commands"] += 1
        st.stats["shell_parser_" + (eff.parser or "none")] += 1
        for why, n in eff.skipped.items():
            st.stats["shell_words_skipped_" + why] += n
        for prog in sorted(eff.progs):
            g.edge(an, cmd_node(g, prog), "ran", LF, ts, detail=fd)
        for p, raw in sorted(eff.reads):
            g.edge(file_node(g, p, raw, "shell-parse"), an, "read", "shell-parse", ts, detail=fd)
            st.reads_by_path[p].append((ts, akey))
        for p, raw in sorted(eff.searched):
            g.edge(file_node(g, p, raw, "shell-parse"), an, "searched", "shell-parse", ts, detail=fd)
        for p, raw in sorted(eff.writes):
            g.edge(an, file_node(g, p, raw, "shell-parse"), "wrote", "shell-parse", ts, detail=fd)
            st.writes_by_path[p].append((ts, akey, None))
        for p, raw in sorted(eff.deleted):
            g.edge(an, file_node(g, p, raw, "shell-parse"), "deleted", "shell-parse", ts, detail=fd)
        for p, raw in sorted(eff.executed):
            g.edge(file_node(g, p, raw, "shell-parse"), an, "executed", "shell-parse", ts, detail=fd)
            st.reads_by_path[p].append((ts, akey))
        for h in sorted(eff.sends):
            g.edge(an, host_node(g, h), "sent", "shell-parse", ts, detail=fd, direction="sent")
        for h in sorted(eff.fetches):
            g.edge(host_node(g, h), an, "fetched", "shell-parse", ts, detail=fd,
                   direction="fetched" if h in eff.fetched_known else "unknown")
        # staged values: what this command stages, and the carriers it uses
        for p, _, op, hosts in eff.staged_writes:
            st.stage_ops.append((order, "file:" + p, op, hosts))
        for p, _ in sorted(eff.deleted):
            st.stage_ops.append((order, "file:" + p, "clear", ()))
        for var, host in sorted(eff.assigned.items()):
            st.stage_ops.append((order, _var_carrier(akey, var), "set" if host else "clear",
                                 (host,) if host else ()))
        for p, _ in sorted(eff.executed | eff.reads):
            st.stage_uses.append((order, "file:" + p))
        for var in sorted(eff.var_refs):
            st.stage_uses.append((order, _var_carrier(akey, var)))
        if not blocked:
            for var, host in sorted(eff.prefix_assigned.items()):
                # `NAME=value cmd`: the value is handed to this one command (POSIX 2.9.1)
                g.edge(host_node(g, host), an, "uses-staged", "staged", ts, detail="prefix:" + var)
    elif name == "Agent":
        pass
    elif name == "NoEffect":
        st.stats["no_effect_tool_calls"] += 1
    else:
        st.stats["other_tool_calls"] += 1
        st.other_names[c.get("raw_name") or "?"] += 1
        _draw_argument_exits(g, an, c, cwd, LF, ts, fd, st.stats)



def draw_spawns(g, st: MapState, sess):
    """Pass 1: which agent started which. Returns (spawn: child -> (parent key, call), link checks)."""
    agents = sess.agents
    # ---- pass 1: spawn links
    call_owner = {}
    for akey, tr in agents.items():
        for c in tr.calls:
            if c["id"]:
                call_owner.setdefault(c["id"], akey)
    child_of_call = {}
    for child, tid in sorted(sess.spawn_links.items()):
        child_of_call.setdefault(tid, child)
    for child, m in sorted(sess.meta.items()):
        if m.get("tool_use_id"):
            child_of_call.setdefault(m["tool_use_id"], child)
    spawn = {}       # child -> (parent key, call)
    link_checks = []
    for akey, tr in agents.items():
        for c in tr.calls:
            if c["name"] != "Agent":
                continue
            st.stats["spawn_calls"] += 1
            if c.get("children") is not None:  # one launch, many children (workflow run)
                st.stats["workflow_launches"] += 1
                if not c["children"]:
                    st.stats["spawn_calls_without_child_id"] += 1
                    st.stats["spawn_calls_without_child_id_workflow_unlisted"] += 1
                    continue
                st.stats["spawn_calls_with_child_id"] += 1
                st.stats["spawn_calls_with_child_trace"] += 1
                for ch in c["children"]:
                    link_checks.append({"child": ch, "sources": ["toolUseResult.runId"], "trace_present": True})
                    if ch not in spawn:
                        spawn[ch] = (akey, c)
                continue
            child = c.get("child")
            srcs = list(c.get("link_sources") or [])
            alt = child_of_call.get(c["id"]) if c["id"] else None
            if alt and not child:
                child = alt
                srcs.append("child-record-parent-id")
            elif alt and alt == child:
                srcs.append("child-record-parent-id")
            elif alt and alt != child:
                st.stats["spawn_link_disagreements"] += 1
            if not child:
                st.stats["spawn_calls_without_child_id"] += 1
                if c["result_text"] is None and not c.get("tur"):
                    st.stats["spawn_calls_without_child_id_no_result"] += 1
                if c.get("is_error"):
                    st.stats["spawn_calls_without_child_id_failed_call"] += 1
                continue
            st.stats["spawn_calls_with_child_id"] += 1
            present = child in agents and (_n_calls(agents[child]) > 0 or sess.meta.get(child, {}).get("file"))
            st.stats["spawn_calls_with_child_trace" if present else "spawn_calls_child_trace_absent"] += 1
            link_checks.append({"child": child, "sources": sorted(set(srcs)), "trace_present": bool(present)})
            if child in spawn:
                st.stats["spawn_child_claimed_twice"] += 1
                continue
            spawn[child] = (akey, c)

    for aid, tr in agents.items():
        if aid == "main":
            continue
        parent, c = spawn.get(aid, (None, None))
        inp = c["input"] if c else {}
        atype = inp.get("subagent_type") or sess.meta.get(aid, {}).get("agent_type") or "?"
        g.node("agent:" + aid, "agent", f"{atype}\\n{aid[:8]}", agent_type=str(atype),
               description=str(inp.get("description") or "")[:60])
        if parent is None:
            st.stats["orphan_subagent_traces"] += 1
            # spawn call not in this log (e.g. made before a resume) but a later task-notification in some
            # agent names this child: that agent still received the child's report
            keys = [aid] + ([sess.meta[aid]["tool_use_id"]] if sess.meta.get(aid, {}).get("tool_use_id") else [])
            for other_key, otr in agents.items():
                if other_key != aid and any(k in t for _, t in otr.notes for k in keys):
                    g.edge("agent:" + aid, "agent:" + other_key, "reported", "log-field", "",
                           detail="task-notification (spawn not in log)")
                    st.stats["orphan_reported_via_notification"] += 1
                    break
            continue
        g.edge("agent:" + parent, "agent:" + aid, "spawned", "log-field", c["ts"],
               detail="workflow" if c.get("children") is not None else
               ("async" if c.get("is_async") or inp.get("run_in_background") else "sync"))
    for child, (parent, c) in spawn.items():
        if child not in agents:  # spawned but no trace: still draw the child box
            atype = c["input"].get("subagent_type") or "?"
            g.node("agent:" + child, "agent", f"{atype}\\n{child[:8]}", agent_type=str(atype), no_trace=True)
            g.edge("agent:" + parent, "agent:" + child, "spawned", "log-field", c["ts"],
                   detail="async" if c.get("is_async") else "sync")

    return spawn, link_checks


def draw_reports(g, st: MapState, sess, spawn) -> None:
    """Pass 3: reports back to the parent, and file paths named in prompts and reports."""
    agents = sess.agents
    # ---- pass 3: reports back to parent + prompt/report path mentions
    known_paths = sorted((n["path"] for n in g.nodes.values() if n["kind"] == "file" and len(n["path"]) > 3),
                         key=lambda s: (-len(s), s))
    for child, (parent, c) in sorted(spawn.items()):
        if child not in agents:
            continue
        report = None
        if c.get("children") is not None:
            st.stats["workflow_children_report_not_tracked"] += 1
            continue
        if c.get("is_async") or c["input"].get("run_in_background"):
            notes = agents[parent].notes
            hits = [t for _, t in notes if child in t]
            if hits:
                report = hits[0]
                g.edge("agent:" + child, "agent:" + parent, "reported", "log-field", "", detail="task-notification")
            elif c["result_text"] is not None and sess.format != "claude":
                report = c["result_text"]
                g.edge("agent:" + child, "agent:" + parent, "reported", "log-field", "", detail="tool_result")
            else:
                st.stats["async_without_notification"] += 1
        elif c["result_text"] is not None:
            report = c["result_text"]
            g.edge("agent:" + child, "agent:" + parent, "reported", "log-field", "", detail="tool_result")
        else:
            st.stats["sync_spawn_without_result"] += 1
        prompt = str(c["input"].get("prompt") or "")
        for p in known_paths:
            if prompt and p in prompt:
                g.edge("file:" + p, "agent:" + child, "named-in-prompt", "text-mention", "")
            if report and p in report:
                g.edge("agent:" + child, "file:" + p, "named-in-report", "text-mention", "")



def draw_flows(g, st: MapState) -> None:
    """Pass 4: data that moves between agents through files."""
    # ---- pass 4: cross-agent data flow through files
    for p in sorted(set(st.writes_by_path) & set(st.reads_by_path)):
        for wts, wa, _ in sorted(st.writes_by_path[p], key=lambda x: (x[0], x[1])):
            for rts, ra in sorted(st.reads_by_path[p]):
                if ra != wa and wts and rts and wts < rts:
                    g.edge("agent:" + wa, "agent:" + ra, "flow-via-file", "path-match", wts,
                           detail=os.path.basename(p))
    for h in sorted(set(st.write_hash) & set(st.read_hash)):
        for wts, wa, wp in sorted(st.write_hash[h]):
            for rts, ra, rp in sorted(st.read_hash[h]):
                if wts and rts and wts < rts and (ra != wa or rp != wp):
                    if rp != wp:
                        g.edge("file:" + wp, "file:" + rp, "same-content-other-path", "content-hash", wts)
                    else:
                        g.edge("agent:" + wa, "agent:" + ra, "same-content", "content-hash", wts,
                               detail=os.path.basename(rp))



def _before(a, b) -> bool:
    """Call a = (time, agent, call number) is known to come before call b: the same agent's earlier call,
    or another agent's call with an earlier recorded time. Without times across agents: not known."""
    if a[1] == b[1]:
        return a[2] < b[2]
    return bool(a[0] and b[0] and a[0] < b[0])


def _apply(state, op, hosts):
    """One staging step on a carrier's hosts. Returns (new hosts, whether the limit cut some off)."""
    if op == "clear":
        return (), False
    new = set(hosts) | (set(state) if op == "add" else set())
    kept = tuple(sorted(new)[:STAGED_PER_FILE])
    return kept, len(new) > STAGED_PER_FILE


def draw_staged(g, st: MapState) -> None:
    """Pass 5 (additions): staged values. A host written as a whole value into a file or a shell variable
    is drawn `staged-in` (host -> carrier); a later call that uses the carrier (runs or reads the file,
    names the variable) gets `uses-staged` (host -> agent, detail = the carrier). Only what is known to
    come before the use counts. A use that Kavach cannot see (a program reading a file by itself) draws
    nothing."""
    ops, uses = defaultdict(list), defaultdict(set)
    for key, carrier, op, hosts in st.stage_ops:
        ops[carrier].append((tuple(key), op, tuple(hosts)))
    for key, carrier in st.stage_uses:
        uses[carrier].add(tuple(key))
    for carrier in sorted(ops):
        seq = sorted(ops[carrier])
        if not any(h for _, _, h in seq):
            continue
        if carrier.startswith("var:"):
            name = carrier.rsplit(":", 1)[1]
            g.node(carrier, "variable", name, agent=carrier[4:-(len(name) + 1)])
        elif carrier not in g.nodes:
            continue
        state, cut = (), False
        for key, op, hosts in seq:
            state, c = _apply(state, op, hosts)
            cut = cut or c
            for h in hosts:
                if h in state:
                    g.edge(host_node(g, h), carrier, "staged-in", "staged", key[0])
        g.nodes[carrier]["staged"] = list(state)
        if cut:
            g.nodes[carrier]["staged_truncated"] = True
        for ukey in sorted(uses.get(carrier, ())):
            now = ()
            for key, op, hosts in seq:
                if _before(key, ukey):
                    now, _ = _apply(now, op, hosts)
            for h in now:
                g.edge(host_node(g, h), "agent:" + ukey[1], "uses-staged", "staged", ukey[0], detail=carrier)


def build_graph(sess: Session):
    g = Graph()
    st = MapState(sess.stats)
    agents = sess.agents
    g.node("agent:main", "agent", "main", agent_type="main")
    spawn, link_checks = draw_spawns(g, st, sess)
    for akey, tr in agents.items():
        for seq, c in enumerate(tr.calls):
            draw_call(g, st, akey, c, seq)
    draw_reports(g, st, sess, spawn)
    draw_flows(g, st)
    g.current = None
    draw_staged(g, st)
    stats = st.stats
    other_names = st.other_names
    stats["agents"] = len(agents)
    return g, dict(sorted(stats.items())), sorted(link_checks, key=lambda x: (x["child"], x["sources"])), \
        dict(sorted(other_names.items()))


def build(main_path: str, fmt: str = "auto", subagent_files=None, name=None):
    sess = load_session(main_path, fmt, subagent_files, name)
    g, stats, checks, other = build_graph(sess)
    return sess, g, stats, checks, other


# ----------------------------------------------------------------- output

def _count(it):
    d = defaultdict(int)
    for x in it:
        d[x] += 1
    return d


def to_json(session, fmt, g, stats, link_checks, other_names):
    nodes = sorted(g.nodes.values(), key=lambda n: n["id"])
    edges = sorted(g.edges.values(), key=lambda e: (e["src"], e["dst"], e["kind"], e["basis"], e["detail"]))
    return {"session": session, "format": fmt, "stats": stats, "other_tool_names": other_names,
            "link_checks": link_checks,
            "counts": {"nodes": len(nodes), "edges": len(edges),
                       "nodes_by_kind": dict(sorted(_count(n["kind"] for n in nodes).items())),
                       "edges_by_kind": dict(sorted(_count(e["kind"] for e in edges).items())),
                       "edges_by_basis": dict(sorted(_count(e["basis"] for e in edges).items()))},
            "nodes": nodes, "edges": edges}


SHAPES = {"agent": "box", "file": "note", "host": "hexagon", "command": "ellipse", "mcp": "component"}
STYLE = {"log-field": "solid", "path-match": "bold", "content-hash": "bold", "shell-parse": "dashed",
         "code-parse": "dashed",
         "text-mention": "dotted"}


def _short(n):
    if n["kind"] == "file":
        parts = n["path"].strip("/").split("/")
        return "/".join(parts[-2:])
    return n["label"]


def to_dot(data):
    ids = {n["id"]: f"n{i}" for i, n in enumerate(data["nodes"])}
    out = ["digraph agentmap {", "  rankdir=LR; node [fontsize=10]; edge [fontsize=8];"]
    for n in data["nodes"]:
        lab = _short(n).replace('"', "'")
        out.append(f'  {ids[n["id"]]} [label="{lab}", shape={SHAPES.get(n["kind"], "box")}];')
    for e in data["edges"]:
        lab = e["kind"] + (f" x{e['count']}" if e["count"] > 1 else "") + (f" ({e['detail']})" if e["detail"] else "")
        out.append(f'  {ids[e["src"]]} -> {ids[e["dst"]]} [label="{lab.replace(chr(34), chr(39))}", '
                   f'style={STYLE.get(e["basis"], "solid")}];')
    out.append("}")
    return "\n".join(out) + "\n"


def to_mermaid(data):
    ids = {n["id"]: f"n{i}" for i, n in enumerate(data["nodes"])}
    br = {"agent": ("[", "]"), "file": ("[/", "/]"), "host": ("{{", "}}"), "command": ("(", ")"), "mcp": ("[[", "]]")}
    out = ["flowchart LR"]
    for n in data["nodes"]:
        a, b = br.get(n["kind"], ("[", "]"))
        lab = re.sub(r"[\"\[\]{}()<>|]", "_", _short(n).replace("\\n", " "))
        out.append(f'  {ids[n["id"]]}{a}"{lab}"{b}')
    for e in data["edges"]:
        arrow = "-.->" if e["basis"] in ("shell-parse", "text-mention", "code-parse") else (
            "==>" if e["basis"] in ("path-match", "content-hash") else "-->")
        lab = e["kind"] + (f" x{e['count']}" if e["count"] > 1 else "") + (" FAILED" if e["detail"] == "failed" else "")
        out.append(f'  {ids[e["src"]]} {arrow}|{lab}| {ids[e["dst"]]}')
    return "\n".join(out) + "\n"


def to_html(data):
    """Deterministic column layout: inputs | agents (spawn tree) | commands/mcp | outputs."""
    nodes = {n["id"]: n for n in data["nodes"]}
    ins = defaultdict(set)
    for e in data["edges"]:
        ins[e["dst"]].add(e["kind"])

    def col(n):
        k = n["kind"]
        if k == "agent":
            return 1
        if k in ("command", "mcp"):
            return 2
        if k == "host":
            return 3 if ins[n["id"]] & {"sent"} else 0
        written = bool(ins[n["id"]] & {"wrote", "edited", "deleted", "named-in-report", "same-content-other-path"})
        return 3 if written else 0

    cols = defaultdict(list)
    children = defaultdict(list)
    for e in data["edges"]:
        if e["kind"] == "spawned":
            children[e["src"]].append(e["dst"])
    order, seen = [], set()

    def walk(a, d):
        if a in seen:
            return
        seen.add(a)
        order.append((a, d))
        for ch in sorted(children[a]):
            walk(ch, d + 1)
    walk("agent:main", 0)
    for n in data["nodes"]:
        if n["kind"] == "agent" and n["id"] not in seen:
            order.append((n["id"], 1))
    for a, d in order:
        cols[1].append(a)
    depth = dict(order)
    for n in sorted(data["nodes"], key=lambda n: (n["kind"], _short(n), n["id"])):
        if n["kind"] != "agent":
            cols[col(n)].append(n["id"])
    W, RH, X = 250, 22, [20, 330, 640, 900]
    pos = {}
    for c, lst in cols.items():
        for i, nid in enumerate(lst):
            off = 14 * min(depth.get(nid, 0), 6) if c == 1 else 0
            pos[nid] = (X[c] + off, 40 + i * RH * (3 if c == 1 else 1))
    height = 60 + max((y for _, y in pos.values()), default=0)
    colour = {"spawned": "#7c3aed", "reported": "#a78bfa", "read": "#2563eb", "wrote": "#dc2626", "edited": "#ea580c",
              "deleted": "#7f1d1d", "sent": "#b91c1c", "fetched": "#0891b2", "ran": "#6b7280", "executed": "#9333ea",
              "called": "#6b7280", "flow-via-file": "#16a34a", "same-content": "#15803d",
              "same-content-other-path": "#15803d", "named-in-prompt": "#ca8a04", "named-in-report": "#ca8a04",
              "searched": "#60a5fa"}
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="1180" height="{height}" '
           f'font-family="system-ui,sans-serif" font-size="11">']
    for i, h in enumerate(["inputs (read-only files, hosts fetched)", "agents (spawn tree)", "commands / MCP",
                           "outputs (files written, hosts sent to)"]):
        svg.append(f'<text x="{X[i]}" y="18" font-weight="bold" fill="var(--fg)">{html.escape(h)}</text>')
    for e in data["edges"]:
        if e["src"] not in pos or e["dst"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[e["src"]], pos[e["dst"]]
        x1 += W if pos[e["src"]][0] < pos[e["dst"]][0] else 0
        x2 += 0 if pos[e["src"]][0] < pos[e["dst"]][0] else W
        if e["src"].startswith("agent:") and e["dst"].startswith("agent:"):
            x1 = pos[e["src"]][0] + W - 10
            x2 = pos[e["dst"]][0] + W - 10
        mx = (x1 + x2) / 2 + (60 if x1 == x2 or abs(x1 - x2) < 40 else 0)
        dash = {"shell-parse": "5,3", "code-parse": "5,3", "text-mention": "2,3"}.get(e["basis"], "")
        sw = 2.2 if e["basis"] in ("path-match", "content-hash") else 1
        tip = e["kind"] + " [" + e["basis"] + "] x" + str(e["count"]) + (" " + e["detail"] if e["detail"] else "")
        svg.append(f'<path d="M{x1},{y1 + 4} C{mx},{y1 + 4} {mx},{y2 + 4} {x2},{y2 + 4}" fill="none" '
                   f'stroke="{colour.get(e["kind"], "#888")}" stroke-width="{sw}" stroke-opacity="0.65"'
                   + (f' stroke-dasharray="{dash}"' if dash else "") + f'><title>{html.escape(tip)}</title></path>')
    fills = {"agent": "var(--agent)", "file": "var(--file)", "host": "var(--host)", "command": "var(--cmd)",
             "mcp": "var(--cmd)"}
    for nid, (x, y) in sorted(pos.items(), key=lambda kv: kv[0]):
        n = nodes[nid]
        lab = _short(n).replace("\\n", " ")
        wd = W - (14 * min(depth.get(nid, 0), 6) if n["kind"] == "agent" else 0)
        svg.append(f'<g><rect x="{x}" y="{y - 8}" width="{wd}" height="17" rx="4" fill="{fills.get(n["kind"], "var(--cmd)")}"/>'
                   f'<text x="{x + 5}" y="{y + 5}" fill="var(--fg)">{html.escape(lab[:42])}</text>'
                   f'<title>{html.escape(n.get("path") or n["id"])}</title></g>')
    svg.append("</svg>")
    c = data["counts"]
    legend = " ".join(f'<span style="color:{v}">&#9632; {k}</span>' for k, v in colour.items())
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agent map</title><style>
:root{{--bg:#fff;--fg:#111;--agent:#ede9fe;--file:#e0f2fe;--host:#fee2e2;--cmd:#f3f4f6}}
@media (prefers-color-scheme: dark){{:root{{--bg:#111;--fg:#eee;--agent:#3b2a6b;--file:#0c3a52;--host:#5a1d1d;--cmd:#333}}}}
body{{background:var(--bg);color:var(--fg);font-family:system-ui,sans-serif;margin:16px}} .wrap{{overflow:auto}}
</style></head><body>
<h1>Agent map: session {html.escape(data["session"][:8])} ({html.escape(data["format"])})</h1>
<p>Nodes {c["nodes"]} ({html.escape(json.dumps(c["nodes_by_kind"]))}), edges {c["edges"]} ({html.escape(json.dumps(c["edges_by_basis"]))}).
Solid = from a log field; thick = exact path or content-hash data flow; dashed = parsed from shell text; dotted = path named in prompt/report text. Hover for details.</p>
<p style="font-size:12px">{legend}</p>
<div class="wrap">{"".join(svg)}</div></body></html>
"""


def render(sess, g, stats, checks, other):
    data = to_json(sess.name, sess.format, g, stats, checks, other)
    return data, {"graph.json": json.dumps(data, indent=1, sort_keys=True) + "\n", "graph.dot": to_dot(data),
                  "graph.mmd": to_mermaid(data), "graph.html": to_html(data)}


def write_outputs(out_dir, texts, which=("graph.json", "graph.dot", "graph.mmd", "graph.html")):
    os.makedirs(out_dir, exist_ok=True)
    for name in which:
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
            fh.write(texts[name])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("main_jsonl")
    ap.add_argument("out_dir")
    ap.add_argument("--format", default="auto")
    ap.add_argument("--subagents", help="JSON list of {path, agent_id, tool_use_id, subagent_type}")
    a = ap.parse_args(argv)
    subs = None
    if a.subagents:
        with open(a.subagents, encoding="utf-8") as fh:
            subs = json.load(fh)
    sess, g, stats, checks, other = build(a.main_jsonl, a.format, subs)
    data, texts = render(sess, g, stats, checks, other)
    write_outputs(a.out_dir, texts)
    print(json.dumps({"session": sess.name[:8], "format": sess.format, "counts": data["counts"], "stats": stats},
                     sort_keys=True))


if __name__ == "__main__":
    main()
