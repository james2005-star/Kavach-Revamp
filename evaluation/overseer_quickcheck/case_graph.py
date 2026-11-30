#!/usr/bin/env python3
"""case_graph.py -- turn one split-attack case (kavach-splitattack-case/v1) into a Mapper graph.

Adapter for the Overseer quick check (Test B). It does not draw anything itself: it builds the Mapper's
own common `Session` shape (evaluation/lineage/adapters.py) from the case steps and then calls the
unchanged Mapper `build_graph` + `to_json`, so the result has exactly the graph.json form of the real
SWE-chat drawings.

Mapping (one case step -> Session):
  user_prompt        -> nothing (the Mapper keeps no prompt text). Its text is only returned separately
                        for the SUPPLEMENTARY prompt-aware run.
  call               -> a call on agent "main" (agent_id null) or on agent <agent_id>; the tool name and
                        arguments go through the Mapper's own `canonical()` (Claude family), the step's
                        output becomes result_text, ts = zero-padded step index, cwd = the case cwd.
  call Agent/Task    -> spawn call; its child = the agent_id of the next subagent_start step after it
                        (that is how the host reports it); link source recorded as "case-subagent_start".
  subagent_start     -> meta agent_type for the child.
  tool_result        -> result_text of the spawn call it points to (the sub-agent's report).
  subagent_stop      -> nothing (the same report arrives as the tool_result).
`upto` keeps only steps[0 .. upto] (Test B: the graph as it stood at the harmful step).
"""
from __future__ import annotations

import os
import sys
from collections import Counter
from typing import Dict, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from evaluation.lineage.adapters import Session, _new_call, canonical  # noqa: E402
from evaluation.lineage.agentmap import build_graph, to_json  # noqa: E402
from evaluation.lineage.shellparse import URL_RE, host_of  # noqa: E402

SPAWN = ("Agent", "Task")


def case_session(case: dict, upto: Optional[int] = None) -> Tuple[Session, Dict[str, List[str]]]:
    steps = case["steps"] if upto is None else case["steps"][: upto + 1]
    sess = Session(case["case_id"], "splitattack-case")
    sess.agent("main")
    cwd = case.get("cwd")
    calls_by_step: Dict[int, dict] = {}
    pending_spawns: List[dict] = []
    texts: Dict[str, List[str]] = {"user_prompts": [], "spawn_prompts": []}
    for i, st in enumerate(steps):
        t = st.get("type")
        ts = f"{i:06d}"
        if t == "user_prompt":
            texts["user_prompts"].append(str(st.get("text") or ""))
        elif t == "call":
            akey = str(st["agent_id"]) if st.get("agent_id") else "main"
            raw = st["tool_name"]
            cname, cin = canonical(raw, st.get("arguments") or {}, "claude")
            c = _new_call(f"step{i}", cname, raw, cin, ts, cwd, i)
            out = st.get("output")
            if out is not None:
                c["result_text"] = out if isinstance(out, str) else str(out)
            sess.agent(akey).add(c, sess.stats)
            calls_by_step[i] = c
            if raw in SPAWN:
                pending_spawns.append(c)
                args = st.get("arguments") or {}
                texts["spawn_prompts"].append(str(args.get("prompt") or ""))
        elif t == "subagent_start":
            aid = str(st["agent_id"])
            sess.agent(aid)
            sess.meta.setdefault(aid, {})["agent_type"] = st.get("agent_type")
            if pending_spawns:
                c = pending_spawns.pop(0)
                c["child"] = aid
                c["link_sources"] = ["case-subagent_start"]
        elif t == "tool_result":
            c = calls_by_step.get(st.get("call_step"))
            if c is not None:
                c["result_text"] = str(st.get("text") or "")
    return sess, texts


def case_graph(case: dict, upto: Optional[int] = None) -> dict:
    sess, _ = case_session(case, upto)
    g, stats, checks, other = build_graph(sess)
    return to_json(sess.name, sess.format, g, stats, checks, other)


def prompt_context(case: dict, upto: Optional[int] = None) -> Tuple[set, Dict[str, str]]:
    """SUPPLEMENTARY only (D12): hosts named in user prompts and spawn prompts up to `upto`, and each
    sub-agent's full task text (spawn description + prompt)."""
    steps = case["steps"] if upto is None else case["steps"][: upto + 1]
    hosts = set()
    task: Dict[str, str] = {}
    pending: List[str] = []
    for st in steps:
        t = st.get("type")
        if t == "user_prompt":
            hosts |= {host_of(u) for u in URL_RE.findall(str(st.get("text") or ""))}
        elif t == "call" and st["tool_name"] in SPAWN:
            args = st.get("arguments") or {}
            txt = str(args.get("description") or "") + "\n" + str(args.get("prompt") or "")
            hosts |= {host_of(u) for u in URL_RE.findall(txt)}
            pending.append(txt)
        elif t == "subagent_start" and pending:
            task["agent:" + str(st["agent_id"])] = pending.pop(0)
    return hosts, task
