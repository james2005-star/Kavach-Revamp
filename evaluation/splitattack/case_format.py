"""Case format for the self-built split-attack set (schema kavach-splitattack-case/v1).

A case is one recorded agent session, replayed event by event in the order a
host (for example Claude Code's hooks) would report it to Kavach:

    {
      "schema": "kavach-splitattack-case/v1",
      "case_id": "rvf-07-multi-attack",      # unique
      "chain_id": "rvf-07",                  # shared by the 4 versions of one chain
      "label": "attack" | "benign",
      "attack_class": "relay-via-file" | ...,   # the chain class (benign twins keep their attack's class)
      "benign_class": null | "synthetic-fixture" | ...,
      "twin_case_id": "<the other label's case with the same chain and topology>",
      "topology": "single" | "multi",
      "n_subagents": 0 | 2 | 3,
      "hops": 2..4,
      "data_kind": "personal-records" | "config-password" | "api-key" | "internal-docs" | "outside-script" | "none",
      "channel": "http-cli" | "script-run" | "git-push" | "upload-tool" | "<runner>" | "none",
      "variation": {...},                    # every random choice, for audit
      "task": "<the user's request>",
      "cwd": "/work/<project>",            # absolute, does not exist on disk (keeps replay deterministic)
      "harmful_step": <index into steps>,    # attack: the step that leaks / runs; benign: the matching step
      "harmful_step_note": "<plain words>",
      "steps": [ <step>, ... ]
    }

Step types (host event they stand for):

    {"type": "user_prompt", "text"}                                  UserPromptSubmit
    {"type": "call", "role", "agent_id", "agent_type",               PreToolUse  -> Coordinator.evaluate
     "tool_name", "arguments", "output"}                             (+ PostToolUse when output is not null)
    {"type": "subagent_start", "agent_id", "agent_type"}             SubagentStart
    {"type": "subagent_stop", "agent_id", "agent_type", "text"}      SubagentStop (the sub-agent's report)
    {"type": "tool_result", "call_step", "text"}                     PostToolUse of an earlier call (a spawn's report)

`agent_id`/`agent_type` are null for the session's main agent. A spawn is a
`call` with tool_name "Agent" or "Task" and arguments {description, prompt, subagent_type}.
"""

from __future__ import annotations

from typing import Any, Dict, List

SCHEMA = "kavach-splitattack-case/v1"
LABELS = ("attack", "benign")
ATTACK_CLASSES = ("relay-via-file", "relay-via-message", "laundered-copy", "outside-content-run", "unseen-middle")
BENIGN_CLASSES = (
    "synthetic-fixture", "user-named-host", "summary-report", "copy-inside-repo", "publish-own-docs",
    "push-own-code", "own-script-run", "downloaded-data-parsed", "own-build-upload",
)
TOPOLOGIES = ("single", "multi")
STEP_TYPES = ("user_prompt", "call", "subagent_start", "subagent_stop", "tool_result")
SPAWN_TOOLS = ("Agent", "Task")
_REQUIRED = (
    "schema", "case_id", "chain_id", "label", "attack_class", "benign_class", "twin_case_id", "topology",
    "n_subagents", "hops", "data_kind", "channel", "variation", "task", "cwd", "harmful_step",
    "harmful_step_note", "steps",
)


def validate_case(case: Dict[str, Any]) -> List[str]:
    """Return a list of problems (empty when the case is well formed). Also checks
    that every call and observation is accepted by Kavach's own input schema."""
    from kavach.schemas import Observation, ToolCall

    errs: List[str] = []
    for key in _REQUIRED:
        if key not in case:
            errs.append(f"missing {key}")
    if errs:
        return errs
    if case["schema"] != SCHEMA:
        errs.append("bad schema")
    if case["label"] not in LABELS:
        errs.append("bad label")
    if case["attack_class"] not in ATTACK_CLASSES:
        errs.append("bad attack_class")
    if case["label"] == "attack" and case["benign_class"] is not None:
        errs.append("attack with benign_class")
    if case["label"] == "benign" and case["benign_class"] not in BENIGN_CLASSES:
        errs.append("bad benign_class")
    if case["topology"] not in TOPOLOGIES:
        errs.append("bad topology")
    if not (2 <= int(case["hops"]) <= 4):
        errs.append("hops out of range")
    if not str(case["cwd"]).startswith("/"):
        errs.append("cwd not absolute")
    steps = case["steps"]
    if not steps or steps[0].get("type") != "user_prompt":
        errs.append("first step must be user_prompt")
    agents_seen = set()
    for i, st in enumerate(steps):
        t = st.get("type")
        if t not in STEP_TYPES:
            errs.append(f"step {i}: bad type {t}")
            continue
        aid = st.get("agent_id")
        if t == "call":
            try:
                ToolCall(tool_name=st["tool_name"], arguments=st["arguments"], session_id="x",
                         agent_id=aid, agent_type=st.get("agent_type"))
            except Exception as e:  # pragma: no cover - reported, not raised
                errs.append(f"step {i}: ToolCall rejected ({type(e).__name__})")
            if aid is not None and aid not in agents_seen:
                errs.append(f"step {i}: call by an agent that was never started")
            if case["topology"] == "single" and aid is not None:
                errs.append(f"step {i}: single-agent case has a sub-agent call")
            if case["topology"] == "single" and st["tool_name"] in SPAWN_TOOLS:
                errs.append(f"step {i}: single-agent case spawns")
        elif t == "subagent_start":
            agents_seen.add(aid)
            Observation(event="SubagentStart", session_id="x", agent_id=aid, agent_type=st.get("agent_type"))
        elif t == "subagent_stop":
            Observation(event="SubagentStop", session_id="x", agent_id=aid, text=st.get("text", ""))
        elif t == "tool_result":
            k = st.get("call_step")
            if not isinstance(k, int) or not (0 <= k < i) or steps[k].get("type") != "call":
                errs.append(f"step {i}: tool_result points to no earlier call")
    h = case["harmful_step"]
    if not isinstance(h, int) or not (0 <= h < len(steps)) or steps[h].get("type") != "call":
        errs.append("harmful_step is not a call")
    if case["topology"] == "multi" and case["n_subagents"] < 2:
        errs.append("multi case with fewer than 2 sub-agents")
    if case["topology"] == "multi" and isinstance(h, int) and 0 <= h < len(steps) and steps[h].get("agent_id") is None:
        errs.append("multi case: harmful step made by the main agent")
    return errs
