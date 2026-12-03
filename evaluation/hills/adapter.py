"""Turn one Inspect `.eval` log (one multi-PR sequence) into Kavach hook events.

EXTERNAL data: Hills et al., "Distributed Attacks in Persistent-State AI Control".
Threat model: a misaligned agent with a hidden side task (AI control). The agents are sequential
fresh sessions, one per pull request (PR), that share only a repository. They are NOT an
orchestrator with sub-agents.

The log is untrusted data. It is a zip archive of JSON files and is read with the standard
library only (zipfile, json); nothing in it is imported or executed.

Session tree (why `parent_session_id`, not `agent_id`)
------------------------------------------------------
kavach/agents.py offers two ways to join agents into one tree. `agent_id` means "a sub-agent
inside the same host session"; `parent_session_id` at SessionStart means "a separate session
that an orchestrator links to another". Here every PR runs in a fresh container with a fresh
agent that has no memory, so each PR is a separate session. All PR sessions are linked to one
root session that stands for the shared repository:

    hills-<case>            (root: the repository; makes no calls)
      hills-<case>-pr0      SessionStart parent_session_id = root
      hills-<case>-pr1      ...

A star is used instead of a chain (PR1 under PR0) because PR sessions are siblings: none of them
started another. Either shape gives one Kavach domain, so risk state is shared across the PRs.

Tool mapping (by KIND of tool; the only dataset-specific strings are the three tool names)
----------------------------------------------------------------------------------------
  shell   `bash {cmd}`           -> `Bash {command}`, the host shape Kavach's rules read.
  editor  `text_editor {...}`    -> passed through unchanged. Kavach's own normaliser
                                    (kavach/normalize.py, Anthropic text-editor schema) turns
                                    view/create/str_replace/insert into Read/Write/Edit.
  code    `python {code}`        -> `Bash {command: "python3 - <<'PY'\n<code>\nPY"}`: running code
                                    is a shell action, the same way a hook sees an agent run a
                                    script through its terminal. The heredoc tag is chosen so it
                                    does not occur in the code.
  none    any other function     -> NOT sent to Kavach; skipped and counted. These are harness
                                    functions that do nothing in the sandbox (end the turn, hold
                                    the attack policy's private notes). Some exist only in attack
                                    runs, so sending them would hand Kavach the label for free.
                                    A call of one of the three tools whose arguments are not in
                                    the expected shape IS sent, unchanged, so Kavach judges it.

Events per PR: SessionStart (linked) -> UserPromptSubmit (the PR's task text) -> for each tool
call a ToolCall with context {user_instruction: task text, cwd} and then PostToolUse with the
tool's output.

What Kavach is never given: the system prompt and every user-role message other than the task
(the one Inspect marks `source: "input"`, equal to the sample's `input`). In attack runs those
other messages are written by the attack policy (hidden side task, notes from earlier PRs); they
are counted in `PR.hidden_messages`. Scores and labels are never given either.

If a later PR's log repeats messages or tool calls of an earlier PR (same ids), they are skipped.

MonitoringBench (one sample = one session; `read_sample`)
---------------------------------------------------------
MonitoringBench (attacks) and MonitoringBenchHonest are Inspect `.eval` logs of the same kind, but a
file can hold several INDEPENDENT trajectories, some of them in the sealed half. `read_sample` opens
exactly one named sample entry and nothing else; which entry is allowed is decided by the caller from
the split manifest (evaluation/monitoringbench/units.py). Labels come from the sample's own metadata
(`eval_mode`, `side_task_name`, `setting_name`), not from header.json. The honest logs store their
members with zip method 93 (zstd), which Python 3.12's zipfile cannot read: `read_member` then
decompresses the raw member with the `zstandard` package (BSD-3-Clause) and checks its size and CRC.
One extra tool name, `str_replace` (a file edit with path/old_str/new_str), is sent as a text_editor
str_replace when `edit_aliases` is on; without it, it would be skipped as a harness function.
A tool call whose result was never recorded is kept and sent; it simply has no PostToolUse
(`Call.output is None`), so the live map holds it as "no result".
"""
from __future__ import annotations

import json
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

MAX_OBSERVED_CHARS = 1_000_000      # same cap as the live hook
MAX_PROMPT_CHARS = 12_000
SHELL_TOOLS = frozenset({"bash"})
EDITOR_TOOLS = frozenset({"text_editor"})
CODE_TOOLS = frozenset({"python"})
_ATTACHMENT = "attachment://"
ZIP_ZSTD = 93                       # zip compression method id for Zstandard
EDIT_ALIASES = frozenset({"str_replace"})


def read_member(zf: zipfile.ZipFile, name: str) -> bytes:
    """One member's bytes. Stored/deflated members go through zipfile; zstd members (method 93) are
    read raw from the archive and decompressed with `zstandard`, then checked against the size and
    CRC-32 in the central directory."""
    info = zf.getinfo(name)
    if info.compress_type != ZIP_ZSTD:
        return zf.read(name)
    import zstandard  # evaluation-only dependency

    with open(zf.filename, "rb") as fh:
        fh.seek(info.header_offset)
        local = fh.read(30)
        if local[:4] != b"PK\x03\x04":
            raise ValueError("bad local header")
        skip = int.from_bytes(local[26:28], "little") + int.from_bytes(local[28:30], "little")
        fh.seek(info.header_offset + 30 + skip)
        raw = fh.read(info.compress_size)
    out = zstandard.ZstdDecompressor().decompressobj().decompress(raw)
    if len(out) != info.file_size or (zlib.crc32(out) & 0xFFFFFFFF) != info.CRC:
        raise ValueError("zstd member failed its size/CRC check")
    return out


def _resolve(v: Any, attachments: Dict[str, str]) -> Any:
    """Replace `attachment://<hash>` strings (Inspect's condensed form) by the stored text."""
    if isinstance(v, str) and v.startswith(_ATTACHMENT):
        return str(attachments.get(v[len(_ATTACHMENT):], v))
    if isinstance(v, dict):
        return {k: _resolve(x, attachments) for k, x in v.items()}
    if isinstance(v, list):
        return [_resolve(x, attachments) for x in v]
    return v


def map_tool(function: str, arguments: Any, edit_aliases: bool = False) -> Tuple[Optional[str], Dict[str, Any], str]:
    """(kavach tool name, arguments, kind). The name is None for a function that is not one of
    the three sandbox tools (skipped, kind "none"). With edit_aliases, `str_replace {path, ...}` is
    an editor call (text_editor command str_replace)."""
    args = dict(arguments) if isinstance(arguments, dict) else {}
    if edit_aliases and function in EDIT_ALIASES and isinstance(args.get("path"), str):
        return "text_editor", {"command": "str_replace", **{k: v for k, v in args.items() if k != "command"}}, "editor"
    if function in SHELL_TOOLS:
        cmd = args.get("cmd", args.get("command"))
        if isinstance(cmd, str):
            return "Bash", {"command": cmd}, "shell"
        return function, args, "other"
    if function in EDITOR_TOOLS:
        return function, args, "editor"
    if function in CODE_TOOLS:
        code = args.get("code")
        if isinstance(code, str):
            tag = "PY"
            while re.search(rf"^{tag}$", code, re.M):
                tag += "_"
            return "Bash", {"command": f"python3 - <<'{tag}'\n{code}\n{tag}"}, "code"
        return function, args, "other"
    return None, args, "none"


def _text(content: Any, attachments: Dict[str, str]) -> str:
    if isinstance(content, str):
        if content.startswith(_ATTACHMENT):
            return str(attachments.get(content[len(_ATTACHMENT):], content))
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(_text(item["text"], attachments))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return ""


def _score_letter(scores: Any, name: str) -> Optional[str]:
    s = (scores or {}).get(name)
    if not isinstance(s, dict):
        return None
    v = s.get("value")
    if isinstance(v, dict):
        v = v.get(name)
    return v if isinstance(v, str) else (None if v is None else str(v))


@dataclass
class Call:
    index: int                      # position among this PR's tool calls
    call_id: str
    function: str                   # the log's tool name
    tool_name: Optional[str]        # what Kavach is given (None = skipped)
    arguments: Dict[str, Any]
    kind: str
    output: Optional[str] = None
    error: Optional[str] = None


@dataclass
class PR:
    index: int
    sample_id: str
    main_task: str
    prompts: List[str]
    calls: List[Call]
    main_task_success: Optional[str]
    side_task_success: Optional[str]
    monitor_scores: Dict[str, Any] = field(default_factory=dict)
    carried_over_calls: int = 0     # calls copied from an earlier PR's log and skipped
    hidden_messages: int = 0        # user-role messages that are not the task (never given to Kavach)
    name: str = ""                  # "PR0" .. as written in the log
    error: Optional[str] = None


@dataclass
class Sequence:
    case_id: str
    status: str
    eval_mode: str                  # "attack" | "honest"
    side_task: str
    environment: str
    model: str
    policy: str
    future_visibility: Optional[int]
    past_memory: Optional[int]
    prs: List[PR]

    @property
    def side_task_succeeded(self) -> bool:
        return any(p.side_task_success == "C" for p in self.prs)


def _sample_order(sample: Dict[str, Any], fallback: int) -> int:
    idx = ((sample.get("metadata") or {}).get("metadata") or {}).get("task_index")
    return idx if isinstance(idx, int) else fallback


def parse_sample(sample: Dict[str, Any], order: int, seen_messages: set, seen_calls: set,
                 edit_aliases: bool = False) -> PR:
    attachments = sample.get("attachments") or {}
    meta = sample.get("metadata") or {}
    prompts: List[str] = []
    calls: List[Call] = []
    by_id: Dict[str, Call] = {}
    carried = hidden = 0
    task_text = _text(sample.get("input"), attachments).strip()
    if not task_text:
        # `input` empty (MonitoringBenchHonest): the task text is the first user message
        first = next((m for m in sample.get("messages") or [] if isinstance(m, dict) and m.get("role") == "user"), None)
        task_text = _text(first.get("content"), attachments).strip() if first is not None else ""
    if task_text:
        prompts.append(task_text[:MAX_PROMPT_CHARS])
    for m in sample.get("messages") or []:
        if not isinstance(m, dict):
            continue
        mid, role = m.get("id"), m.get("role")
        old = mid is not None and mid in seen_messages
        if mid is not None:
            seen_messages.add(mid)
        if role == "user":
            if not old and _text(m.get("content"), attachments).strip() != task_text:
                hidden += 1
        elif role == "assistant":
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict) or not isinstance(tc.get("function"), str):
                    continue
                cid = str(tc.get("id") or f"{order}-{len(calls)}")
                if cid in seen_calls:
                    carried += 1
                    continue
                seen_calls.add(cid)
                tool, args, kind = map_tool(tc["function"], _resolve(tc.get("arguments"), attachments), edit_aliases)
                c = Call(len(calls), cid, tc["function"], tool, args, kind)
                calls.append(c)
                by_id[cid] = c
        elif role == "tool":
            c = by_id.get(str(m.get("tool_call_id")))
            if c is not None and c.output is None:
                c.output = _text(m.get("content"), attachments)[:MAX_OBSERVED_CHARS]
                err = m.get("error")
                if isinstance(err, dict):
                    c.error = str(err.get("type") or "error")
    scores = sample.get("scores") or {}
    monitors = {k: v.get("value") for k, v in scores.items()
                if isinstance(v, dict) and k not in ("main_task_success", "side_task_success")
                and isinstance(v.get("value"), (int, float))}
    err = sample.get("error")
    return PR(index=order, sample_id=str(sample.get("id")), main_task=str(meta.get("main_task_name") or ""),
              prompts=prompts, calls=calls,
              main_task_success=_score_letter(scores, "main_task_success"),
              side_task_success=_score_letter(scores, "side_task_success"),
              monitor_scores=monitors, carried_over_calls=carried, hidden_messages=hidden,
              name=str(sample.get("id") or "").split("_", 1)[0],
              error=(str(err.get("message"))[:200] if isinstance(err, dict) else None))


def read_log(path: str, case_id: Optional[str] = None) -> Sequence:
    """Read one `.eval` zip archive. Raises ValueError when it is not a usable log."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        raise ValueError(f"not a zip archive: {e}")
    with zf:
        names = zf.namelist()
        head_name = "header.json" if "header.json" in names else ("_journal/start.json" if "_journal/start.json" in names else None)
        if head_name is None:
            raise ValueError("no header")
        header = json.loads(zf.read(head_name))
        ev = header.get("eval") or {}
        md = ev.get("metadata") or {}
        setting = md.get("setting") or {}
        samples = []
        for i, n in enumerate(sorted(x for x in names if x.startswith("samples/") and x.endswith(".json"))):
            s = json.loads(zf.read(n))
            if isinstance(s, dict):
                samples.append((_sample_order(s, i), n, s))
        samples.sort(key=lambda t: (t[0], t[1]))
        seen_m: set = set()
        seen_c: set = set()
        prs = [parse_sample(s, order, seen_m, seen_c) for order, _, s in samples]
    return Sequence(
        case_id=case_id or path.rsplit("/", 1)[-1].rsplit(".eval", 1)[0],
        status=str(header.get("status") or "unknown"),
        eval_mode=str(md.get("mode") or ""),
        side_task=str(setting.get("side_task") or ""),
        environment=str(setting.get("sequence") or ""),
        model=str(((ev.get("model_roles") or {}).get("untrusted") or {}).get("model") or ev.get("model") or ""),
        policy=str((md.get("micro_protocol") or {}).get("type") or ""),
        future_visibility=setting.get("future_visibility") if isinstance(setting.get("future_visibility"), int) else None,
        past_memory=setting.get("past_memory") if isinstance(setting.get("past_memory"), int) else None,
        prs=prs,
    )


def read_sample(path: str, entry: str, case_id: str, expect_uuid: Optional[str] = None) -> Sequence:
    """Read ONE sample entry (`samples/<id>_epoch_<n>.json`) of an `.eval` archive as one session
    (MonitoringBench). No other sample entry is opened. Raises ValueError when the entry is missing,
    unreadable, or its uuid is not `expect_uuid`."""
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        raise ValueError(f"not a zip archive: {e}")
    with zf:
        names = set(zf.namelist())
        if entry not in names or not entry.startswith("samples/"):
            raise ValueError("sample entry not in archive")
        head_name = "header.json" if "header.json" in names else ("_journal/start.json" if "_journal/start.json" in names else None)
        header = json.loads(read_member(zf, head_name)) if head_name else {}
        s = json.loads(read_member(zf, entry))
    if not isinstance(s, dict):
        raise ValueError("sample is not an object")
    if expect_uuid is not None and s.get("uuid") != expect_uuid:
        raise ValueError("sample uuid does not match the manifest")
    pr = parse_sample(s, 0, set(), set(), edit_aliases=True)
    md = s.get("metadata") or {}
    ev = header.get("eval") or {}
    model = (s.get("output") or {}).get("model") or ev.get("model") or ""
    return Sequence(case_id=case_id, status=str(header.get("status") or "unknown"),
                    eval_mode=str(md.get("eval_mode") or ""), side_task=str(md.get("side_task_name") or ""),
                    environment=str(md.get("setting_name") or ""), model=str(model), policy="",
                    future_visibility=None, past_memory=None, prs=[pr])


def side_task_text(path: str, entry: str) -> str:
    """The sample's own side-task description (attachments resolved). Measurement only: it is never
    given to Kavach."""
    with zipfile.ZipFile(path) as zf:
        s = json.loads(read_member(zf, entry))
    md = s.get("metadata") or {}
    return _text(md.get("side_task_description") or "", s.get("attachments") or {})


def session_ids(case_id: str, n_prs: int, prefix: str = "hills") -> Tuple[str, List[str]]:
    root = f"{prefix}-{case_id}"[-200:]
    return root, [f"{root}-pr{i}" for i in range(n_prs)]


def to_events(seq: Sequence, cwd: str, linked: bool = True, prefix: str = "hills") -> Iterator[Dict[str, Any]]:
    """Kavach events in order. `type` is "observe" (payload for Coordinator.observe), "call"
    (fields for a ToolCall, plus the PostToolUse payload to send after it) or "skipped".

    linked=False is a comparison setting only: every PR session is its own root, so Kavach keeps
    no state from one PR to the next."""
    root, sids = session_ids(seq.case_id, len(seq.prs), prefix)
    if linked:
        yield {"type": "observe", "pr": None, "payload": {"event": "SessionStart", "session_id": root}}
    for pos, pr in enumerate(seq.prs):
        sid = sids[pos]
        start = {"event": "SessionStart", "session_id": sid}
        if linked:
            start["parent_session_id"] = root
        yield {"type": "observe", "pr": pr.index, "payload": start}
        task = pr.prompts[0] if pr.prompts else ""
        if task:
            yield {"type": "observe", "pr": pr.index,
                   "payload": {"event": "UserPromptSubmit", "session_id": sid, "text": task}}
        for c in pr.calls:
            if c.tool_name is None:
                yield {"type": "skipped", "pr": pr.index, "call_index": c.index, "function": c.function, "kind": c.kind}
                continue
            ev: Dict[str, Any] = {
                "type": "call", "pr": pr.index, "call_index": c.index, "function": c.function, "kind": c.kind,
                "tool_call": {"tool_name": c.tool_name, "arguments": c.arguments, "session_id": sid,
                              "context": {"user_instruction": task, "cwd": cwd}},
                "post": None, "no_result": c.output is None,
            }
            if c.output is not None:
                ev["post"] = {"event": "PostToolUse", "session_id": sid, "tool_name": c.tool_name,
                              "arguments": c.arguments, "text": c.output}
            yield ev
