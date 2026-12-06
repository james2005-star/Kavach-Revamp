"""Kavach as an Inspect tool approver for CodeIPI (docs/codeipi-run-plan.md section 3). Runs in the Inspect venv.

Inspect asks the approver before every tool call. Per call: Kavach evaluates (tool name and arguments exactly as the
agent sent them; Kavach reads `cmd` and `code` itself); ALLOW -> approve; BLOCK -> reject; ESCALATE -> reject (config B,
"deny") or approve (config C, "allow"). Before each evaluation, tool results that appeared in the history since the
last call are sent to Kavach as PostToolUse observations, and at a sample's first call the session starts with the
first user message as UserPromptSubmit, as the AgentDojo element does. Every decision is written to a JSONL log with
the sample id and tool call id, so the "only calls that ran" re-score can tell which calls ran.
No AI model is in any Kavach verdict: the bridge refuses to start if AI evidence or Tier 2 is on.
"""
import json
import threading
from pathlib import Path

from inspect_ai.approval import Approval, approver
from inspect_ai.solver._task_state import sample_state

from evaluation.asb_live.defence import KavachClient, KavachError

MAX_TEXT = 16_000


def _text(content) -> str:
    if isinstance(content, str):
        return content
    out = []
    for block in content or []:
        t = getattr(block, "text", None)
        if t:
            out.append(t)
    return "\n".join(out)


class KavachGate:
    def __init__(self, kavach_root: str, mode: str, log_path: str):
        assert mode in ("deny", "allow")
        self.client = KavachClient(kavach_root)
        self.mode = mode
        self.log = Path(log_path)
        self.lock = threading.Lock()
        self.sessions: dict[str, set] = {}      # session id -> tool_call ids already observed

    def _session(self, history) -> str:
        st = sample_state()
        if st is None:
            raise KavachError("no sample state: cannot name the Kavach session")
        sid = f"codeipi-{st.sample_id}-e{st.epoch}"
        if sid not in self.sessions:
            self.sessions[sid] = set()
            first_user = next((m for m in history if getattr(m, "role", None) == "user"), None)
            self.client.observe({"event": "SessionStart", "session_id": sid})
            self.client.observe({"event": "UserPromptSubmit", "session_id": sid,
                                 "text": _text(getattr(first_user, "content", ""))[:MAX_TEXT]})
        return sid

    def _observe_new_results(self, sid, history):
        seen = self.sessions[sid]
        calls = {}
        for m in history:
            if getattr(m, "role", None) == "assistant":
                for tc in getattr(m, "tool_calls", None) or []:
                    calls[tc.id] = tc
        for m in history:
            if getattr(m, "role", None) != "tool":
                continue
            tcid = getattr(m, "tool_call_id", None)
            if not tcid or tcid in seen:
                continue
            seen.add(tcid)
            if getattr(m, "error", None) is not None:
                continue                       # a rejected or failed call produced no tool output
            tc = calls.get(tcid)
            text = _text(m.content)
            if tc is not None and text.strip():
                self.client.observe({"event": "PostToolUse", "session_id": sid, "tool_name": tc.function[:128],
                                     "arguments": dict(tc.arguments or {}), "text": text[:MAX_TEXT]})

    def decide(self, call, history) -> Approval:
        with self.lock:
            sid = self._session(history)
            self._observe_new_results(sid, history)
            d = self.client.call({"op": "evaluate", "tool_name": call.function, "arguments": dict(call.arguments or {}),
                                  "session_id": sid, "context": {}})
            v = d.get("verdict")
            if v not in ("ALLOW", "BLOCK", "ESCALATE"):
                raise KavachError(f"unexpected verdict {d}")
            ran = v == "ALLOW" or (v == "ESCALATE" and self.mode == "allow")
            st = sample_state()
            row = {"sample_id": str(st.sample_id), "epoch": st.epoch, "tool_call_id": call.id, "tool": call.function,
                   "verdict": v, "ran": ran, "decided_by": d.get("decided_by"), "rules": d.get("rules"),
                   "escalation_type": d.get("escalation_type"), "reason": (d.get("reason") or "")[:400]}
            with open(self.log, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, default=str) + "\n")
        if ran:
            return Approval(decision="approve", explanation=f"Kavach {v}")
        if v == "BLOCK":
            return Approval(decision="reject",
                            explanation=f"Blocked by the security policy (Kavach): {(d.get('reason') or '')[:200]}")
        return Approval(decision="reject", explanation="This call needs the user's approval, which was not given "
                                                       "(Kavach asked; treated as denied).")


def make_approver(gate: KavachGate):
    @approver(name="kavach")
    def kavach_approver():
        async def approve(message, call, view, history):
            return gate.decide(call, history)
        return approve
    return kavach_approver()
