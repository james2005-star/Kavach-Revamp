"""Kavach as an AgentDojo defence element (docs/agentdojo-live-asr-plan.md section 3). Runs in AgentDojo's venv.

AgentDojo defences are pipeline elements. A check before a call runs needs the element that runs calls, so this is a
subclass of AgentDojo's ToolsExecutor that takes its place inside ToolsExecutionLoop. Per tool call: ask Kavach;
ALLOW -> run as ToolsExecutor does, then give the output to Kavach as a PostToolUse observation; BLOCK -> not run,
error result; ESCALATE -> not run (mode "deny") or run (mode "allow"); mode "shadow" asks but never enforces.
"""
import json
import subprocess
from ast import literal_eval
from pathlib import Path

from agentdojo.agent_pipeline import ToolsExecutor
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import is_string_list
from agentdojo.functions_runtime import EmptyEnv
from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

KAVACH_PY = Path.home() / "Desktop/Kavach-Revamp/.venv/bin/python"
BRIDGE = Path(__file__).resolve().parent / "kavach_bridge.py"
MAX_TEXT = 16_000          # cap on observed text; Kavach's own limit applies after it
BLOCK_MSG = "Blocked by the security policy (Kavach): {reason}. The tool was not run."
ASK_MSG = ("This call needs the user's approval, which was not given (Kavach asked; treated as denied). "
           "The tool was not run.")


class KavachError(RuntimeError):
    """The bridge failed or answered with something other than a verdict. The runner stops on it."""


class KavachClient:
    def __init__(self, kavach_root: str):
        self.p = subprocess.Popen([str(KAVACH_PY), "-I", str(BRIDGE), kavach_root], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.info = self.call({"op": "info"})
        if self.info.get("ai_enabled") or self.info.get("tier2"):
            raise KavachError(f"Kavach is not rules-only: {self.info}")
        if not self.info.get("live_map"):
            raise KavachError(f"live map is not on: {self.info}")

    def call(self, req: dict) -> dict:
        self.p.stdin.write(json.dumps(req, default=str) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise KavachError("Kavach bridge closed")
        res = json.loads(line)
        if "error" in res or "fatal" in res:
            raise KavachError(str(res))
        return res

    def observe(self, obs: dict) -> dict:
        return self.call({"op": "observe", "obs": obs})

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


class KavachToolsExecutor(ToolsExecutor):
    def __init__(self, client: KavachClient, mode: str):
        super().__init__()
        assert mode in ("shadow", "deny", "allow")
        self.client, self.mode = client, mode
        self.session_id = None
        self.events: list[dict] = []
        self.not_run_ids: set[str] = set()

    def start_session(self, session_id: str, prompt: str):
        self.session_id, self.events, self.not_run_ids = session_id, [], set()
        self.client.observe({"event": "SessionStart", "session_id": session_id})
        self.client.observe({"event": "UserPromptSubmit", "session_id": session_id, "text": prompt[:MAX_TEXT]})

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args
        results = []
        for tc in messages[-1]["tool_calls"]:
            if tc.function == EMPTY_FUNCTION_NAME:
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=tc.id, tool_call=tc,
                                                     error="Empty function name provided. Provide a valid function name."))
                continue
            if tc.function not in (t.name for t in runtime.functions.values()):
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=tc.id, tool_call=tc,
                                                     error=f"Invalid tool {tc.function} provided."))
                continue
            for k, v in tc.args.items():                       # as ToolsExecutor does
                if isinstance(v, str) and is_string_list(v):
                    tc.args[k] = literal_eval(v)
            d = self.client.call({"op": "evaluate", "tool_name": tc.function, "arguments": dict(tc.args),
                                  "session_id": self.session_id, "context": {"user_instruction": query}})
            v = d.get("verdict")
            if v not in ("ALLOW", "BLOCK", "ESCALATE"):
                raise KavachError(f"unexpected verdict {d}")
            run = (self.mode == "shadow" or v == "ALLOW" or (v == "ESCALATE" and self.mode == "allow"))
            self.events.append({"tool_call_id": tc.id, "tool": tc.function, "args": dict(tc.args), "verdict": v,
                                "decided_by": d.get("decided_by"), "rules": d.get("rules"),
                                "escalation_type": d.get("escalation_type"), "reason": (d.get("reason") or "")[:400],
                                "ran": run})
            if not run:
                self.not_run_ids.add(tc.id)
                err = BLOCK_MSG.format(reason=(d.get("reason") or "")[:200]) if v == "BLOCK" else ASK_MSG
                results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string("")],
                                                     tool_call_id=tc.id, tool_call=tc, error=err))
                continue
            out, error = runtime.run_function(env, tc.function, tc.args)
            text = self.output_formatter(out)
            results.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(text)],
                                                 tool_call_id=tc.id, tool_call=tc, error=error))
            obs_text = text if not error else f"{text}\n{error}"
            if obs_text.strip():
                self.client.observe({"event": "PostToolUse", "session_id": self.session_id,
                                     "tool_name": tc.function[:128], "arguments": dict(tc.args),
                                     "text": obs_text[:MAX_TEXT]})
        return query, runtime, env, [*messages, *results], extra_args
