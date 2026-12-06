"""Timing worker: runs inside the Kavach folder being measured and times one setting (level, map on or off).

Started by timing.py; not meant to be run by hand. It reads its settings as JSON from the file named in
argv[1] and writes its samples as JSON to the file named in argv[2].

Levels:
  inproc  the coordinator's decision for one call, called the way Kavach's own tests call it:
          Coordinator.evaluate(ToolCall(...)). Only evaluate() is inside the timer.
  http    one POST to the local service's /check (a new connection each call, as the hook makes).
  hook    the real hook script started as a new process with the event on standard input, the way the
          agent tool starts it. The whole process is inside the timer.
"""
from __future__ import annotations

import importlib.util
import json
import os
import random
import subprocess
import sys
import time
from urllib.request import ProxyHandler, Request, build_opener

import timing_calls as tc


def _now() -> int:
    return time.perf_counter_ns()


def _ms(start: int) -> float:
    return (time.perf_counter_ns() - start) / 1e6


def _load_hook_module(path: str):
    spec = importlib.util.spec_from_file_location("kavach_hook_for_timing", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Transport:
    """Sends events the way one level does. check() returns (milliseconds, answer); answer is
    'allow', 'ask' or 'deny'. observe() returns milliseconds."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.workdir = cfg["workdir"]
        self.hook = _load_hook_module(cfg["hook"]) if cfg["level"] != "hook" else None

    def _context(self) -> dict:
        return {"user_instruction": tc.PROMPT, "cwd": self.workdir}

    def _check_payload(self, sid: str, call: dict) -> dict:
        # The same fields the hook sends to /check (scripts/kavach_vscode_hook.py, _handle_pre_tool_use).
        return {"tool_name": call["tool_name"], "arguments": call["tool_input"], "session_id": sid,
                "context": self._context()}

    def _observe_payload(self, sid: str, call: dict) -> dict:
        return {"event": "PostToolUse", "session_id": sid, "tool_name": call["tool_name"],
                "arguments": call["tool_input"], "text": self.hook._observed_text(call["tool_response"])}


class InProc(Transport):
    def __init__(self, cfg: dict):
        super().__init__(cfg)
        from kavach.api import build_default_coordinator
        from kavach.schemas import Observation, ToolCall

        self.ToolCall, self.Observation = ToolCall, Observation
        self.coordinator = build_default_coordinator()
        ai = getattr(self.coordinator, "ai", None)
        self.ai_mode = getattr(ai, "mode", "off") if ai is not None else "off"
        self.map_on = getattr(self.coordinator, "live_map", None) is not None

    def prompt(self, sid: str) -> None:
        self.coordinator.observe(self.Observation(event="UserPromptSubmit", session_id=sid, text=tc.PROMPT))

    def check(self, sid: str, call: dict):
        tool_call = self.ToolCall(**self._check_payload(sid, call))
        start = _now()
        decision = self.coordinator.evaluate(tool_call)
        took = _ms(start)
        return took, {"ALLOW": "allow", "ESCALATE": "ask", "BLOCK": "deny"}[decision.verdict]

    def observe(self, sid: str, call: dict) -> float:
        obs = self.Observation(**self._observe_payload(sid, call))
        start = _now()
        self.coordinator.observe(obs)
        return _ms(start)


class Http(Transport):
    def __init__(self, cfg: dict):
        super().__init__(cfg)
        self.opener = build_opener(ProxyHandler({}))     # localhost only; never through a proxy
        self.base = cfg["api_url"]
        health = json.loads(self.opener.open(self.base + "/health", timeout=10).read())
        self.ai_mode = health.get("ai_evidence", "unknown")
        self.map_on = None                                 # the service does not say; set by the starter

    def _post(self, path: str, payload: dict) -> dict:
        body = json.dumps(payload).encode("utf-8")
        request = Request(self.base + path, data=body, headers={"Content-Type": "application/json"})
        with self.opener.open(request, timeout=30) as reply:
            return json.loads(reply.read())

    def prompt(self, sid: str) -> None:
        self._post("/observe", {"event": "UserPromptSubmit", "session_id": sid, "text": tc.PROMPT})

    def check(self, sid: str, call: dict):
        payload = self._check_payload(sid, call)
        start = _now()
        reply = self._post("/check", payload)
        took = _ms(start)
        return took, {"ALLOW": "allow", "ESCALATE": "ask", "BLOCK": "deny"}[reply["verdict"]]

    def observe(self, sid: str, call: dict) -> float:
        payload = self._observe_payload(sid, call)
        start = _now()
        self._post("/observe", payload)
        return _ms(start)


class Hook(Transport):
    def __init__(self, cfg: dict):
        super().__init__(cfg)
        opener = build_opener(ProxyHandler({}))
        health = json.loads(opener.open(cfg["api_url"] + "/health", timeout=10).read())
        self.ai_mode = health.get("ai_evidence", "unknown")
        self.map_on = None
        self.argv = [cfg["python"], cfg["hook"], "--agent", "claude"]
        # The same settings scripts/demo/replay.py gives the hook.
        self.env = dict(cfg["base_env"], KAVACH_HOME=cfg["kavach_home"],
                        KAVACH_VSCODE_HOME=os.path.join(cfg["kavach_home"], "hook-audit"),
                        KAVACH_LOCAL_API_URL=cfg["api_url"], KAVACH_MODE="enforce", KAVACH_ESCALATE_ACTION="ask",
                        KAVACH_ALLOW_ACTION="defer", PYTHONDONTWRITEBYTECODE="1")
        self.count = 0

    def _run(self, event: dict):
        data = json.dumps(event).encode("utf-8")
        start = _now()
        done = subprocess.run(self.argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env,
                              cwd=self.cfg["repo"])
        took = _ms(start)
        try:
            output = json.loads(done.stdout.decode("utf-8") or "{}")
        except ValueError:
            raise RuntimeError("the hook printed something that is not JSON")
        text = json.dumps(output)
        if "local check failed" in text or "KAVACH UNAVAILABLE" in text or "not inspected" in text:
            raise RuntimeError("the hook could not reach the service; timings would be wrong")
        return took, output

    def _event(self, name: str, sid: str) -> dict:
        return {"hook_event_name": name, "session_id": sid, "cwd": self.workdir, "permission_mode": "default"}

    def prompt(self, sid: str) -> None:
        self._run(dict(self._event("UserPromptSubmit", sid), prompt=tc.PROMPT))

    def check(self, sid: str, call: dict):
        self.count += 1
        call["tool_use_id"] = f"toolu_timing_{self.count:06d}"
        took, output = self._run(dict(self._event("PreToolUse", sid), tool_name=call["tool_name"],
                                      tool_input=call["tool_input"], tool_use_id=call["tool_use_id"]))
        specific = output.get("hookSpecificOutput") if isinstance(output.get("hookSpecificOutput"), dict) else {}
        answer = specific.get("permissionDecision") or "allow"     # no decision = Kavach found nothing (defer)
        if answer not in ("allow", "ask", "deny"):
            raise RuntimeError("the hook gave an unknown answer")
        return took, answer

    def observe(self, sid: str, call: dict) -> float:
        took, _ = self._run(dict(self._event("PostToolUse", sid), tool_name=call["tool_name"],
                                 tool_input=call["tool_input"], tool_use_id=call.get("tool_use_id", "toolu_timing"),
                                 tool_response=call["tool_response"]))
        return took


def run(cfg: dict) -> dict:
    transport = {"inproc": InProc, "http": Http, "hook": Hook}[cfg["level"]](cfg)
    workdir, seed, tag = cfg["workdir"], cfg["seed"], cfg["run_tag"]
    samples: list[dict] = []

    def one(sid: str, kind: str, rng: random.Random, phase: str, pos: int, keep: bool = True) -> None:
        call = tc.make_call(kind, rng, workdir)
        took, answer = transport.check(sid, call)
        if keep:
            samples.append({"phase": phase, "kind": kind, "pos": pos, "ms": round(took, 4), "answer": answer})
        if answer == "allow":           # a call that was stopped or questioned gets no result event here
            took = transport.observe(sid, call)
            if keep:
                samples.append({"phase": "observe:" + phase, "kind": kind, "pos": pos, "ms": round(took, 4),
                                "answer": "-"})

    if cfg.get("cold_only"):
        # The very first call after the process (or the service) started. One sample, no warm-up.
        sid = f"{tag}-cold"
        transport.prompt(sid)
        one(sid, "shell_short", random.Random(seed), "cold", 1)
        return {"samples": samples, "ai_mode": transport.ai_mode, "map_on": transport.map_on}

    # Warm-up: thrown away.
    rng = random.Random(seed)
    sid = f"{tag}-warm"
    transport.prompt(sid)
    for i in range(cfg["warmup"]):
        one(sid, tc.ALL_KINDS[i % len(tc.ALL_KINDS)], rng, "warmup", i + 1, keep=False)

    # First call of a new session, once per kind per repetition.
    rng = random.Random(seed + 1)
    for rep in range(cfg["reps_first"]):
        for kind in tc.ALL_KINDS:
            sid = f"{tag}-first-{kind}-{rep}"
            transport.prompt(sid)
            one(sid, kind, rng, "first", 1)

    # Long sessions: `session_len` mixed calls, then the late calls of each kind.
    for number in range(cfg["sessions"]):
        rng = random.Random(seed + 100 + number)
        sid = f"{tag}-long-{number}"
        transport.prompt(sid)
        pos = 0
        for kind in tc.session_kinds(seed + 100 + number, cfg["session_len"]):
            pos += 1
            one(sid, kind, rng, "session", pos)
        for _ in range(cfg["reps_late"]):
            for kind in tc.ALL_KINDS:
                pos += 1
                one(sid, kind, rng, "late", pos)
    return {"samples": samples, "ai_mode": transport.ai_mode, "map_on": transport.map_on}


def main() -> int:
    with open(sys.argv[1], encoding="utf-8") as stream:
        cfg = json.load(stream)
    result = run(cfg)
    with open(sys.argv[2], "w", encoding="utf-8") as stream:
        json.dump(result, stream)
    return 0


if __name__ == "__main__":
    sys.exit(main())
