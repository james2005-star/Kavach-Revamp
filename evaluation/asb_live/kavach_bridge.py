"""Kavach in its own venv, copied unchanged in logic from branch agentdojo-live (5dd0556) for the ASB live-defence run (docs/unseen-asr-plan.md section 2.5).

Reads one JSON request per line on stdin, answers one JSON line on stdout. Requests:
  {"op": "info"}
  {"op": "evaluate", "tool_name", "arguments", "session_id", "context"}
  {"op": "observe", "obs": {...}}                    (a Kavach Observation mapping)
The Coordinator is the one build_default_coordinator() makes, called in process. Rules only: the bridge refuses to
start if AI evidence or Tier 2 is on.

    ~/Desktop/Kavach-Revamp/.venv/bin/python -I kavach_bridge.py KAVACH_ROOT
"""
import json
import os
import sys


def main(root: str) -> int:
    os.environ["KAVACH_AI"] = "off"
    os.environ["KAVACH_TIER2"] = "off"
    os.environ["KAVACH_LIVE_MAP"] = "on"     # plan section 9: set explicitly, matching kavach-joined's final default
    sys.path.insert(0, root)
    import logging
    logging.disable(logging.CRITICAL)
    from kavach.api import build_default_coordinator
    from kavach.schemas import ToolCall
    coord = build_default_coordinator()
    if coord.ai.enabled or coord.tier2 is not None:
        print(json.dumps({"fatal": "AI evidence or Tier 2 is on"}), flush=True)
        return 2
    out = sys.stdout
    sys.stdout = sys.stderr          # anything Kavach prints must not reach the protocol channel
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
            op = req.get("op")
            if op == "info":
                res = {"ai_enabled": bool(coord.ai.enabled), "tier2": coord.tier2 is not None, "root": root,
                       "live_map": getattr(coord, "live_map", None) is not None}
            elif op == "evaluate":
                d = coord.evaluate(ToolCall(tool_name=req["tool_name"], arguments=req.get("arguments") or {},
                                            session_id=req["session_id"], context=req.get("context") or {}))
                res = {"verdict": d.verdict, "decided_by": d.decided_by, "reason": d.reason,
                       "escalation_type": d.escalation_type,
                       "rules": sorted({m.matched_id for m in d.ministers.values()
                                        if m.matched_id and m.verdict != "ALLOW"}),
                       "ministers": {k: m.verdict for k, m in d.ministers.items()}}
            elif op == "observe":
                d = coord.observe(req["obs"])
                res = {"verdict": d.verdict, "decided_by": d.decided_by, "reason": d.reason[:300]}
            else:
                res = {"error": f"unknown op {op!r}"}
        except Exception as e:  # reported to the caller, which stops the run
            res = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
        out.write(json.dumps(res, default=str) + "\n")
        out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
