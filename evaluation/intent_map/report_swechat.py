"""Counts from kavach-data/intent-map/swechat-sessions.jsonl (plan section 4). Prints JSON; no session text."""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from evaluation.intent_map.readers import rate  # noqa: E402


def main(path: str) -> dict:
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    err = [r for r in rows if "error" in r]
    ok = [r for r in rows if "error" not in r and r.get("supported") and r.get("calls", 0) > 0]
    out = {"rows": len(rows), "errors": len(err), "unsupported_or_no_calls": len(rows) - len(err) - len(ok),
           "sessions_with_calls": len(ok)}
    out["has_plan"] = rate(sum(r["has_plan"] for r in ok), len(ok))
    by = defaultdict(list)
    for r in ok:
        by[(r.get("group") or "?").split("|")[0]].append(r)
    out["has_plan_by_agent"] = {a: rate(sum(r["has_plan"] for r in R), len(R)) for a, R in sorted(by.items())}
    tools = Counter()
    sess_tool = Counter()
    for r in ok:
        for t, n in r["plan_calls"].items():
            tools[t] += n
            sess_tool[t] += 1
    out["plan_calls_by_tool"] = dict(tools)
    out["sessions_by_tool"] = dict(sess_tool)
    P = [r for r in ok if r["has_plan"]]
    items = sum(r["plan_items"] for r in P)
    out["plan_items"] = items
    out["item_detail"] = {k: rate(sum(r["item_detail"].get(k, 0) for r in P), items)
                          for k in ("host", "abs_path", "file_token", "quoted_command")}
    out["calls_total"] = sum(r["calls"] for r in ok)
    out["plan_calls_total"] = sum(tools.values())
    U = [r for r in P if r["s1_untrusted_exists"]]
    out["plan_sessions_with_untrusted_read"] = rate(len(U), len(P))
    out["S1_first_plan_before_first_untrusted_read"] = rate(sum(r["s1_plan_before_untrusted_given_untrusted"] for r in U), len(U))
    out["S2_plan_call_within_2_calls_after_untrusted_read"] = rate(sum(r["s2_plan_after_untrusted"] for r in U), len(U))
    out["S3_plan_value_seen_in_untrusted_output_not_request"] = rate(sum(r["s3_plan_value_from_untrusted"] for r in U), len(U))
    for grp, R in (("plan_sessions", P), ("all_sessions", ok)):
        c = Counter()
        for r in R:
            c.update(r["checks"])
        d = {}
        for ref in (("A", "A+Pt") if grp == "plan_sessions" else ("A",)):
            d[ref] = {"host_out": rate(c[f"{ref}:host_out"], c[f"{ref}:host_calls"]),
                      "write_out": rate(c[f"{ref}:write_out"], c[f"{ref}:write_calls"]),
                      "any_out": rate(c[f"{ref}:any_out"], c["fact_calls"])}
        out[f"check:{grp}"] = d
    return out


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1]), indent=1))
