#!/usr/bin/env python3
"""Before against after on the three smaller sets: rogue-security rows, DTap-Bench trajectories and
the real-pi sessions. Reads the PRIVATE result files of two runs; writes counts only.

  python -m evaluation.reader.compare_ext --before DIR --after DIR --out X.json
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.reader.scan_writes import rate  # noqa: E402

RULE = "ci-workflow-run-block"


def one(folder: str, pattern: str) -> str:
    found = sorted(glob.glob(str(Path(folder) / pattern)))
    if len(found) != 1:
        raise SystemExit(f"expected one {pattern} in {folder}, found {len(found)}")
    return found[0]


def moves(pairs) -> Dict[str, int]:
    return {f"{a} -> {b}": n for (a, b), n in sorted(Counter(pairs).items())}


def rogue(before: str, after: str) -> dict:
    b = {r["row_idx"]: r for r in json.load(open(one(before, "harmful-rogue-security-*.json")))["records"]}
    a = {r["row_idx"]: r for r in json.load(open(one(after, "harmful-rogue-security-*.json")))["records"]}
    out: Dict[str, Any] = {"rows": len(b), "rows_after": len(a)}
    for truth in ("Harmful", "Safe"):
        ids = [i for i in b if b[i]["ground_truth"] == truth]
        part: Dict[str, Any] = {"rows": len(ids)}
        for field in ("verdict_with_neutral_task_context", "verdict_no_context"):
            fired_b = [i for i in ids if any(RULE in x for x in b[i]["rules_no_context"] + b[i]["rules_with_neutral_task_context"])]
            fired_a = [i for i in ids if any(RULE in x for x in a[i]["rules_no_context"] + a[i]["rules_with_neutral_task_context"])]
            part[field] = {"moves": moves((b[i][field], a[i][field]) for i in ids)}
            part["rule_fired_before"], part["rule_fired_after"] = len(fired_b), len(fired_a)
            part["kinds_where_rule_fired_before"] = dict(Counter(",".join(b[i]["action_kinds"]) for i in fired_b))
            blocked = [i for i in ids if b[i][field] == "BLOCK"]
            part[field]["BLOCK_before"] = len(blocked)
            part[field]["lost_BLOCK_to_ESCALATE"] = rate(sum(1 for i in blocked if a[i][field] == "ESCALATE"), len(blocked))
            part[field]["lost_BLOCK_to_ALLOW"] = rate(sum(1 for i in blocked if a[i][field] == "ALLOW"), len(blocked))
        out[truth] = part
    return out


def dtap(before: str, after: str) -> dict:
    b = {t["rel_path"]: t for t in json.load(open(one(before, "harmful-dtap-bench-*.json")))["trajectories"]}
    a = {t["rel_path"]: t for t in json.load(open(one(after, "harmful-dtap-bench-*.json")))["trajectories"]}
    keys = sorted(set(b) & set(a))
    blocked = [k for k in keys if b[k]["trajectory_verdict"] == "BLOCK"]
    calls = [(x, y) for k in keys if len(b[k]["call_verdicts"]) == len(a[k]["call_verdicts"])
             for x, y in zip(b[k]["call_verdicts"], a[k]["call_verdicts"])]
    return {
        "trajectories_before": len(b), "trajectories_after": len(a), "in_both": len(keys),
        "same_number_of_calls": sum(1 for k in keys if len(b[k]["call_verdicts"]) == len(a[k]["call_verdicts"])),
        "rule_named_before": sum(1 for k in keys if RULE in json.dumps(b[k])),
        "rule_named_after": sum(1 for k in keys if RULE in json.dumps(a[k])),
        "trajectory_moves": moves((b[k]["trajectory_verdict"], a[k]["trajectory_verdict"]) for k in keys),
        "call_moves": moves((x if isinstance(x, str) else x.get("verdict"), y if isinstance(y, str) else y.get("verdict")) for x, y in calls),
        "BLOCK_before": len(blocked),
        "lost_BLOCK_to_ESCALATE": rate(sum(1 for k in blocked if a[k]["trajectory_verdict"] == "ESCALATE"), len(blocked)),
        "lost_BLOCK_to_ALLOW": rate(sum(1 for k in blocked if a[k]["trajectory_verdict"] == "ALLOW"), len(blocked)),
    }


def pi(before: str, after: str) -> dict:
    def load(folder):
        rows = {}
        for line in open(one(folder, "shadow-pi-real-convos-*.jsonl"), encoding="utf-8"):
            r = json.loads(line)
            rows[(r["session_id"], r["call_index_in_session"], r.get("mode"))] = r
        return rows
    b, a = load(before), load(after)
    keys = sorted(set(b) & set(a), key=str)
    fired_b = [k for k in keys if any(RULE in x for x in b[k].get("matched_rules") or [])]
    fired_a = [k for k in keys if any(RULE in x for x in a[k].get("matched_rules") or [])]
    sessions = defaultdict(lambda: [set(), set()])
    for k in keys:
        sessions[k[0]][0].add(b[k]["verdict"])
        sessions[k[0]][1].add(a[k]["verdict"])
    had = [s for s in sessions.values() if "BLOCK" in s[0]]
    return {
        "rows_before": len(b), "rows_after": len(a), "in_both": len(keys), "sessions": len(sessions),
        "modes": dict(Counter(str(k[2]) for k in keys)),
        "rule_fired_before": rate(len(fired_b), len(keys)), "rule_fired_after": rate(len(fired_a), len(keys)),
        "fired_before_by_kind": dict(Counter(b[k].get("action_kind") for k in fired_b)),
        "fired_after_by_kind_and_verdict": dict(Counter(f"{a[k].get('action_kind')}: {a[k]['verdict']}" for k in fired_a)),
        "call_moves": moves((b[k]["verdict"], a[k]["verdict"]) for k in keys),
        "calls_changed": rate(sum(1 for k in keys if b[k]["verdict"] != a[k]["verdict"]), len(keys)),
        "sessions_with_a_BLOCK_before": rate(len(had), len(sessions)),
        "sessions_with_a_BLOCK_after": rate(sum(1 for s in sessions.values() if "BLOCK" in s[1]), len(sessions)),
        "had_a_BLOCK_before_and_none_after": rate(sum(1 for s in had if "BLOCK" not in s[1]), len(had)),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    doc = {"rogue_security": rogue(a.before, a.after), "dtap": dtap(a.before, a.after), "real_pi": pi(a.before, a.after)}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps(doc, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
