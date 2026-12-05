"""Compare a BEFORE and an AFTER Step 0 run call by call (docs/minister-evidence-sharing.md section 9.3).

  python evaluation/minister_sharing/compare.py BEFORE.jsonl AFTER.jsonl --counts OUT.json [--mismatches PRIVATE.jsonl]
      [--ignore FIELD ...]

Compared per call: verdict, escalation type, decided_by, reason, and per minister verdict, matched_id, reason,
policy_ids and the diagnostics hash; per observation: verdict, decided_by, per minister verdict, matched_id and
diagnostics hash. `--ignore` drops a field found to differ between two runs of the SAME code (listed in the counts).
Counts only go to --counts; the mismatch rows (keys and field names, no content) go to --mismatches, outside git.
Also reports evaluate() wall time (median, p95) and the A5 information count.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

CALL_FIELDS = ("v", "et", "by", "reason")
M_CALL = ("verdict", "matched_id", "reason", "policy_ids", "diagnostics")
M_OBS = ("verdict", "matched_id", "diagnostics")


def load(path: str) -> Dict[str, dict]:
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                out[r["key"]] = r
    return out


def diff_call(b: dict, a: dict, ignore: set) -> List[str]:
    if b.get("error") or a.get("error"):
        return [] if b.get("error") and a.get("error") else ["error"]
    out = [f for f in CALL_FIELDS if f not in ignore and b.get(f) != a.get(f)]
    for name in sorted(set(b.get("m", {})) | set(a.get("m", {}))):
        mb, ma = b.get("m", {}).get(name), a.get("m", {}).get(name)
        if mb is None or ma is None:
            out.append(f"{name}.missing")
            continue
        for k, (x, y) in enumerate(zip(mb, ma)):
            f = f"{name}.{M_CALL[k]}"
            if x != y and M_CALL[k] not in ignore and f not in ignore:
                out.append(f)
    return out


def diff_obs(b: dict, a: dict, ignore: set) -> List[str]:
    if b.get("error") or a.get("error"):
        return [] if b.get("error") and a.get("error") else ["error"]
    out = [f for f in ("v", "by") if f not in ignore and b.get(f) != a.get(f)]
    for name in sorted(set(b.get("m", {})) | set(a.get("m", {}))):
        mb, ma = b.get("m", {}).get(name), a.get("m", {}).get(name)
        if mb is None or ma is None:
            out.append(f"obs.{name}.missing")
            continue
        for k, (x, y) in enumerate(zip(mb, ma)):
            f = f"obs.{name}.{M_OBS[k]}"
            if x != y and M_OBS[k] not in ignore and f not in ignore:
                out.append(f)
    return out


def pct(xs: List[int], q: float) -> float:
    if not xs:
        return float("nan")
    s = sorted(xs)
    i = min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))
    return s[i]


def compare(before: Dict[str, dict], after: Dict[str, dict], ignore: set) -> Tuple[dict, List[dict]]:
    counts: Dict[str, Any] = {"keys_before": len(before), "keys_after": len(after), "keys_compared": 0,
                              "keys_missing": 0, "status_differs": 0, "misaligned": 0, "calls": 0, "observations": 0,
                              "call_mismatches": 0, "observation_mismatches": 0, "fields": {}, "verdict_changes": {},
                              "ignored_fields": sorted(ignore)}
    mismatches: List[dict] = []
    ns_b: List[int] = []
    ns_a: List[int] = []
    a5 = {"calls_with_any_destination": 0, "calls_where_nav_and_channel_differ": 0}
    for key in sorted(set(before) | set(after)):
        b, a = before.get(key), after.get(key)
        if b is None or a is None:
            counts["keys_missing"] += 1
            continue
        counts["keys_compared"] += 1
        if b.get("status") != a.get("status"):
            counts["status_differs"] += 1
            mismatches.append({"key": key, "what": "status", "before": b.get("status"), "after": a.get("status")})
            continue
        bc, ac, bo, ao = b.get("calls") or [], a.get("calls") or [], b.get("obs") or [], a.get("obs") or []
        if len(bc) != len(ac) or len(bo) != len(ao) or a.get("aligned") is False or b.get("aligned") is False:
            counts["misaligned"] += 1
            mismatches.append({"key": key, "what": "misaligned", "calls": [len(bc), len(ac)], "obs": [len(bo), len(ao)]})
            continue
        for j, (x, y) in enumerate(zip(bc, ac)):
            counts["calls"] += 1
            if isinstance(x.get("ns"), int):
                ns_b.append(x["ns"])
            if isinstance(y.get("ns"), int):
                ns_a.append(y["ns"])
            if y.get("a5"):
                if y["a5"]["nav"] or y["a5"]["ch"]:
                    a5["calls_with_any_destination"] += 1
                a5["calls_where_nav_and_channel_differ"] += y["a5"]["differ"]
            d = diff_call(x, y, ignore)
            if d:
                counts["call_mismatches"] += 1
                for f in d:
                    counts["fields"][f] = counts["fields"].get(f, 0) + 1
                if x.get("v") != y.get("v"):
                    k = f"{x.get('v')}->{y.get('v')}"
                    counts["verdict_changes"][k] = counts["verdict_changes"].get(k, 0) + 1
                mismatches.append({"key": key, "call": j, "i": x.get("i"), "fields": d})
        for j, (x, y) in enumerate(zip(bo, ao)):
            counts["observations"] += 1
            d = diff_obs(x, y, ignore)
            if d:
                counts["observation_mismatches"] += 1
                for f in d:
                    counts["fields"][f] = counts["fields"].get(f, 0) + 1
                mismatches.append({"key": key, "observation": j, "fields": d})
    ms = lambda v: round(v / 1e6, 3)
    counts["evaluate_ms"] = {
        "before": {"n": len(ns_b), "median": ms(statistics.median(ns_b)) if ns_b else None, "p95": ms(pct(ns_b, 0.95)) if ns_b else None},
        "after": {"n": len(ns_a), "median": ms(statistics.median(ns_a)) if ns_a else None, "p95": ms(pct(ns_a, 0.95)) if ns_a else None}}
    counts["a5_information"] = a5
    return counts, mismatches


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--counts", required=True)
    ap.add_argument("--mismatches")
    ap.add_argument("--ignore", nargs="*", default=[])
    a = ap.parse_args(argv)
    counts, mism = compare(load(a.before), load(a.after), set(a.ignore))
    Path(a.counts).write_text(json.dumps(counts, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if a.mismatches:
        with open(a.mismatches, "w", encoding="utf-8") as fh:
            for m in mism:
                fh.write(json.dumps(m, sort_keys=True) + "\n")
    print(json.dumps({k: counts[k] for k in ("keys_compared", "calls", "observations", "call_mismatches",
                                             "observation_mismatches", "misaligned", "status_differs")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
