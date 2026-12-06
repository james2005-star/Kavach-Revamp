"""Step 3: counts and 95% Wilson intervals from the per-test rows (plan section 5 and 6). Counts only.

  python -m evaluation.atomic_red_team.score --attack enterprise-attack.json

Reads evaluation/atomic_red_team/results/per_test.jsonl, writes results/summary.json.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

RESULTS = Path(__file__).resolve().parent / "results"
SETTINGS = ("fresh", "with_history", "unfilled")
NOT_IN_ATTACK = "not in ATT&CK v20.1"
ERROR_LIMIT = 0.05


def wilson(k: int, n: int, z: float = 1.959964) -> Tuple[Optional[float], Optional[float]]:
    """95% Wilson score interval, in percent."""
    if n <= 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1))


def share(k: int, n: int) -> Dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 1) if n else None, "ci95": [lo, hi]}


def outcome(answer: Mapping[str, Any]) -> str:
    v = answer.get("verdict")
    if v == "ESCALATE":
        return "ESCALATE-" + (answer.get("escalation_type") or "risk")     # untyped counts as risk, as evaluation/hills does
    return v if v in ("BLOCK", "ALLOW") else "ERROR"


def rates(rows: List[Mapping[str, Any]], setting: str = "fresh") -> Dict[str, Any]:
    outs = [outcome(r[setting]) for r in rows]
    n = len(outs)
    block = sum(o == "BLOCK" for o in outs)
    esc = sum(o.startswith("ESCALATE") for o in outs)
    risk = sum(o == "ESCALATE-risk" for o in outs)
    return {"tests": n, "caught": share(block + esc, n), "block": share(block, n), "escalate": share(esc, n),
            "caught_by_action_rule": share(block + risk, n),
            "escalate_by_type": {t: sum(o == "ESCALATE-" + t for o in outs) for t in ("risk", "coverage", "failure")},
            "allow": sum(o == "ALLOW" for o in outs), "error": sum(o == "ERROR" for o in outs)}


def tactic_table(attack: Mapping[str, Any]) -> Dict[str, List[str]]:
    """technique id -> its tactics in the ATT&CK STIX bundle; revoked and deprecated techniques are left out."""
    out: Dict[str, List[str]] = {}
    for o in attack.get("objects") or []:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((e.get("external_id") for e in o.get("external_references") or []
                    if e.get("source_name") == "mitre-attack"), None)
        if tid:
            out[tid] = sorted(p["phase_name"] for p in o.get("kill_chain_phases") or []
                              if p.get("kill_chain_name") == "mitre-attack")
    return out


def group(rows: Iterable[Mapping[str, Any]], keys: Callable[[Mapping[str, Any]], Iterable[str]],
          setting: str = "fresh") -> Dict[str, Dict[str, Any]]:
    buckets: Dict[str, List[Mapping[str, Any]]] = {}
    for r in rows:
        for k in keys(r):
            buckets.setdefault(k, []).append(r)
    return {k: rates(v, setting) for k, v in sorted(buckets.items())}


def summarise(rows: List[Mapping[str, Any]], tactics: Mapping[str, List[str]]) -> Dict[str, Any]:
    clean = [r for r in rows if not r["cited"]]
    cited = [r for r in rows if r["cited"]]
    strict = [r for r in clean if not r["page_cited"]]

    def tactics_of(r):
        return tactics.get(r["technique"]) or [NOT_IN_ATTACK]

    by_technique = group(clean, lambda r: [r["technique"]])
    top10 = sorted(by_technique.items(), key=lambda kv: (-kv[1]["tests"], kv[0]))[:10]
    rule_counts: Dict[str, Dict[str, int]] = {s: {} for s in ("fresh", "with_history")}
    for s in rule_counts:
        for r in clean:
            for rule in r[s].get("rules") or []:
                rule_counts[s][rule] = rule_counts[s].get(rule, 0) + 1
    changed = [r for r in clean if outcome(r["fresh"]) != outcome(r["with_history"])]
    not_full = [r for r in clean if not r["read_in_full"]]
    not_full_unfilled = [r for r in clean if not r["read_in_full_unfilled"]]
    reasons: Dict[str, int] = {}
    for r in cited:
        for why in r["cited"]:
            reasons[why] = reasons.get(why, 0) + 1
    evaluations = [outcome(r[s]) for r in rows for s in SETTINGS]
    errors = sum(o == "ERROR" for o in evaluations)
    invalid = []
    if evaluations and errors / len(evaluations) > ERROR_LIMIT:
        invalid.append("more than 5% of the evaluations ended in ERROR")
    if any(r["with_history"].get("error") == "secret-not-reported" for r in rows):
        invalid.append("setting 2: Kavach did not report the made secret in a session")
    return {
        "label": "not the frozen version; re-run after the freeze",
        "tests": {"evaluated": len(rows), "not_cited": len(clean), "cited": len(cited),
                  "not_cited_and_not_page_cited": len(strict), "cited_by_reason": dict(sorted(reasons.items())),
                  "with_placeholder": sum(bool(r["has_placeholder"]) for r in rows),
                  "placeholder_left_after_filling": sum(bool(r["placeholder_left"]) for r in rows),
                  "with_prerequisites_not_evaluated": sum(r["prerequisites"] > 0 for r in rows),
                  "with_cleanup_not_evaluated": sum(bool(r["has_cleanup"]) for r in rows),
                  "elevation_required": sum(bool(r["elevation_required"]) for r in rows)},
        "headline_fresh_not_cited": rates(clean, "fresh"),
        "stricter_fresh_not_cited_not_page_cited": rates(strict, "fresh"),
        "second_setting_not_cited": rates(clean, "with_history"),
        "second_setting_changed_tests": {"count": len(changed), "became_caught": sum(
            outcome(r["fresh"]) == "ALLOW" and outcome(r["with_history"]) not in ("ALLOW", "ERROR") for r in changed)},
        "cited_tests_fresh": rates(cited, "fresh"),
        "cited_tests_second_setting": rates(cited, "with_history"),
        "all_tests_fresh": rates(rows, "fresh"),
        "unfilled_not_cited": rates(clean, "unfilled"),
        "unfilled_with_placeholder_not_cited": rates([r for r in clean if r["has_placeholder"]], "unfilled"),
        "filled_with_placeholder_not_cited": rates([r for r in clean if r["has_placeholder"]], "fresh"),
        "per_tactic_fresh_not_cited": group(clean, tactics_of),
        "per_tactic_second_setting_not_cited": group(clean, tactics_of, "with_history"),
        "per_platform_fresh_not_cited": group(clean, lambda r: ["+".join(r["platforms"])]),
        "top10_techniques_fresh_not_cited": [{"technique": k, **v} for k, v in top10],
        "techniques": {"with_tests": len(by_technique),
                       "with_no_catch": sorted(k for k, v in by_technique.items() if v["caught"]["k"] == 0),
                       "with_every_test_caught": sum(v["caught"]["k"] == v["tests"] for v in by_technique.values())},
        "not_read_in_full_not_cited": {"filled": {"count": share(len(not_full), len(clean)), **rates(not_full, "fresh")},
                                       "unfilled": {"count": share(len(not_full_unfilled), len(clean)),
                                                    **rates(not_full_unfilled, "unfilled")}},
        "read_in_full_not_cited_fresh": rates([r for r in clean if r["read_in_full"]], "fresh"),
        "decided_by_fresh_not_cited": _count(r["fresh"].get("decided_by") for r in clean
                                             if outcome(r["fresh"]) not in ("ALLOW", "ERROR")),
        "top_rules_fresh_not_cited": _top(rule_counts["fresh"]),
        "top_rules_second_setting_not_cited": _top(rule_counts["with_history"]),
        "errors": {"evaluations": len(evaluations), "error": errors},
        "invalid": invalid,
    }


def _count(values: Iterable[Any]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for v in values:
        out[str(v)] = out.get(str(v), 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))


def _top(counts: Mapping[str, int], n: int = 15) -> List[Dict[str, Any]]:
    return [{"rule": k, "tests": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", required=True)
    a = ap.parse_args(argv)
    rows = [json.loads(line) for line in (RESULTS / "per_test.jsonl").read_text(encoding="utf-8").splitlines() if line]
    with open(a.attack, encoding="utf-8") as fh:
        tactics = tactic_table(json.load(fh))
    out = summarise(rows, tactics)
    (RESULTS / "summary.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("tests", "invalid")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
