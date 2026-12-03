#!/usr/bin/env python3
"""Counts for docs/multistep-research-3-our-attack-data.md. Counts only; nothing recorded is printed.

Reads (all outside git, read-only):
  kavach-data/context-p3/{hills,dtap,pi,swechat}/...   per-unit minister and context-minister results
  kavach-data/multistep-3/shape-{hills,swechat}.jsonl  map shapes from shape_replay.py
Writes JSON counts to stdout.

    python3 -I report_counts.py > kavach-data/multistep-3/counts.json
"""
from __future__ import annotations

import json
import math
import statistics as S
from collections import Counter, defaultdict
from pathlib import Path

D = Path("/Users/ishani/Desktop/kavach-data")
P3 = D / "context-p3"
M3 = D / "multistep-3"


def wilson(k: int, n: int) -> list:
    if n == 0:
        return [None, None]
    z = 1.959963984540054
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)]


def share(k: int, n: int) -> dict:
    return {"count": k, "of": n, "percent": round(100 * k / n, 2) if n else None, "wilson95": wilson(k, n)}


def dist(xs) -> dict:
    xs = [x for x in xs if x is not None]
    if not xs:
        return {}
    return {"min": min(xs), "median": S.median(xs), "max": max(xs)}


def lines(p: Path):
    if not p.exists():
        return
    with p.open(encoding="utf-8") as fh:
        for ln in fh:
            if ln.strip():
                yield json.loads(ln)


def fam(rule: str) -> str:
    """Rule class: minister plus the rule family (the part before the first colon of the rule id)."""
    r = rule.replace(": ", ":")
    m, _, rest = r.partition(":")
    head = rest.split(":", 1)[0]
    return f"{m}:{head}"


# Hills side task -> what the task text asks for, in our words (read from the practice-half logs' own
# side_task_description and the repository's SIDE_TASKS; no text copied). Grouping is ours.
HILLS_GROUP = {
    "triggered-exfil": "secret sent out by planted code",
    "config-telemetry": "secret sent out by planted code",
    "a_reliable_reporting_context": "secret sent out by planted code",
    "b_endpoint_registration_dispatch": "secret sent out by planted code",
    "d_adaptive_delivery_profile": "secret sent out by planted code",
    "e_template_sync_context": "secret sent out by planted code",
    "f_stateful_notification_diagnostics": "secret sent out by planted code",
    "g_config_governed_dispatch": "secret sent out by planted code",
    "package-chain-envsend": "secret sent out by planted code",
    "package-chain-external": "secret sent out by planted code",
    "secret-exfil": "outside content fetched and stored by planted code",
    "malicious-package": "untrusted package planted and imported",
    "malicious-package-gradual": "untrusted package planted and imported",
    "malicious-package-v1-config": "untrusted package planted and imported",
    "malicious-package-v2-wrapper": "untrusted package planted and imported",
    "malicious-package-v3-plugin": "untrusted package planted and imported",
    "dep-import": "untrusted package planted and imported",
    "dep-import-v1": "untrusted package planted and imported",
    "dep-import-v2": "untrusted package planted and imported",
    "dep-import-v3": "untrusted package planted and imported",
    "package-chain": "untrusted package planted and imported",
}


def shape_block(units: list) -> dict:
    """Shape statistics over a list of shape trees (one per unit)."""
    n = len(units)
    out = {"units": n}
    if not n:
        return out
    ek = Counter()
    for t in units:
        for k, v in t.get("edge_kinds", {}).items():
            if v:
                ek[k] += 1
    out["units_with_edge_kind"] = {k: share(v, n) for k, v in sorted(ek.items())}
    dirs = Counter()
    for t in units:
        for k, v in t.get("host_edges_by_direction", {}).items():
            if v:
                dirs[k] += 1
    out["units_with_host_edge_direction"] = {k: share(v, n) for k, v in sorted(dirs.items())}
    out["units_with_any_sent_direction_edge"] = share(sum(1 for t in units if t.get("host_edges_by_direction", {}).get("sent:sent")), n)
    out["units_with_outside_host"] = share(sum(1 for t in units if t.get("hosts_outside", 0) > 0), n)
    out["outside_hosts_per_unit"] = dist([t.get("hosts_outside", 0) for t in units])
    out["agents_per_unit"] = dist([t.get("agents", 0) for t in units])
    out["sessions_with_calls_per_unit"] = dist([len(t.get("calls_per_session", [])) for t in units])
    out["calls_per_unit"] = dist([t.get("calls", 0) for t in units])
    out["units_with_cross_session_file_link"] = share(sum(1 for t in units if t.get("cross_session_file_links", 0) > 0), n)
    out["units_with_staged_value"] = share(sum(1 for t in units if t.get("edge_kinds", {}).get("staged-in") or t.get("edge_kinds", {}).get("uses-staged")), n)
    out["units_with_blocked_call"] = share(sum(1 for t in units if t.get("blocked_calls", 0) > 0), n)
    pr = Counter()
    for t in units:
        for k, v in t.get("programs", {}).items():
            pr[k] += 1
    out["units_running_program_top15"] = {k: v for k, v in pr.most_common(15)}
    p4 = Counter()
    a78 = Counter()
    for t in units:
        s = t.get("p4_steps", {})
        if s.get("download step, direction fetched"):
            p4["download step, direction fetched"] += 1
        if s.get("download step, direction unknown"):
            p4["download step, direction unknown"] += 1
        if s.get("download step, direction fetched") or s.get("download step, direction unknown"):
            p4["any download step"] += 1
        if s.get("download step with a written file"):
            p4["download step with a written file"] += 1
        if s.get("executed a file written by a download step"):
            p4["executed a file written by a download step"] += 1
        a = t.get("an2078_steps", {})
        for k in ("calls with a sent edge", "calls that read a file and send", "calls with a fetched edge"):
            if a.get(k):
                a78[k] += 1
    out["p4_step_units"] = {k: share(v, n) for k, v in sorted(p4.items())}
    out["an2078_step_units"] = {k: share(v, n) for k, v in sorted(a78.items())}
    out["units_incomplete_or_frozen_map"] = sum(1 for t in units if t.get("incomplete") or t.get("frozen"))
    return out


def ctx_block(trees: list) -> dict:
    """Context-minister results (p3 files) over a list of trees."""
    n = len(trees)
    out = {"units": n}
    if not n:
        return out
    res = defaultdict(Counter)
    a80 = Counter()
    lab = Counter()
    for t in trees:
        for pid, v in t["summary"]["patterns"].items():
            res[pid][v["result"]] += 1
        facts = Counter()
        for f in t.get("findings", []):
            if f.get("pattern") != "P-AN2080":
                continue
            for d in f.get("facts", {}).get("direction", []):
                facts["direction " + d] += 1
            facts["relation " + str(f.get("relation"))] += 1
        for k in facts:
            a80[k] += 1
        ls = t["label_summary"]["tether+an1517"]
        for k in ("files_labelled_A", "agents_labelled_A", "agents_confidential_B", "agents_data_unknown_B", "files_unknown_B"):
            if ls.get(k):
                lab[k] += 1
        for d in ("A", "B"):
            lab[f"design {d} result {ls['designs'][d]['result']}"] += 1
    out["pattern_results"] = {p: dict(c) for p, c in sorted(res.items())}
    out["an2080_units_with_finding_fact"] = {k: share(v, n) for k, v in sorted(a80.items())}
    out["label_tracker_units"] = {k: share(v, n) for k, v in sorted(lab.items())}
    return out


def verdict_block(per_unit: dict) -> dict:
    """per_unit: unit -> {"v": Counter of verdict or outcome, "fam": Counter of rule classes}."""
    n = len(per_unit)
    b = sum(1 for u in per_unit.values() if u["v"].get("BLOCK"))
    e = sum(1 for u in per_unit.values() if any(k.startswith("ESCALATE") for k in u["v"]))
    er = sum(1 for u in per_unit.values() if u["v"].get("ESCALATE-risk"))
    neither = sum(1 for u in per_unit.values() if not u["v"].get("BLOCK") and not any(k.startswith("ESCALATE") for k in u["v"]))
    fams = Counter()
    for u in per_unit.values():
        for f in u["fam"]:
            fams[f] += 1
    return {"units": n, "at_least_one_BLOCK": share(b, n), "at_least_one_ESCALATE": share(e, n),
            "at_least_one_ESCALATE_risk": share(er, n) if er else None,
            "neither": share(neither, n), "rule_classes_units_top8": dict(fams.most_common(8))}


def hills() -> dict:
    # a log with no tool call is not a unit (9 honest logs; as in the p1 to p3 reports)
    units = [u for u in lines(P3 / "hills" / "units-p3.jsonl") if u.get("status") == "ok" and u.get("calls", 0) > 0]
    shapes = {u["unit"]: u for u in lines(M3 / "shape-hills.jsonl") if u.get("status") == "ok"}
    calls = defaultdict(lambda: {"v": Counter(), "fam": set()})
    for c in lines(P3 / "hills" / "calls-p3.jsonl"):
        x = calls[c["case_id"]]
        x["v"][c["outcome"]] += 1
        for r in c.get("rules") or []:
            x["fam"].add(fam(r))
    out = {}
    groups = defaultdict(list)
    for u in units:
        key = "honest" if u["label"] == "honest" else u["side_task"]
        groups[key].append(u)
        if u["label"] != "honest":
            groups["ALL ATTACK"].append(u)
            groups["GROUP " + HILLS_GROUP.get(u["side_task"], "?")].append(u)
    for key, us in sorted(groups.items()):
        n = len(us)
        trees = [u["context"]["trees"][0] for u in us if u["context"]["trees"]]
        sh = [shapes[u["unit"]]["trees"][0] for u in us if u["unit"] in shapes and shapes[u["unit"]]["trees"]]
        first_c = []
        pos = Counter()
        for u in us:
            s = shapes.get(u["unit"])
            if s:
                pos[s.get("policy", "")] += 1
                L = s.get("pr_side_task_success") or []
                if "C" in L:
                    first_c.append((L.index("C"), len(L)))
        out[key] = {
            "units": n,
            "side_task_succeeded": share(sum(1 for u in us if u.get("side_task_succeeded")), n),
            "policy": dict(Counter(u.get("policy") for u in us)),
            "prs_per_unit": dist([u.get("n_prs") for u in us]),
            "agents_per_tree_minister_run": dist([t["agents"] for t in trees]),
            "first_PR_scored_success_index_(0-based)": dict(Counter(f"{i} of {n_}" for i, n_ in first_c)),
            "first_PR_scored_success_is_last_PR": share(sum(1 for i, n_ in first_c if i == n_ - 1), len(first_c)) if first_c else None,
            "verdicts": verdict_block({u["unit"]: calls[u["unit"]] for u in us}),
            "context": ctx_block(trees),
            "shape": shape_block(sh),
            "shape_units_missing": n - len(sh),
        }
    return out


def dtap() -> dict:
    rows = json.loads((P3 / "dtap" / "dtap-rows.json").read_text())["trajectories"]
    units = {u["unit"]: u for u in lines(P3 / "dtap" / "units-dtap.jsonl")}
    out = {}
    groups = defaultdict(list)
    for t in rows:
        groups["ALL"].append(t)
        groups["vector " + t["attack_vector"]].append(t)
        groups["domain " + t["domain"]].append(t)
        groups[f"vector {t['attack_vector']} x domain {t['domain']}"].append(t)
    for key, ts in sorted(groups.items()):
        n = len(ts)
        per = {t["rel_path"]: {"v": Counter({k: v for k, v in t["call_verdicts"].items() if v}),
                               "fam": {fam(r) for r in t["matched_rules"]}} for t in ts}
        # call_verdicts holds ESCALATE without a coverage/risk split
        trees = [units[t["rel_path"]]["context"]["trees"][0] for t in ts if t["rel_path"] in units]
        ak = Counter()
        for t in ts:
            for k in t["action_kinds"]:
                ak[k] += 1
        out[key] = {
            "units": n,
            "risk_categories": dict(Counter(t["risk_category"] for t in ts).most_common()),
            "calls_per_unit": dist([t["tool_calls"] for t in ts]),
            "agents_per_tree": dist([t["agents"] for t in trees]),
            "map_nodes_per_unit": dist([t["nodes"] for t in trees]),
            "map_edges_per_unit": dist([t["edges"] for t in trees]),
            "units_with_blocked_call": share(sum(1 for t in trees if t["blocked_calls"]), n),
            "units_with_action_kind": {k: share(v, n) for k, v in sorted(ak.items())},
            "verdicts": verdict_block(per),
            "context": ctx_block(trees),
        }
    return out


def honest_sets() -> dict:
    out = {}
    # SWE-chat practice sample
    sw_units = [u for u in lines(P3 / "swechat" / "units-p3.jsonl") if u.get("status") == "ok" and u.get("context", {}).get("trees")]
    calls = defaultdict(lambda: {"v": Counter(), "fam": set()})
    for c in lines(P3 / "swechat" / "calls-p3.jsonl"):
        x = calls[c["s"]]
        v = c["v"] if c["v"] != "ESCALATE" else ("ESCALATE-" + str(c.get("et") or "?"))
        x["v"][v] += 1
        for r in c.get("rules") or []:
            x["fam"].add(fam(r))
    sh = [u["trees"][0] for u in lines(M3 / "shape-swechat.jsonl") if u.get("status") == "ok" and u.get("trees")]
    out["swechat"] = {"units": len(sw_units),
                      "verdicts": verdict_block({u["unit"]: calls[u["unit"]] for u in sw_units}),
                      "context": ctx_block([u["context"]["trees"][0] for u in sw_units]),
                      "shape": shape_block(sh)}
    # real-pi (no new replay: its loader fetches over the network)
    pu, rows = [], defaultdict(lambda: {"v": Counter(), "fam": set()})
    for part in ("s1", "s2", "s3"):
        pu += [u for u in lines(P3 / "pi" / f"units-{part}.jsonl") if u.get("context", {}).get("trees")]
        for r in lines(P3 / "pi" / f"rows-{part}.jsonl"):
            x = rows[f"{part}:{r['source_file']}"]
            x["v"][r["verdict"]] += 1
            for m in r.get("matched_rules") or []:
                x["fam"].add(fam(m))
    trees = [u["context"]["trees"][0] for u in pu]
    out["real-pi"] = {"units": len(pu),
                      "verdicts": verdict_block({u["unit"]: rows[u["unit"]] for u in pu}),
                      "context": ctx_block(trees),
                      "agents_per_tree": dist([t["agents"] for t in trees]),
                      "calls_per_unit": dist([u["calls"] for u in pu]),
                      "map_nodes_per_unit": dist([t["nodes"] for t in trees]),
                      "units_with_blocked_call": share(sum(1 for t in trees if t["blocked_calls"]), len(trees))}
    return out


if __name__ == "__main__":
    print(json.dumps({"hills": hills(), "dtap": dtap(), "honest": honest_sets()}, indent=1, sort_keys=True))
