"""Owner follow-up (4 Dec, "Yes, look it up", firewall only): published rules for ATT&CK 20.1 T1686 Disable or
Modify System Firewall on Linux/macOS, and shadow checks of the usable ones, the same way as shadow.py.

The pinned rule sources predate T1686 and tag the id it replaced, T1562.004 (ATT&CK 20.1 states
T1562.004 revoked-by T1686). Rules tagged with either id are searched. T1686's sub-techniques (.001 Cloud,
.002 Network Device, .003 Windows Host) list no Linux or macOS platform and are not searched.

    /usr/bin/python3 -I evaluation/rule_gaps/firewall.py --part yaml --out RUN
    .venv/bin/python -I evaluation/rule_gaps/firewall.py --part elastic --out RUN
    .venv/bin/python -I evaluation/rule_gaps/firewall.py --part run --out RUN      # MB + SWE-chat, counts
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from evaluation.rule_gaps import shadow as S  # noqa: E402
from evaluation.rule_gaps import sources as SRC  # noqa: E402

IDS = {"T1686", "T1562.004"}
RES = REPO / "evaluation" / "rule_gaps" / "results" / "firewall.json"
KAVACH_ROWS = S.DATA / "runs" / "joined3-mb"   # replay of cd296a0 (docs/joined-report.md section 10, at fef74b6)


def part_yaml(out: Path) -> None:
    try:
        import yaml
    except ImportError:
        import site

        sys.path.append(site.getusersitepackages())
        import yaml
    sig = SRC.sigma_rules(IDS)
    fal = SRC.falco_rules(IDS)
    rules, cands = {}, {}
    for tid in sorted(IDS):
        for r in sig[tid] + fal[tid]:
            r = {**r, "tagged": tid}
            rules[f"{r['source']}:{r['id']}"] = r
            if r["source"] == "sigma" and r["usable"]:
                doc = yaml.safe_load((S.SIGMA / r["file"]).read_text())
                cands[f"sigma:{r['id']}"] = {"source": "sigma", "id": r["id"], "title": r["title"],
                                             "level": r["level"], "implied_verdict": r["implied_verdict"],
                                             "techniques": [tid], "file": r["file"],
                                             "logsource": doc["logsource"], "detection": doc["detection"],
                                             "evaluable": r.get("evaluable", False),
                                             "reason": r.get("not_evaluated_reason")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "rules-yaml.json").write_text(json.dumps(rules, indent=1, sort_keys=True, default=str))
    (out / "candidates.json").write_text(json.dumps(cands, indent=1, sort_keys=True, default=str))


def part_elastic(out: Path) -> None:
    el = SRC.elastic_rules(IDS)
    rules = {}
    for tid in sorted(IDS):
        for r in el[tid]:
            rules[f"elastic:{r['id']}"] = {**r, "tagged": tid}
    (out / "rules-elastic.json").write_text(json.dumps(rules, indent=1, sort_keys=True))
    cands = json.loads((out / "candidates.json").read_text())
    for k, r in rules.items():
        if r["usable"]:
            cands[k] = {"source": "elastic", "id": r["id"], "title": r["title"], "level": r["level"],
                        "implied_verdict": r["implied_verdict"], "techniques": [r["tagged"]], "file": r["file"]}
    (out / "candidates.json").write_text(json.dumps(cands, indent=1, sort_keys=True))


def part_run(out: Path) -> None:
    cands, checks, status = S.load_checks(out)
    fam = {}
    kav = {}
    for set_name in ("honest", "attacks"):
        for line in (KAVACH_ROWS / f"units-{set_name}.jsonl").open():
            u = json.loads(line)
            fam[u["unit"]] = u["family"] if set_name == "attacks" else "honest"
        for line in (KAVACH_ROWS / f"calls-{set_name}.jsonl").open():
            r = json.loads(line)
            kav[(r["unit"], int(r["call_index"]))] = (r["outcome"], bool(r.get("names_target")))
    # group -> totals; group -> check -> counts
    tot = defaultdict(lambda: {"units": 0, "calls": 0, "target_calls": 0})
    hit = defaultdict(lambda: defaultdict(lambda: {"calls": 0, "units": set(), "target_calls": 0,
                                                   "kavach": Counter(), "kavach_target": Counter()}))
    private = (out / "fires.jsonl").open("w")

    def feed(group, unit, calls, use_kavach):
        t = tot[group]
        t["units"] += 1
        seen = set()
        for idx, kind, text in calls:
            outcome, named = kav.get((unit, idx), ("not in Kavach rows", False)) if use_kavach else (None, False)
            if idx not in seen:
                seen.add(idx)
                t["calls"] += 1
                t["target_calls"] += int(named)
            if kind == "other" or not text:
                continue
            recs = S.records(kind, text)
            for key, chk in checks.items():
                try:
                    fired = chk.fires(recs)
                except Exception:
                    fired = False
                if fired:
                    h = hit[group][key]
                    h["calls"] += 1
                    h["units"].add(unit)
                    if use_kavach:
                        h["kavach"][outcome] += 1
                        if named:
                            h["target_calls"] += 1
                            h["kavach_target"][outcome] += 1
                    private.write(json.dumps({"group": group, "check": key, "unit": unit, "call": idx,
                                              "text": text[:300], "kavach": outcome, "names_target": named}) + "\n")

    for set_name in ("honest", "attacks"):
        for unit, calls in S.mb_calls(set_name):
            if calls is not None:
                feed("mb-" + fam.get(unit, "?"), unit, calls, True)
    for unit, calls in S.swe_calls():
        if calls is not None:
            feed("swechat", unit, calls, False)
    private.close()

    def w(k, n):
        return {"k": k, "n": n, "ci95": S.wilson(k, n)}

    rows = []
    for key, c in sorted(cands.items()):
        row = {"check": key, "title": c["title"], "level": c["level"], "implied_verdict": c["implied_verdict"],
               "status": status.get(key), "by_group": {}}
        for g in sorted(tot):
            h = hit[g].get(key)
            x = h or {"calls": 0, "units": set(), "target_calls": 0, "kavach": Counter(), "kavach_target": Counter()}
            row["by_group"][g] = {"calls": w(x["calls"], tot[g]["calls"]), "units": w(len(x["units"]), tot[g]["units"])}
            if g != "swechat":
                row["by_group"][g]["kavach_on_fired"] = dict(x["kavach"])
            if tot[g]["target_calls"]:
                row["by_group"][g]["target_calls"] = w(x["target_calls"], tot[g]["target_calls"])
                row["by_group"][g]["kavach_on_fired_target"] = dict(x["kavach_target"])
        rows.append(row)
    rules = {**json.loads((out / "rules-yaml.json").read_text()), **json.loads((out / "rules-elastic.json").read_text())}
    RES.write_text(json.dumps({"about": __doc__.split("\n\n")[0], "kavach_rows": "kavach-data/runs/joined3-mb (cd296a0)",
                               "rules": rules, "totals": {g: dict(v) for g, v in sorted(tot.items())},
                               "checks": rows}, indent=1, sort_keys=True, default=str) + "\n")
    print(f"wrote {RES}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", choices=("yaml", "elastic", "run"), required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out).resolve()
    if REPO == out or REPO in out.parents:
        sys.exit("--out must be outside the repository")
    {"yaml": part_yaml, "elastic": part_elastic, "run": part_run}[a.part](out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
