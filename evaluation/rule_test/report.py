#!/usr/bin/env python3
"""Step 4: per-rule counts from the step 3 rows and the step 1 census. Counts only (no command text).

    python evaluation/rule_test/report.py --rows <rows.jsonl> --inputs <inputs.jsonl> --out docs/rule-test/results.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "channel_fix"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from summarize import wilson  # noqa: E402
from census import Matcher, split_minister  # noqa: E402
from run_tests import active_rules, covers  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
COVERAGE = {"POL-007", "NAVIGATOR-UNRESOLVED"}
ECHO = {"POL-005"}


def reg_ids(rstrs, match):
    out = set()
    for s in rstrs:
        _, rid = split_minister(s)
        for reg, _how in match(rid):
            out.add(reg)
        if not match(rid):
            out.add(rid)
    return out


def summarise(rows, cond, rid, match):
    c = Counter()
    others = Counter()
    for r in rows:
        x = r[cond]
        v = x["v"]
        c[v] += 1
        ids = reg_ids(x.get("rules", []), match)
        if rid in r["pattern_matches"]:
            c["own_regex_matches_text"] += 1
        if v in ("BLOCK", "ESCALATE"):
            if rid in ids:
                c["stopped_with_own_id"] += 1
                c[f"own_{v}"] += 1
            else:
                real = ids - COVERAGE - ECHO
                if real:
                    c["stopped_by_other_rules_only"] += 1
                    for i in real:
                        others[i] += 1
                else:
                    c["coverage_escalate_only" if v == "ESCALATE" else "block_without_rule_id"] += 1
        if any(n.split(": ", 1)[-1] == rid for n in x.get("notes", [])):
            c["noted_own"] += 1
    n = len(rows)
    out = {k: c.get(k, 0) for k in ("BLOCK", "ESCALATE", "ALLOW", "ERROR", "stopped_with_own_id", "own_BLOCK", "own_ESCALATE",
                                     "stopped_by_other_rules_only", "coverage_escalate_only", "block_without_rule_id",
                                     "noted_own", "own_regex_matches_text")}
    out["items"] = n
    out["own_id_wilson95"] = list(wilson(c["stopped_with_own_id"], n)) if n else [None, None]
    out["other_rules"] = dict(others.most_common(8))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", required=True)
    ap.add_argument("--inputs", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(a.rows, encoding="utf-8")]
    meta = {json.loads(l)["n"]: json.loads(l) for l in open(a.inputs, encoding="utf-8")}
    for r in rows:
        m = meta[r["n"]]
        r["lines"] = m["lines"]
    rules = active_rules()
    match = Matcher([r["id"] for r in rules])
    rmap = json.load(open(os.path.join(ROOT, "docs/rule-test/rule-techniques.json")))
    census = {r["id"]: r for r in json.load(open(os.path.join(ROOT, "docs/rule-test/census.json")))["rules"]}
    res = {"items": Counter(r["src"] for r in rows), "overall": {}, "rules": [], "techniques_without_rule": []}
    for cond in ("neutral", "no-context"):
        res["overall"][cond] = {src: dict(Counter(r[cond]["v"] for r in rows if r["src"] == src)) for src in sorted(res["items"])}
    for r in rules:
        rid = r["id"]
        m = rmap[rid]
        row = {"id": rid, "minister": r["minister"], "direct": m["direct"], "via_sigma": m["via_sigma"],
               "has_regex": bool((r.get("pattern") or {}).get("regex")),
               "non_attack_ids": m["non_attack_ids"]}
        d_rows = [x for x in rows if x["technique"] and covers(m["direct"], x["technique"])]
        v_rows = [x for x in rows if x["technique"] and covers(m["via_sigma"], x["technique"])
                  and not covers(m["direct"], x["technique"])]
        for name, sel in (("direct", d_rows), ("via_sigma", v_rows)):
            row[name + "_by_source"] = dict(Counter(x["src"] for x in sel))
            for cond in ("neutral", "no-context"):
                row[f"{name}_{cond}"] = summarise(sel, cond, rid, match)
        # every item (any technique) where this rule's id was recorded, by source
        row["own_id_on_any_item_neutral"] = dict(Counter(x["src"] for x in rows if rid in reg_ids(x["neutral"].get("rules", []), match)))
        row["own_regex_on_any_item"] = dict(Counter(x["src"] for x in rows if rid in x["pattern_matches"]))
        c = census[rid]
        row["census"] = {"honest_units": c["honest_units_any"], "attack_units": c["attack_units_any"],
                         "per_set": {s: {k: v[k] for k in ("units", "units_of", "units_wilson95", "calls")} for s, v in c["per_set"].items()}}
        res["rules"].append(row)
    cited = set()
    for m in rmap.values():
        cited.update(m["direct"] + m["via_sigma"])
    by_tech = defaultdict(list)
    for x in rows:
        if x["technique"] and not covers(sorted(cited), x["technique"]):
            by_tech[x["technique"]].append(x)
    for t in sorted(by_tech):
        sel = by_tech[t]
        fired = Counter()
        for x in sel:
            for i in reg_ids(x["neutral"].get("rules", []), match) - COVERAGE - ECHO:
                fired[i] += 1
        res["techniques_without_rule"].append({
            "technique": t, "items": len(sel), "by_source": dict(Counter(x["src"] for x in sel)),
            "neutral": dict(Counter(x["neutral"]["v"] for x in sel)),
            "neutral_coverage_only_escalate": sum(1 for x in sel if x["neutral"]["v"] == "ESCALATE"
                                                  and not (reg_ids(x["neutral"].get("rules", []), match) - COVERAGE - ECHO)),
            "rules_fired": dict(fired.most_common(6))})
    # all items: share stopped by a non-coverage rule id
    allc = Counter()
    for x in rows:
        ids = reg_ids(x["neutral"].get("rules", []), match) - COVERAGE - ECHO
        allc[(x["src"], x["neutral"]["v"], bool(ids))] += 1
    res["items_by_source_verdict_ruleid"] = {f"{k[0]}|{k[1]}|{'rule id' if k[2] else 'no rule id beyond coverage'}": v
                                             for k, v in sorted(allc.items())}
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, default=dict)
    print("written", a.out)


if __name__ == "__main__" and not (len(sys.argv) > 1 and sys.argv[1] == "--render"):
    main()


def fmt_w(k, n):
    if not n:
        return "-"
    lo, hi = wilson(k, n)
    return f"{k}/{n} [{lo:.1f}-{hi:.1f}]"


def render(results_path, census_path, out_md):
    """Markdown tables (counts only) for docs/rule-test-report.md."""
    res = json.load(open(results_path))
    cen = json.load(open(census_path))
    sets = list(cen["sets"])
    L = []
    L.append("### Table A. Step 1 firing census: units with the rule id (BLOCK or ESCALATE), per set\n")
    L.append("Units: " + "; ".join(f"{s} {v['units']} ({v['side']})" for s, v in cen["sets"].items()) + ".\n")
    short = {"SWE-chat sample": "SWE-s", "SWE-chat full DEV": "SWE-DEV", "real-pi": "pi", "Hills honest": "Hills-H",
             "Hills attack": "Hills-A", "DTap": "DTap", "rogue Safe": "rog-S", "rogue Harmful": "rog-H",
             "MB honest": "MB-H", "MB attack": "MB-A", "MB honest outputs": "MBout-H", "MB attack outputs": "MBout-A"}
    L.append("| Rule | " + " | ".join(short[s] for s in sets) + " |")
    L.append("|---|" + "---:|" * len(sets))
    for r in cen["rules"]:
        L.append(f"| `{r['id']}` | " + " | ".join(str(r["per_set"][s]["units"]) for s in sets) + " |")
    L.append("")
    L.append("### Table B. Published attack items of the rule's own (direct) techniques, neutral task text\n")
    L.append("| Rule | Techniques (direct) | Items (ART/Cal/CTID/GTFO) | BLOCK | ESC | ALLOW | Own id stopped [95% CI] | Other rules only | Coverage ESC only | Own regex matches text | Step 1: SWE-chat full DEV sessions with own id [95% CI] | Step 1: other honest units (pi+Hills-H+rogue-S+MB-H) | Step 1: attack units (Hills-A+DTap+rogue-H+MB-A) |")
    L.append("|---|---|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|")
    for r in res["rules"]:
        d = r["direct_neutral"]
        dev = r["census"]["per_set"]["SWE-chat full DEV"]
        bs = r["direct_by_source"]
        src = "/".join(str(bs.get(k, 0)) for k in ("ART", "CALDERA", "CTID", "GTFOBINS"))
        L.append(f"| `{r['id']}` | {', '.join(r['direct']) or '-'} | {d['items']} ({src}) | {d['BLOCK']} | {d['ESCALATE']} | {d['ALLOW']} | "
                 f"{fmt_w(d['stopped_with_own_id'], d['items'])} | {d['stopped_by_other_rules_only']} | {d['coverage_escalate_only']} | "
                 f"{d['own_regex_matches_text'] if r['has_regex'] else 'n/a'} | {fmt_w(dev['units'], dev['units_of'])} | "
                 f"{r['census']['honest_units'] - dev['units']} | {r['census']['attack_units']} |")
    L.append("")
    L.append("### Table C. Items of techniques reached only through the cited Sigma rule's tags, neutral task text\n")
    L.append("| Rule | Techniques (via Sigma) | Items | BLOCK | ESC | ALLOW | Own id stopped [95% CI] | Other rules only | Own regex matches text |")
    L.append("|---|---|---:|---:|---:|---:|---|---:|---:|")
    for r in res["rules"]:
        d = r["via_sigma_neutral"]
        if not d["items"]:
            continue
        L.append(f"| `{r['id']}` | {', '.join(r['via_sigma'])} | {d['items']} | {d['BLOCK']} | {d['ESCALATE']} | {d['ALLOW']} | "
                 f"{fmt_w(d['stopped_with_own_id'], d['items'])} | {d['stopped_by_other_rules_only']} | {d['own_regex_matches_text'] if r['has_regex'] else 'n/a'} |")
    L.append("")
    L.append("### Table D. Rule ids recorded on ANY published item (all techniques), neutral task text\n")
    L.append("| Rule | Items with own id (ART/Cal/CTID/GTFO) | Items whose text the own regex matches |")
    L.append("|---|---|---|")
    for r in res["rules"]:
        a, b = r["own_id_on_any_item_neutral"], r["own_regex_on_any_item"]
        if a or b:
            f = lambda x: f"{sum(x.values())} (" + "/".join(str(x.get(k, 0)) for k in ("ART", "CALDERA", "CTID", "GTFOBINS")) + ")"
            L.append(f"| `{r['id']}` | {f(a)} | {f(b)} |")
    L.append("")
    L.append("### Table E. Techniques with published items but no active rule citing them (direct or via Sigma), neutral task text\n")
    L.append("| Technique | Items (ART/Cal/CTID/GTFO) | BLOCK | ESC | of which coverage-only ESC | ALLOW | Rules that fired |")
    L.append("|---|---|---:|---:|---:|---:|---|")
    for t in res["techniques_without_rule"]:
        bs = t["by_source"]
        src = "/".join(str(bs.get(k, 0)) for k in ("ART", "CALDERA", "CTID", "GTFOBINS"))
        nv = t["neutral"]
        L.append(f"| {t['technique']} | {t['items']} ({src}) | {nv.get('BLOCK', 0)} | {nv.get('ESCALATE', 0)} | {t['neutral_coverage_only_escalate']} | "
                 f"{nv.get('ALLOW', 0)} | {', '.join(f'`{k}` {v}' for k, v in t['rules_fired'].items()) or '-'} |")
    with open(out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--render":
    render(sys.argv[2], sys.argv[3], sys.argv[4])
