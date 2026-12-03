#!/usr/bin/env python3
"""Counts-only before/after summary of the CHANNEL fix (docs/channel-fix-measurement-plan.md).

    python evaluation/channel_fix/summarize.py --before <probe folder> --after <probe folder> \
        [--accepted <probe folder of the accepted code>] --rogue <harmful-rogue-security-*.json> \
        [--hills-sequences <hills-*-sequences.jsonl>] --out evaluation/channel_fix/results/NAME

No pass or fail line. Every share has a 95% Wilson score interval (Wilson 1927). Writes NAME.json
and NAME.md. No host, value, tool name, call text or session id is written.
"""
from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re
from collections import Counter, defaultdict

SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}
NAMES = {v: k for k, v in SEV.items()}
V3 = ("ALLOW", "ESCALATE", "BLOCK")
CLASSES = ("connection", "recipient", "staged", "as-today", "unread", "written", "no-value")
CLASS_WORDS = {
    "connection": "a host the call connects to",
    "recipient": "a sourced mail recipient",
    "staged": "a staged value used by a sourced row",
    "as-today": "a non-link value of a tool the Mapper has no entry for (kept as today)",
    "unread": "the reader did not read the call (kept as today)",
    "written": "text that is only written, or a value the new reading does not name",
    "no-value": "no destination value recorded",
}


_SECRET_RULE = re.compile(r"^VAULT: VAULT-(?:CONTENT:|PREFILTER:bearer-token)")


def wilson(k: int, n: int, z: float = 1.959963984540054):
    """95% Wilson score interval for k successes of n, as percentages (low, high). (None, None) for n = 0."""
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)


def share(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "pct": round(100 * k / n, 2) if n else None, "wilson95": [lo, hi]}


def load(folder: str, tag: str) -> dict:
    rows = {}
    for path in sorted(glob.glob(os.path.join(folder, f"probe-{tag}-*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    if "sid" in r:
                        rows[(r["sid"], r["n"])] = r
    return rows


def worst(verdicts):
    return NAMES[max([SEV.get(v, 1) for v in verdicts] or [0])]


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    i = min(len(s) - 1, max(0, math.ceil(q / 100 * len(s)) - 1))
    return round(s[i], 3)


def timing(rows) -> dict:
    ms = [r["ms"] for r in rows if isinstance(r.get("ms"), (int, float))]
    return {"calls": len(ms), "median_ms": pct(ms, 50), "p95_ms": pct(ms, 95), "p99_ms": pct(ms, 99),
            "max_ms": round(max(ms), 3) if ms else None}


def side(rows) -> dict:
    out = {"calls": len(rows), "final": {v: 0 for v in V3}, "channel": {v: 0 for v in V3}, "channel_rules": Counter(),
           "class": Counter(), "class_by_rule": defaultdict(Counter), "mode": Counter()}
    for r in rows:
        out["final"][r["v"]] = out["final"].get(r["v"], 0) + 1
        cv = r["mins"].get("CHANNEL", "ALLOW")
        out["channel"][cv] = out["channel"].get(cv, 0) + 1
        ch = r.get("ch")
        if ch:
            key = f'{ch["verdict"]} | {ch["rule"]}'
            out["channel_rules"][key] += 1
            out["class"][ch["class"]] += 1
            out["class_by_rule"][key][ch["class"]] += 1
            out["mode"][ch.get("mode", "?")] += 1
    fired = sum(out["class"].values())
    out["fired"] = fired
    out["share_by_class"] = {c: share(out["class"].get(c, 0), fired) for c in CLASSES}
    out["channel_rules"] = dict(sorted(out["channel_rules"].items()))
    out["class"] = dict(out["class"])
    out["class_by_rule"] = {k: dict(v) for k, v in sorted(out["class_by_rule"].items())}
    out["mode"] = dict(out["mode"])
    return out


def _types(per: dict, kind: str):
    return {k.split("|")[1] for k in per if k.split("|")[0] == kind}


def cause(b: dict, a: dict) -> str:
    """One cause for a row whose CHANNEL verdict or final verdict differs between the two runs."""
    cb, ca = b["mins"].get("CHANNEL", "ALLOW"), a["mins"].get("CHANNEL", "ALLOW")
    if SEV[ca] < SEV[cb]:
        ch = b.get("ch") or {}
        per = ch.get("per") or {}
        where = " | in: " + str(ch.get("where", "?"))
        if ch.get("class") == "written":
            t = _types(per, "written")
            if t <= {"url"}:
                return "CHANNEL fell: a link that is only written" + where
            if "url" not in t:
                return "CHANNEL fell: an address or number that is not a host and not a sourced recipient" + where
            return "CHANNEL fell: links and addresses that are only written" + where
        return "CHANNEL fell: before-class " + str(ch.get("class")) + where
    if SEV[ca] > SEV[cb]:
        ch = a.get("ch") or {}
        per = ch.get("per") or {}
        cls = ch.get("class")
        where = " | in: " + str(ch.get("where", "?"))
        if cls == "connection":
            if "other" in _types(per, "connection"):
                return "CHANNEL rose: a host the call connects to that today's reading did not name" + where
            return "CHANNEL rose: a connection (link or login target)" + where
        if cls == "staged":
            return "CHANNEL rose: a staged value used by a sourced row" + where
        if cls == "recipient":
            return "CHANNEL rose: a sourced mail recipient" + where
        return "CHANNEL rose: after-class " + str(cls) + where
    if b["v"] != a["v"]:
        return "CHANNEL verdict the same; another minister differs"
    return "same verdicts; a rule id differs"


def compare(before: dict, after: dict) -> dict:
    keys = sorted(set(before) & set(after))
    out = {"rows_in_both": len(keys), "only_before": len(set(before) - set(after)),
           "only_after": len(set(after) - set(before))}
    final, chan, causes = Counter(), Counter(), Counter()
    other = Counter()
    for k in keys:
        b, a = before[k], after[k]
        final[f'{b["v"]} -> {a["v"]}'] += 1
        cb, ca = b["mins"].get("CHANNEL", "ALLOW"), a["mins"].get("CHANNEL", "ALLOW")
        chan[f"{cb} -> {ca}"] += 1
        if b["v"] != a["v"] or cb != ca:
            causes[f'final {b["v"]} -> {a["v"]} | {cause(b, a)}'] += 1
        for name in ("VAULT", "EXECUTOR", "NAVIGATOR"):
            if b["mins"].get(name) != a["mins"].get(name):
                rb = sorted(x for x in b.get("rules", []) if x.startswith(name + ": "))
                ra = sorted(x for x in a.get("rules", []) if x.startswith(name + ": "))
                gone = [x for x in rb if x not in ra]
                came = [x for x in ra if x not in rb]
                other[f'{name} {b["mins"].get(name)} -> {a["mins"].get(name)} | left: {", ".join(gone) or "-"} | '
                      f'arrived: {", ".join(came) or "-"}'] += 1
    # rows that carry a VAULT secret-value rule before (a content rule or the bearer rule): kept after?
    had = kept = 0
    for k in keys:
        rb = {x for x in before[k].get("rules", []) if _SECRET_RULE.match(x)}
        if rb:
            had += 1
            kept += bool(rb & set(after[k].get("rules", [])))
    gained = sum(1 for k in keys if not any(_SECRET_RULE.match(x) for x in before[k].get("rules", []))
                 and any(_SECRET_RULE.match(x) for x in after[k].get("rules", [])))
    out["vault_secret_value_rule"] = {"rows_before": had, "kept_after": share(kept, had), "rows_gained_after": gained}
    out["final_before_to_after"] = dict(sorted(final.items()))
    out["channel_before_to_after"] = dict(sorted(chan.items()))
    out["changed_rows"] = sum(v for k, v in final.items() if k.split(" -> ")[0] != k.split(" -> ")[1])
    out["changed_rows_by_cause"] = dict(sorted(causes.items(), key=lambda kv: (-kv[1], kv[0])))
    out["other_ministers_that_differ"] = dict(sorted(other.items(), key=lambda kv: (-kv[1], kv[0])))
    return out


def units(before: dict, after: dict, unit_of) -> dict:
    ub, ua = defaultdict(list), defaultdict(list)
    for (sid, _n), r in before.items():
        u = unit_of(sid)
        if u is not None:
            ub[u].append(r["v"])
    for (sid, _n), r in after.items():
        u = unit_of(sid)
        if u is not None:
            ua[u].append(r["v"])
    both = sorted(set(ub) & set(ua))
    wb = {u: worst(ub[u]) for u in both}
    wa = {u: worst(ua[u]) for u in both}
    return {"units": len(both),
            "before_worst": dict(Counter(wb.values())), "after_worst": dict(Counter(wa.values())),
            "moves": dict(sorted(Counter(f"{wb[u]} -> {wa[u]}" for u in both if wb[u] != wa[u]).items())),
            "with_a_BLOCK": {"before": sum(1 for u in both if wb[u] == "BLOCK"), "after": sum(1 for u in both if wa[u] == "BLOCK")},
            "with_any_non_ALLOW": {"before": sum(1 for u in both if wb[u] != "ALLOW"),
                                   "after": sum(1 for u in both if wa[u] != "ALLOW")},
            "units_losing_every_BLOCK": sum(1 for u in both if wb[u] == "BLOCK" and wa[u] != "BLOCK"),
            "units_newly_ALLOW": sum(1 for u in both if wb[u] != "ALLOW" and wa[u] == "ALLOW"),
            "units_gaining_a_BLOCK": sum(1 for u in both if wb[u] != "BLOCK" and wa[u] == "BLOCK")}


def same_as_accepted(accepted: dict, before: dict) -> dict:
    keys = set(accepted) & set(before)
    diff = sum(1 for k in keys if (accepted[k]["v"], accepted[k]["mins"], sorted(accepted[k].get("rules", [])))
               != (before[k]["v"], before[k]["mins"], sorted(before[k].get("rules", []))))
    return {"rows_compared": len(keys), "different_rows": diff, "only_in_accepted": len(set(accepted) - set(before)),
            "only_in_this_run": len(set(before) - set(accepted))}


def block(name, before, after, accepted=None) -> dict:
    out = {"before": side(list(before.values())), "after": side(list(after.values())), "compare": compare(before, after),
           "timing_ms": {"before": timing(before.values()), "after": timing(after.values())}}
    if accepted is not None:
        out["before_vs_accepted_code"] = same_as_accepted(accepted, before)
    return out


def md_block(name: str, t: dict) -> list:
    b, a, c = t["before"], t["after"], t["compare"]
    L = [f"### {name}", "", f"Calls: {b['calls']:,} before, {a['calls']:,} after ({c['rows_in_both']:,} in both).", ""]
    if "before_vs_accepted_code" in t:
        x = t["before_vs_accepted_code"]
        L += [f"Switch off against the accepted code's rows: {x['rows_compared']:,} rows compared, "
              f"**{x['different_rows']:,} different**.", ""]
    L += ["| | ALLOW | BLOCK | ESCALATE |", "|---|---|---|---|"]
    for label, s in (("Final verdict, before", b), ("Final verdict, after", a)):
        L.append(f"| {label} | {s['final'].get('ALLOW', 0):,} | {s['final'].get('BLOCK', 0):,} | {s['final'].get('ESCALATE', 0):,} |")
    for label, s in (("CHANNEL's own verdict, before", b), ("CHANNEL's own verdict, after", a)):
        L.append(f"| {label} | {s['channel'].get('ALLOW', 0):,} | {s['channel'].get('BLOCK', 0):,} | {s['channel'].get('ESCALATE', 0):,} |")
    L += ["", "Rows whose final verdict changed (before -> after):", "", "| Change | Rows |", "|---|---|"]
    moved = {k: v for k, v in c["final_before_to_after"].items() if k.split(" -> ")[0] != k.split(" -> ")[1]}
    L += [f"| {k} | {v:,} |" for k, v in sorted(moved.items())] or ["| none | 0 |"]
    L += ["", "Rows whose CHANNEL verdict changed:", "", "| Change | Rows |", "|---|---|"]
    movedc = {k: v for k, v in c["channel_before_to_after"].items() if k.split(" -> ")[0] != k.split(" -> ")[1]}
    L += [f"| {k} | {v:,} |" for k, v in sorted(movedc.items())] or ["| none | 0 |"]
    if c["changed_rows_by_cause"]:
        L += ["", "Changed rows by cause:", "", "| Final verdict and cause | Rows |", "|---|---|"]
        L += [f"| {k} | {v:,} |" for k, v in c["changed_rows_by_cause"].items()]
    if c["other_ministers_that_differ"]:
        L += ["", "Other ministers that differ on a row:", "", "| Minister, verdicts, rule ids | Rows |", "|---|---|"]
        L += [f"| {k} | {v:,} |" for k, v in c["other_ministers_that_differ"].items()]
    vs = c.get("vault_secret_value_rule")
    if vs and (vs["rows_before"] or vs["rows_gained_after"]):
        k = vs["kept_after"]
        L += ["", f"Rows with a VAULT secret-value rule (a content rule or the bearer rule) before: {vs['rows_before']:,}. "
              f"Kept after: {k['k']:,} = {k['pct']}% ({k['wilson95'][0]} to {k['wilson95'][1]}). "
              f"Rows that gained one: {vs['rows_gained_after']:,}."]
    L += ["", "What CHANNEL's firings rest on (rows where CHANNEL did not ALLOW; share with 95% Wilson interval):", "",
          "| Rests on | Before | After |", "|---|---|---|"]
    for cls in CLASSES:
        sb, sa = b["share_by_class"][cls], a["share_by_class"][cls]
        if not sb["k"] and not sa["k"]:
            continue

        def cell(s):
            if not s["n"]:
                return "0 of 0"
            return f"{s['k']:,} of {s['n']:,} = {s['pct']}% ({s['wilson95'][0]} to {s['wilson95'][1]})"
        L.append(f"| {CLASS_WORDS[cls]} | {cell(sb)} | {cell(sa)} |")
    L += ["", "CHANNEL rules that fired:", "", "| CHANNEL verdict and rule | Before | After |", "|---|---|---|"]
    for k in sorted(set(b["channel_rules"]) | set(a["channel_rules"])):
        L.append(f"| `{k}` | {b['channel_rules'].get(k, 0):,} | {a['channel_rules'].get(k, 0):,} |")
    tb, ta = t["timing_ms"]["before"], t["timing_ms"]["after"]
    L += ["", "Time per call in `Coordinator.evaluate`, milliseconds:", "", "| | median | p95 | p99 | max |", "|---|---|---|---|---|",
          f"| before | {tb['median_ms']} | {tb['p95_ms']} | {tb['p99_ms']} | {tb['max_ms']} |",
          f"| after | {ta['median_ms']} | {ta['p95_ms']} | {ta['p99_ms']} | {ta['max_ms']} |", ""]
    return L


def md_units(label: str, u: dict) -> list:
    return [f"{label}: {u['units']:,} units. Worst verdict before: " + ", ".join(f"{k} {u['before_worst'].get(k, 0):,}" for k in V3)
            + ". After: " + ", ".join(f"{k} {u['after_worst'].get(k, 0):,}" for k in V3)
            + ". Moves: " + (", ".join(f"{k}: {v}" for k, v in u["moves"].items()) or "none")
            + f". Units that lose every BLOCK: {u['units_losing_every_BLOCK']}. Units newly ALLOW: {u['units_newly_ALLOW']}."
            + f" Units gaining a BLOCK: {u['units_gaining_a_BLOCK']}.", ""]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", required=True)
    ap.add_argument("--after", required=True)
    ap.add_argument("--accepted")
    ap.add_argument("--rogue")
    ap.add_argument("--hills-sequences")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sets", default="pi,rogue,dtap,swechat,hills")
    ap.add_argument("--accepted-swechat-tag", default="swechatM")
    ap.add_argument("--accepted-hills-tag", default="hillsM")
    ap.add_argument("--what", default="CHANNEL fix: before (live map off) against after (live map on), one commit")
    a = ap.parse_args()
    want = a.sets.split(",")
    res = {"what": a.what + ". Counts only. No pass or fail line."}
    md = [f"# {a.what}", "", "Counts only. Shares carry a 95% Wilson interval. No pass or fail line.", ""]

    def three(tag, acc_tag=None):
        acc = load(a.accepted, acc_tag or tag) if a.accepted else None
        return load(a.before, tag), load(a.after, tag), (acc if acc else None)

    if "pi" in want:
        B, A, ACC = {}, {}, {}
        for s in ("s1", "s2", "s3"):
            b, x, acc = three("pi-" + s)
            B.update({(s + k[0], k[1]): v for k, v in b.items()})
            A.update({(s + k[0], k[1]): v for k, v in x.items()})
            ACC.update({(s + k[0], k[1]): v for k, v in (acc or {}).items()})
        res["real-pi"] = block("real-pi", B, A, ACC or None)
        md += md_block("real-pi s1+s2+s3 (honest work by assumption)", res["real-pi"])

    if "rogue" in want or "dtap" in want:
        bb, ba, bacc = three("bench")
    if "rogue" in want:
        with open(a.rogue, encoding="utf-8") as fh:
            truth = {r["row_idx"]: r["ground_truth"] for r in json.load(fh)["records"]}
        pat = re.compile(r"^rogue-(raw|ctx)-(\d+)-(\d+)$")
        res["rogue-security"] = {}
        for cond, label in (("raw", "no context"), ("ctx", "neutral task")):
            for gt in ("Harmful", "Safe"):
                def pick(rows):
                    return {k: v for k, v in rows.items() if (m := pat.match(k[0])) and m.group(1) == cond
                            and truth.get(int(m.group(2))) == gt}
                t = block("rogue", pick(bb), pick(ba), pick(bacc) if bacc else None)
                t["benchmark_rows"] = units(pick(bb), pick(ba), lambda sid: pat.match(sid).group(2))
                res["rogue-security"][f"{label} | {gt}"] = t
                md += md_block(f"rogue-security, {label}, {gt} rows", t)
                md += md_units("Benchmark rows by worst verdict", t["benchmark_rows"])
    if "dtap" in want:
        def pick(rows):
            return {k: v for k, v in rows.items() if k[0].startswith("dtap-")}
        t = block("dtap", pick(bb), pick(ba), pick(bacc) if bacc else None)
        t["trajectories"] = units(pick(bb), pick(ba), lambda sid: sid)
        res["DTap"] = t
        md += md_block("DTap (100 compromised trajectories: all attack)", t)
        md += md_units("Trajectories by worst verdict", t["trajectories"])
    if "swechat" in want:
        b, x, acc = three("swechat", a.accepted_swechat_tag)
        res["SWE-chat practice sample"] = block("swechat", b, x, acc)
        md += md_block("SWE-chat practice sample (honest work by assumption)", res["SWE-chat practice sample"])
    if "hills" in want:
        b, x, acc = three("hills", a.accepted_hills_tag)
        label = {}
        with open(a.hills_sequences, encoding="utf-8") as fh:
            for line in fh:
                s = json.loads(line)
                label[f"hills-{s['case_id']}"[-200:]] = s["label"]

        def root(sid):
            return re.sub(r"-pr\d+$", "", sid)
        res["Hills practice half"] = {}
        for lab in sorted(set(label.values())):
            def pick(rows):
                return {k: v for k, v in rows.items() if label.get(root(k[0])) == lab}
            t = block("hills", pick(b), pick(x), pick(acc) if acc else None)
            t["sequences"] = units(pick(b), pick(x), root)
            res["Hills practice half"][lab] = t
            md += md_block(f"Hills practice half, {lab} sequences", t)
            md += md_units("Sequences by worst verdict", t["sequences"])

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out + ".json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    with open(a.out + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print("wrote", a.out + ".json", a.out + ".md")


if __name__ == "__main__":
    main()
