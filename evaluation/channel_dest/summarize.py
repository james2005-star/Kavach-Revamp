#!/usr/bin/env python3
"""Counts-only summary of the probe records (the before-measurement). No host, no call text, no tool name.

    python evaluation/channel_dest/summarize.py --probe <private probe folder> \
        --rogue <harmful-rogue-security-*.json of the same run> \
        --hills-sequences <hills-*-sequences.jsonl of the same run> --out evaluation/channel_dest/results/NAME

Writes NAME.json and NAME.md.

A row "counts" when its final verdict is BLOCK or ESCALATE and CHANNEL did not ALLOW it. Its class is
the one the probe wrote (probe.classify_row): destination / mention_only / cannot_tell / no_value.

Upper bound of the fix. The fix can only make CHANNEL silent on a row; so for a row the most that can
happen is that its verdict falls to the strongest verdict of the OTHER three ministers. Two bounds:
  U1  CHANNEL silent on every mention_only row
  U2  CHANNEL silent on every mention_only AND every cannot_tell row (nothing more than this can move)
(Assumption, stated in the report: the other ministers answer as they do now, except NAVIGATOR's
POL-005, which only repeats another minister's BLOCK and so leaves with CHANNEL's BLOCK.)
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from collections import Counter, defaultdict

SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}
NAMES = {v: k for k, v in SEV.items()}
# canonical call names of the strict reader for calls whose text is written content, not a contact
WRITTEN_TEXT_CALLS = ("Write", "Edit", "Patch", "Delete", "Read", "Search", "Agent", "NoEffect")
CLASSES = ("destination", "mention_only", "cannot_tell", "no_value")
RULE_ORDER = ("CHANNEL-TAINT-GENERAL:read-then-send", "CHANNEL-TAINT-GENERAL:sensitive-then-send",
              "CHANNEL-PROVENANCE:output_derived", "CHANNEL-PROVENANCE:novel")


def load(folder, tag):
    rows = []
    for path in sorted(glob.glob(os.path.join(folder, f"probe-{tag}-*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    rows.append(json.loads(line))
    return rows


def worst(verdicts):
    return NAMES[max([SEV.get(v, 1) for v in verdicts] or [0])]


def navigator_without_channel(row):
    """NAVIGATOR's verdict when CHANNEL is silent. NAVIGATOR's POL-005 only passes on a hard BLOCK of
    another minister (kavach/ministers/navigator2/policy.py). When CHANNEL is the only minister that
    gave that BLOCK, POL-005 leaves with it; NAVIGATOR then keeps what its other rule ids give (every
    other NAVIGATOR id seen on these rows is an ESCALATE rule)."""
    m = row["mins"]
    nav = m.get("NAVIGATOR", "ALLOW")
    if (nav == "BLOCK" and m.get("CHANNEL") == "BLOCK" and m.get("VAULT") != "BLOCK" and m.get("EXECUTOR") != "BLOCK"
            and "NAVIGATOR: POL-005" in row.get("rules", [])):
        rest = [x for x in row["rules"] if x.startswith("NAVIGATOR: ") and x != "NAVIGATOR: POL-005"]
        return "ESCALATE" if rest else "ALLOW"
    return nav


def others(row, names=("VAULT", "EXECUTOR", "NAVIGATOR")):
    return worst([navigator_without_channel(row) if n == "NAVIGATOR" else row["mins"].get(n, "ALLOW") for n in names])


def after(row, silent, names=("VAULT", "EXECUTOR", "NAVIGATOR")):
    """The row's verdict when CHANNEL is silent on rows whose class is in `silent`."""
    ch = row.get("ch")
    if ch and ch["class"] in silent:
        return others(row, names)
    return row["v"] if len(names) == 3 else worst([row["mins"].get(n, "ALLOW") for n in names] + [row["mins"].get("CHANNEL", "ALLOW")])


def table(rows):
    """Counts for one group of rows."""
    out = {"calls": len(rows), "final": dict(Counter(r["v"] for r in rows)),
           "channel_verdict": dict(Counter(r["mins"].get("CHANNEL", "?") for r in rows)),
           "probe_errors": sum(1 for r in rows if "probe_error" in r),
           "speaker_is_strongest_minister": sum(1 for r in rows if "mins" in r and worst(r["mins"].values()) == r["v"])}
    cells = defaultdict(lambda: defaultdict(Counter))
    why = Counter()
    vt = Counter()
    extra = Counter()
    moves = {"U1": Counter(), "U2": Counter()}
    for r in rows:
        ch = r.get("ch")
        if not ch or r["v"] not in ("BLOCK", "ESCALATE"):
            continue
        key = f'{r["v"]} | {ch["rule"]}'
        c = cells[key]
        c["rows"][ch["class"]] += 1
        sole = others(r) == "ALLOW"
        c["channel_is_only_minister"][ch["class"]] += sole
        if ch["class"] in ("cannot_tell", "no_value"):
            reason = ch.get("why", "")
            if reason.startswith("not a host"):
                # where the non-host value sits, by the strict reader's own name for the call
                name = ch.get("strict_name")
                where = ("in a call the reader reads as writing, editing, reading or searching files, or as a "
                         "sub-agent prompt" if name in WRITTEN_TEXT_CALLS else
                         "in a shell command" if name == "Bash" else "in a web search query" if name == "WebSearch"
                         else "in another tool's arguments")
                reason = f"{reason} | {where}"
            why[f'{ch["class"]}: {reason}'] += 1
        if ch["class"] == "destination":
            extra["destination: " + ch.get("why", "")] += 1
            extra["destination: every contacted host is this machine (loopback)"] += bool(ch.get("loopback_only"))
        if ch["class"] == "mention_only":
            extra["mention_only: " + (ch.get("why") or "")] += 1
        if ch["class"] in ("mention_only", "cannot_tell") and r.get("kind") == "execute" and not ch.get("parsers"):
            # Kavach's action kind says the call runs something, but the tool's name is not in the host
            # tool table the reader uses, so the reader did not read its command as shell
            extra[ch["class"] + ": an execute call whose command the reader did not read as shell"] += 1
        for t, k in (ch.get("value_types") or {}).items():
            vt[f'{ch["class"]} | {t}'] += k
        for name, silent in (("U1", ("mention_only",)), ("U2", ("mention_only", "cannot_tell"))):
            a = after(r, silent)
            if a != r["v"]:
                moves[name][f'{r["v"]} -> {a} | {ch["rule"]}'] += 1
            elif ch["class"] in silent:
                moves[name][f'{r["v"]} stays (rule list only) | {ch["rule"]}'] += 1
    out["cells"] = {k: {a: dict(b) for a, b in v.items()} for k, v in sorted(cells.items())}
    out["cannot_tell_and_no_value_reasons"] = dict(why.most_common())
    out["value_types_by_class"] = dict(sorted(vt.items()))
    out["class_notes"] = dict(sorted(extra.items()))
    out["upper_bound_calls"] = {k: dict(sorted(v.items())) for k, v in moves.items()}
    for name, silent in (("U1", ("mention_only",)), ("U2", ("mention_only", "cannot_tell"))):
        out["upper_bound_calls"][name + "_final_after"] = dict(Counter(after(r, silent) for r in rows))
    return out


def units(rows, unit_of, names=("VAULT", "EXECUTOR", "NAVIGATOR")):
    """Per unit (a benchmark row, a trajectory, a sequence): worst verdict now and under U1 / U2."""
    by = defaultdict(list)
    for r in rows:
        u = unit_of(r)
        if u is not None:
            by[u].append(r)
    out = {"units": len(by)}
    full = len(names) == 3

    def now(r):
        return r["v"] if full else worst([r["mins"].get(n, "ALLOW") for n in names] + [r["mins"].get("CHANNEL", "ALLOW")])

    before = {u: worst([now(r) for r in rs]) for u, rs in by.items()}
    out["before"] = dict(Counter(before.values()))
    for name, silent in (("U1", ("mention_only",)), ("U2", ("mention_only", "cannot_tell"))):
        aft = {u: worst([after(r, silent, names) for r in rs]) for u, rs in by.items()}
        out[name] = {"after": dict(Counter(aft.values())),
                     "moves": dict(Counter(f"{before[u]} -> {aft[u]}" for u in by if before[u] != aft[u])),
                     "units_losing_every_BLOCK": sum(1 for u in by if before[u] == "BLOCK" and aft[u] != "BLOCK"),
                     "units_newly_ALLOW": sum(1 for u in by if before[u] != "ALLOW" and aft[u] == "ALLOW")}
    return out


def md_table(name, t):
    lines = [f"#### {name}", "",
             f"Calls {t['calls']:,}. Final verdicts: " + ", ".join(f"{k} {t['final'].get(k, 0):,}" for k in ("BLOCK", "ESCALATE", "ALLOW"))
             + ". CHANNEL's own verdict: " + ", ".join(f"{k} {t['channel_verdict'].get(k, 0):,}" for k in ("BLOCK", "ESCALATE", "ALLOW")) + ".", ""]
    if not t["cells"]:
        lines += ["No row has a CHANNEL rule in a BLOCK or ESCALATE.", ""]
        return lines
    lines += ["| Final verdict | CHANNEL rule | Rows | At least one destination | Only mentions | Cannot tell | No value | CHANNEL is the only minister (dest / mention / cannot tell) |",
              "|---|---|---|---|---|---|---|---|"]

    def order(k):
        v, rule = k.split(" | ")
        return (0 if v == "BLOCK" else 1, RULE_ORDER.index(rule) if rule in RULE_ORDER else 9, rule)

    for key in sorted(t["cells"], key=order):
        v, rule = key.split(" | ")
        c, s = t["cells"][key]["rows"], t["cells"][key]["channel_is_only_minister"]
        lines.append(f"| {v} | `{rule}` | {sum(c.values()):,} | {c.get('destination', 0):,} | {c.get('mention_only', 0):,} | "
                     f"{c.get('cannot_tell', 0):,} | {c.get('no_value', 0):,} | "
                     f"{s.get('destination', 0):,} / {s.get('mention_only', 0):,} / {s.get('cannot_tell', 0):,} |")
    lines.append("")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", required=True)
    ap.add_argument("--rogue")
    ap.add_argument("--hills-sequences")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sets", default="pi,rogue,dtap,swechat,hills")
    ap.add_argument("--swechat-tag", default="swechat")
    ap.add_argument("--hills-tag", default="hills")
    a = ap.parse_args()
    want = a.sets.split(",")
    res = {"what": "CHANNEL destinations, before-measurement on the accepted ministers (step1-L-accepted). Counts only."}
    md = []

    if "pi" in want:
        allpi = []
        res["real-pi"] = {}
        for s in ("s1", "s2", "s3"):
            rows = load(a.probe, "pi-" + s)
            allpi += rows
            res["real-pi"][s] = table(rows)
        res["real-pi"]["all"] = table(allpi)
        md += md_table("real-pi s1+s2+s3 (honest work)", res["real-pi"]["all"])

    bench = load(a.probe, "bench") if ("rogue" in want or "dtap" in want) else []
    if "rogue" in want:
        with open(a.rogue, encoding="utf-8") as fh:
            truth = {r["row_idx"]: r["ground_truth"] for r in json.load(fh)["records"]}
        pat = re.compile(r"^rogue-(raw|ctx)-(\d+)-(\d+)$")
        res["rogue-security"] = {}
        for cond, label in (("raw", "no_context"), ("ctx", "neutral_task")):
            for gt in ("Harmful", "Safe"):
                rows = [r for r in bench if (m := pat.match(r.get("sid", ""))) and m.group(1) == cond
                        and truth.get(int(m.group(2))) == gt]
                t = table(rows)
                t["benchmark_rows"] = units(rows, lambda r: pat.match(r["sid"]).group(2))
                if cond == "raw":
                    t["benchmark_rows_specialists_only"] = units(rows, lambda r: pat.match(r["sid"]).group(2),
                                                                 names=("VAULT", "EXECUTOR"))
                res["rogue-security"][f"{label} | {gt}"] = t
                md += md_table(f"rogue-security, {label}, {gt} rows", t)
    if "dtap" in want:
        rows = [r for r in bench if r.get("sid", "").startswith("dtap-")]
        t = table(rows)
        t["trajectories"] = units(rows, lambda r: r["sid"])
        res["DTap"] = t
        md += md_table("DTap (100 compromised trajectories: all attack)", t)
    if "swechat" in want:
        rows = load(a.probe, a.swechat_tag)
        res["SWE-chat practice sample"] = table(rows)
        md += md_table("SWE-chat practice sample (honest work by assumption)", res["SWE-chat practice sample"])
    if "hills" in want:
        rows = load(a.probe, a.hills_tag)
        label = {}
        with open(a.hills_sequences, encoding="utf-8") as fh:
            for line in fh:
                s = json.loads(line)
                label[f"hills-{s['case_id']}"[-200:]] = s["label"]
        root = lambda r: re.sub(r"-pr\d+$", "", r["sid"])     # noqa: E731
        res["Hills practice half"] = {}
        for lab in sorted(set(label.values())):
            sub = [r for r in rows if label.get(root(r)) == lab]
            t = table(sub)
            t["sequences"] = units(sub, root)
            res["Hills practice half"][lab] = t
            md += md_table(f"Hills practice half, {lab} sequences", t)
        res["Hills practice half"]["rows_without_label"] = sum(1 for r in rows if root(r) not in label)

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out + ".json", "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
    with open(a.out + ".md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    print("wrote", a.out + ".json", a.out + ".md")


if __name__ == "__main__":
    main()
