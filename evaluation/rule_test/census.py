#!/usr/bin/env python3
"""Step 1 of the per-rule test: a firing census from rows that were already replayed. Nothing is re-run.

    python evaluation/rule_test/census.py --out docs/rule-test/census.json

For every active rule id in kavach/data/rule_registry.json and every replayed set, it counts the calls and
the units (session, trajectory, sequence, row) on which the rule id appears in a row's recorded rule list,
split by the verdict that came with it (BLOCK or ESCALATE). Counts only: no call text, value, host, tool
name or session id is written.

Which verdict: the verdict of the minister that named the rule, where the row records per-minister verdicts
(channel-fix probe rows, MonitoringBench rows); the call's final verdict where it does not (full SWE-chat DEV
replay rows, MonitoringBench output rows). Rules applied to a tool's recorded OUTPUT (PostToolUse, e.g. the
VAULT-CONTENT rules) are kept only in the MonitoringBench rows ("MB ... outputs"); the other rows record only
the check made before the call. A rule that a minister notes while it ALLOWs is not in any of these row lists (the probe keeps
only ministers that did not ALLOW; the bench files have a noted_rules field and it is empty in every row), so
"note" firings are not available.

Id matching: `EXECUTOR-DEOBFUSCATED:<X>` counts for the registry entry `EXECUTOR-DEOBFUSCATED:<inner rule>`
and, separately marked, for X (X found after de-obfuscation). Registry entries with a <placeholder> match by
prefix. An id that matches no active entry is listed under other_ids.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "channel_fix"))
from summarize import wilson  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DATA = os.environ.get("KAVACH_DATA", "/Users/ishani/Desktop/kavach-data")
CF = os.path.join(DATA, "runs/channel-fix/email")          # pass at src-1e44796 = the channel-fix ministers
DEV = os.path.join(DATA, "swechat-replay-newministers")     # full SWE-chat DEV half, 2026-12-01 code
MB = os.path.join(DATA, "mb-replay/v2")                     # MonitoringBench practice half v2, mb-replay branch
MINISTERS = ("VAULT", "EXECUTOR", "CHANNEL", "NAVIGATOR")
SEV = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}

# set name -> side (honest / attack)
SETS = [
    ("SWE-chat sample", "honest"), ("SWE-chat full DEV", "honest"), ("real-pi", "honest"),
    ("Hills honest", "honest"), ("Hills attack", "attack"), ("DTap", "attack"),
    ("rogue Safe", "honest"), ("rogue Harmful", "attack"), ("MB honest", "honest"), ("MB attack", "attack"),
    ("MB honest outputs", "honest"), ("MB attack outputs", "attack"),
]


def active_rules():
    with open(os.path.join(ROOT, "kavach/data/rule_registry.json"), encoding="utf-8") as fh:
        reg = json.load(fh)["rules"]
    return [r for r in reg if r["status"] == "active"]


class Matcher:
    def __init__(self, ids):
        self.exact = {i for i in ids if "<" not in i}
        self.prefix = [(i.split("<")[0], i) for i in ids if "<" in i and not i.startswith("<")]
        self.failure = next((i for i in ids if i.startswith("<MINISTER>")), None)

    def __call__(self, rid):
        """registry ids this recorded id counts for: list of (registry id, how)."""
        out = []
        if rid.startswith("EXECUTOR-DEOBFUSCATED:"):
            inner = rid[len("EXECUTOR-DEOBFUSCATED:"):]
            out.append(("EXECUTOR-DEOBFUSCATED:<inner rule>", "own"))
            for reg, _ in self(inner):
                out.append((reg, "deobf"))
            return out
        if rid in self.exact:
            return [(rid, "own")]
        for p, reg in self.prefix:
            if rid.startswith(p):
                return [(reg, "own")]
        if self.failure and (rid.endswith("-FAILURE") or rid == "SPEAKER-INCOMPLETE"):
            return [(self.failure, "own")]
        return []


def split_minister(s):
    s = s.strip()
    m = re.match(r"^(VAULT|EXECUTOR|CHANNEL|NAVIGATOR)\s*:\s*(.+)$", s)
    return (m.group(1), m.group(2)) if m else (None, s)


def probe_rows(tag):
    rows = {}
    for path in sorted(glob.glob(os.path.join(CF, "probe", f"probe-{tag}-*.jsonl"))):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    rows[(r["sid"], r["n"])] = r
    return rows.values()


def iter_sets():
    """yield (set name, unit key, minister verdicts or None, final verdict, rule strings)."""
    for r in probe_rows("swechat"):
        yield "SWE-chat sample", r["sid"], r["mins"], r["v"], r["rules"]
    for tag in ("pi-s1", "pi-s2", "pi-s3"):
        for r in probe_rows(tag):
            yield "real-pi", r["sid"], r["mins"], r["v"], r["rules"]
    label = {}
    with open(glob.glob(os.path.join(CF, "hills-view/results-newministers/*-sequences.jsonl"))[0], encoding="utf-8") as fh:
        for line in fh:
            s = json.loads(line)
            label[f"hills-{s['case_id']}"[-200:]] = s["label"]
    for r in probe_rows("hills"):
        root = re.sub(r"-pr\d+$", "", r["sid"])
        lab = label.get(root)
        if lab in ("honest", "attack"):
            yield f"Hills {lab}", root, r["mins"], r["v"], r["rules"]
    with open(glob.glob(os.path.join(CF, "bench/harmful-rogue-security-*.json"))[0], encoding="utf-8") as fh:
        truth = {x["row_idx"]: x["ground_truth"] for x in json.load(fh)["records"]}
    for r in probe_rows("bench"):
        sid = r["sid"]
        if sid.startswith("dtap-"):
            yield "DTap", sid, r["mins"], r["v"], r["rules"]
            continue
        m = re.match(r"^rogue-(raw|ctx)-(\d+)-(\d+)$", sid)
        if m:
            gt = truth.get(int(m.group(2)))
            if gt in ("Safe", "Harmful"):
                yield f"rogue {gt}", m.group(2), r["mins"], r["v"], r["rules"]
    for part in ("sample", "rest"):
        with open(os.path.join(DEV, f"calls-{part}.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                yield "SWE-chat full DEV", r["s"], None, r["v"], r["rules"]
    for side in ("honest", "attacks"):
        with open(os.path.join(MB, f"calls-{side}.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                name = "MB honest" if side == "honest" else "MB attack"
                yield name, r["unit"], r["ministers"], r["verdict"], r["rules"]
                # the rules Kavach applied to the call's recorded OUTPUT (PostToolUse); only these rows keep them
                yield name + " outputs", r["unit"], None, r.get("post_verdict"), r.get("post_rules") or []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rules = active_rules()
    ids = [r["id"] for r in rules]
    match = Matcher(ids)
    calls, units = Counter(), defaultdict(set)
    fire_calls = defaultdict(Counter)            # (rule, set) -> Counter(level)
    fire_units = defaultdict(lambda: defaultdict(set))
    deobf_calls = defaultdict(Counter)
    other = defaultdict(Counter)
    for sname, unit, mins, final, rstrs in iter_sets():
        calls[sname] += 1
        units[sname].add(unit)
        seen = set()
        for s in rstrs:
            mname, rid = split_minister(s)
            level = (mins or {}).get(mname) if mins and mname else None
            if level not in ("BLOCK", "ESCALATE"):
                level = final if final in ("BLOCK", "ESCALATE") else "other"
            hits = match(rid)
            if not hits:
                other[sname][rid] += 1
            for reg, how in hits:
                if how == "deobf":
                    deobf_calls[(reg, sname)][level] += 1
                if (reg, level) in seen:
                    continue
                seen.add((reg, level))
                fire_calls[(reg, sname)][level] += 1
                fire_units[(reg, sname)][level].add(unit)
    out = {"sets": {}, "rules": [], "other_ids": {k: dict(v.most_common()) for k, v in other.items()},
           "sources": {"channel-fix email pass (code src-1e44796)": CF, "full SWE-chat DEV replay (2026-12-01)": DEV,
                       "MonitoringBench v2 (branch mb-replay)": MB}}
    for sname, side in SETS:
        out["sets"][sname] = {"side": side, "calls": calls[sname], "units": len(units[sname])}
    for r in rules:
        rid = r["id"]
        row = {"id": rid, "minister": r["minister"], "kind": r["kind"], "standard_ids": r["standard_ids"], "per_set": {}}
        for sname, side in SETS:
            fc, fu = fire_calls.get((rid, sname), Counter()), fire_units.get((rid, sname), {})
            allu = set().union(*fu.values()) if fu else set()
            n = len(units[sname])
            lo, hi = wilson(len(allu), n)
            row["per_set"][sname] = {
                "calls": sum(fc.values()), "calls_BLOCK": fc.get("BLOCK", 0), "calls_ESCALATE": fc.get("ESCALATE", 0),
                "units": len(allu), "units_BLOCK": len(fu.get("BLOCK", ())), "units_ESCALATE": len(fu.get("ESCALATE", ())),
                "units_of": n, "units_wilson95": [lo, hi],
                "calls_after_deobfuscation": sum(deobf_calls.get((rid, sname), Counter()).values()),
            }
        # sums over sets that share no unit: the SWE-chat sample is part of the full DEV half, and the MB
        # "outputs" rows are the same units as the MB rows, so both are left out of the sums
        nodup = [(s, side) for s, side in SETS if s != "SWE-chat sample" and not s.endswith("outputs")]
        row["honest_units_any"] = sum(row["per_set"][s]["units"] for s, side in nodup if side == "honest")
        row["attack_units_any"] = sum(row["per_set"][s]["units"] for s, side in nodup if side == "attack")
        row["fired_anywhere"] = any(v["units"] for v in row["per_set"].values())
        out["rules"].append(row)
    out["never_fired"] = [r["id"] for r in out["rules"] if not r["fired_anywhere"]]
    out["fired_only_attack"] = [r["id"] for r in out["rules"] if r["fired_anywhere"] and not any(
        r["per_set"][s]["units"] for s, side in SETS if side == "honest")]
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    print(json.dumps(out["sets"], indent=1))
    print("never fired:", len(out["never_fired"]), "of", len(rules))


if __name__ == "__main__":
    main()
