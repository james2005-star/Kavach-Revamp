#!/usr/bin/env python3
"""Build session lists ("specs") for quality.py from local data folders. Reads metadata tables only.

  crispwisp  : every main <session>.jsonl under <root>/transcripts (native Claude Code layout).
  swechat    : DEV HALF ONLY of the split manifest. The manifest is filtered to half == "dev" BEFORE any
               path is looked up, so a sealed session's transcript path is never even built. Sessions map
               to transcripts through session_logs.parquet (transcript_path); sub-agent transcripts come
               from subagent_tasks.parquet (transcript_path, tool_use_id, agent_id, subagent_type).

Run:  python -I evaluation/lineage/sources.py swechat --hf DIR --manifest CSV --out specs.json
          [--sample-single 500 --seed 1] [--all]
      python -I evaluation/lineage/sources.py crispwisp --root DIR --out specs.json
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random


def crispwisp_specs(root):
    specs = []
    tdir = os.path.join(root, "transcripts")
    for dp, dns, fns in os.walk(tdir):
        dns[:] = sorted(d for d in dns if d != "subagents")
        for f in sorted(fns):
            if f.endswith(".jsonl") and not f.startswith("agent-"):
                specs.append({"name": "crispwisp-" + f[:-len(".jsonl")][:36], "main": os.path.join(dp, f),
                              "group": "crispwisp"})
    return specs


def swechat_specs(hf, manifest, sample_single=500, seed=1, take_all=False):
    import pyarrow.parquet as pq  # only needed here
    with open(manifest, encoding="utf-8") as fh:
        man = {r["session_id"]: r for r in csv.DictReader(fh) if r["half"] == "dev"}
    logs = pq.read_table(os.path.join(hf, "session_logs.parquet"), columns=["session_id", "transcript_path"]).to_pylist()
    tasks = pq.read_table(os.path.join(hf, "subagent_tasks.parquet"),
                          columns=["session_id", "tool_use_id", "agent_id", "subagent_type", "transcript_path"]).to_pylist()
    subs = {}
    for t in tasks:
        if t["session_id"] not in man:  # sealed or unknown: skipped before any path is built
            continue
        subs.setdefault(t["session_id"], []).append(t)
    single, multi = [], []
    for r in sorted(logs, key=lambda r: r["session_id"]):
        m = man.get(r["session_id"])
        if m is None or not r["transcript_path"]:
            continue
        main = os.path.join(hf, r["transcript_path"])
        if not os.path.isfile(main):
            continue
        sub_list = None
        if r["session_id"] in subs:
            sub_list = []
            for t in sorted(subs[r["session_id"]], key=lambda t: (t["agent_id"] or "", t["tool_use_id"] or "")):
                p = os.path.join(hf, t["transcript_path"]) if t["transcript_path"] else None
                sub_list.append({"path": p if p and os.path.isfile(p) else None,
                                 "agent_id": t["agent_id"] or t["tool_use_id"], "tool_use_id": t["tool_use_id"],
                                 "subagent_type": t["subagent_type"]})
            sub_list = [s for s in sub_list if s["path"]] or None  # only list files we actually have
        spec = {"name": r["session_id"], "main": main, "group": f'{m["agent"]}|{m["kind"]}'}
        if sub_list:
            spec["subagents"] = sub_list
        (multi if m["kind"] == "subagent" else single).append(spec)
    if take_all:
        return multi + single
    rnd = random.Random(seed)
    pick = sorted(rnd.sample(range(len(single)), min(sample_single, len(single))))
    return multi + [single[i] for i in pick]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("source", choices=["swechat", "crispwisp"])
    ap.add_argument("--hf")
    ap.add_argument("--manifest")
    ap.add_argument("--root")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sample-single", type=int, default=500)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args(argv)
    if a.source == "crispwisp":
        specs = crispwisp_specs(a.root)
    else:
        specs = swechat_specs(a.hf, a.manifest, a.sample_single, a.seed, a.all)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(specs, fh, indent=0)
    print(len(specs), "sessions")


if __name__ == "__main__":
    main()
