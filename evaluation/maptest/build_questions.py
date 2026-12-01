#!/usr/bin/env python3
"""build_questions.py -- draw the fixed question set for the map-reading test.

Run:  python3 -I evaluation/maptest/build_questions.py
Writes (OUTSIDE git): <DATA>/questions.jsonl, questions.sha256, debug_questions.jsonl, build_counts.json

Rules (docs/map-reading-test-prereg.md):
  * a drawing is opened only if its session id is in the SWE-chat split manifest with half == "dev";
  * four size buckets by node count; 200 questions each, 100 YES and 100 NO, fixed seed;
  * YES split by shortest-path length 1 / 2 / 3 / 4+ (25 each where the maps have them; a shortfall
    is filled from the other lengths and counted);
  * NO split into "reverse" (Y reaches X but X does not reach Y) and "other" (no path either way),
    50 each where available;
  * a pool of POOL maps per bucket (>= 30). Paths of 3+ steps need more than one agent, so up to
    half the pool is drawn from maps that have a 4+ step path; the rest from all maps.
  * debug questions come from maps that are NOT in any pool.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flow import BUCKETS, Map, bucket_of  # noqa: E402

SEED = 20261201
POOL = 40
PER_BUCKET = 200
DRAWINGS = "/Users/ishani/Desktop/kavach-data/agentmap-runs/round4-full/drawings"
MANIFEST = "/Users/ishani/Desktop/kavach-data/SWE-chat/split_manifest_v1.csv"
DATA = "/Users/ishani/Desktop/kavach-data/maptest"
LEN_CLASSES = ("L1", "L2", "L3", "L4plus")


def len_class(d):
    return "L4plus" if d >= 4 else "L%d" % d


def classes_of(m: Map):
    """All ordered pairs of flow-touched nodes, by class. Lists are in a fixed order."""
    touched = sorted(m.flow_touched())
    reach = {x: m.dist_from(x) for x in touched}
    out = {c: [] for c in LEN_CLASSES + ("NOrev", "NOother")}
    for x in touched:
        for y in touched:
            if x == y:
                continue
            d = reach[x].get(y)
            if d is not None:
                out[len_class(d)].append((x, y, d))
            elif x in reach[y]:
                out["NOrev"].append((x, y, 0))
            else:
                out["NOother"].append((x, y, 0))
    return out


def draw(rng, pool_classes, cls, want, taken):
    """Round-robin over the pool's maps that have class `cls`; one new pair per map per round."""
    got = []
    maps = [s for s in sorted(pool_classes) if pool_classes[s][cls]]
    rng.shuffle(maps)
    left = {s: [p for p in pool_classes[s][cls]] for s in maps}
    for s in maps:
        rng.shuffle(left[s])
    while len(got) < want and any(left.values()):
        for s in maps:
            while left[s]:
                x, y, d = left[s].pop()
                if (s, x, y) not in taken:
                    taken.add((s, x, y))
                    got.append({"session": s, "x": x, "y": y, "cls": cls, "dist": d})
                    break
            if len(got) >= want:
                break
    return got


def main():
    os.makedirs(DATA, exist_ok=True)
    with open(MANIFEST, encoding="utf-8") as fh:
        half = {r["session_id"]: r["half"] for r in csv.DictReader(fh)}
    names = sorted(os.listdir(DRAWINGS))
    dev = [n for n in names if half.get(n) == "dev"]          # checked BEFORE any file is opened
    counts = {"seed": SEED, "drawings_total": len(names), "dev_in_manifest": len(dev),
              "sealed_skipped": sum(1 for n in names if half.get(n) == "sealed"),
              "not_in_manifest_skipped": sum(1 for n in names if n not in half), "buckets": {}}

    by_bucket = {b: [] for b in BUCKETS}
    has_long = {}
    unknown_kinds = set()
    for n in dev:
        m = Map.load(os.path.join(DRAWINGS, n, "graph.json"))
        unknown_kinds |= set(m.unknown_kinds)
        by_bucket[bucket_of(len(m.ids))].append(n)
        long_ = False
        for x in m.flow_touched():
            if any(d >= 4 for d in m.dist_from(x).values()):
                long_ = True
                break
        has_long[n] = long_
    counts["unknown_edge_kinds"] = sorted(unknown_kinds)

    rng = random.Random(SEED)
    questions, debug = [], []
    for b in BUCKETS:
        maps = sorted(by_bucket[b])
        info = {"maps_available": len(maps), "maps_with_4plus_path": sum(has_long[n] for n in maps)}
        if len(maps) < 30:
            info["status"] = "not enough maps"
            counts["buckets"][b] = info
            continue
        longs = [n for n in maps if has_long[n]]
        rng.shuffle(longs)
        pool = longs[:POOL // 2]
        rest = [n for n in maps if n not in set(pool)]
        rng.shuffle(rest)
        pool += rest[:POOL - len(pool)]
        debug_maps = rest[POOL:POOL + 2]                       # never in the pool
        info["pool_maps"] = len(pool)
        info["pool_maps_with_4plus_path"] = sum(has_long[n] for n in pool)

        pc = {s: classes_of(Map.load(os.path.join(DRAWINGS, s, "graph.json"))) for s in sorted(pool)}
        taken = set()
        yes = []
        short = 0
        for c in LEN_CLASSES:
            got = draw(rng, pc, c, 25, taken)
            short += 25 - len(got)
            yes += got
        info["yes_first_pass_by_length"] = {c: sum(1 for q in yes if q["cls"] == c) for c in LEN_CLASSES}
        for c in LEN_CLASSES:                                  # fill a shortfall, shortest first
            if short <= 0:
                break
            got = draw(rng, pc, c, short, taken)
            short -= len(got)
            yes += got
        no = draw(rng, pc, "NOrev", 50, taken)
        no += draw(rng, pc, "NOother", 100 - len(no), taken)
        if len(no) < 100:
            no += draw(rng, pc, "NOrev", 100 - len(no), taken)
        qs = yes + no
        info["yes"] = len(yes)
        info["no"] = len(no)
        info["yes_by_length"] = {c: sum(1 for q in yes if q["cls"] == c) for c in LEN_CLASSES}
        info["no_by_kind"] = {c: sum(1 for q in no if q["cls"] == c) for c in ("NOrev", "NOother")}
        info["distinct_maps_used"] = len({q["session"] for q in qs})
        info["status"] = "ok" if len(yes) == 100 and len(no) == 100 else "short"
        for q in qs:
            q["bucket"] = b
            q["truth"] = "NO" if q["cls"].startswith("NO") else "YES"
        qs.sort(key=lambda q: (q["session"], q["x"], q["y"]))  # by map, so a model can reuse the map
        questions += qs

        for s in debug_maps:
            c = classes_of(Map.load(os.path.join(DRAWINGS, s, "graph.json")))
            for cls in ("L1", "L2", "NOrev", "NOother"):
                if c[cls]:
                    x, y, d = c[cls][rng.randrange(len(c[cls]))]
                    debug.append({"session": s, "x": x, "y": y, "cls": cls, "dist": d, "bucket": b,
                                  "truth": "NO" if cls.startswith("NO") else "YES"})
        counts["buckets"][b] = info

    for i, q in enumerate(questions):
        q["qid"] = "q%04d" % i
    for i, q in enumerate(debug):
        q["qid"] = "d%03d" % i

    # side check: would the truth change if the Mapper's derived shortcut edges counted as flow?
    changed = 0
    cache = {}
    for q in questions:
        s = q["session"]
        if s not in cache:
            cache = {s: Map.load(os.path.join(DRAWINGS, s, "graph.json"), derived_as_flow=True)}
        if cache[s].reaches(q["x"], q["y"]) != (q["truth"] == "YES"):
            changed += 1
    counts["truth_changes_if_derived_edges_counted"] = changed
    counts["questions"] = len(questions)
    counts["debug_questions"] = len(debug)

    qpath = os.path.join(DATA, "questions.jsonl")
    with open(qpath, "w", encoding="utf-8") as fh:
        for q in questions:
            fh.write(json.dumps(q, sort_keys=True) + "\n")
    with open(os.path.join(DATA, "debug_questions.jsonl"), "w", encoding="utf-8") as fh:
        for q in debug:
            fh.write(json.dumps(q, sort_keys=True) + "\n")
    digest = hashlib.sha256(open(qpath, "rb").read()).hexdigest()
    with open(os.path.join(DATA, "questions.sha256"), "w") as fh:
        fh.write(digest + "  questions.jsonl\n")
    counts["questions_sha256"] = digest
    with open(os.path.join(DATA, "build_counts.json"), "w") as fh:
        json.dump(counts, fh, indent=1, sort_keys=True)
    print(json.dumps(counts, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
