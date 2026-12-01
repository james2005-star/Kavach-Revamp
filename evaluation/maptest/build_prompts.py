#!/usr/bin/env python3
"""build_prompts.py -- write every prompt (and picture) for the test, then fingerprint them.

Run:  python3 -I evaluation/maptest/build_prompts.py [--debug]
Writes (OUTSIDE git) under <DATA>/prompts[_debug]/: A/<qid>.txt, C/<qid>.txt, B/<qid>.txt,
pictures/<session>.<layout>.png, index.jsonl (one row per question: codes, sizes, hashes),
and prompts.sha256 (one fingerprint over index.jsonl). Prints counts only.
"""
from __future__ import annotations

import hashlib
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prompts as P  # noqa: E402
from flow import BUCKETS, Map  # noqa: E402

DRAWINGS = "/Users/ishani/Desktop/kavach-data/agentmap-runs/round4-full/drawings"
DATA = "/Users/ishani/Desktop/kavach-data/maptest"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    debug = "--debug" in sys.argv
    qfile = os.path.join(DATA, "debug_questions.jsonl" if debug else "questions.jsonl")
    out = os.path.join(DATA, "prompts_debug" if debug else "prompts")
    for sub in ("A", "B", "C", "pictures"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    qs = [json.loads(ln) for ln in open(qfile, encoding="utf-8")]
    pictures = "could not run"
    try:
        import render
        pictures = "ok"
    except Exception as e:  # matplotlib / networkx missing
        pictures = "could not run: %s" % type(e).__name__

    rows = []
    cur = None
    stats = {b: {"A_chars": [], "C_chars": [], "C_nodes": [], "C_path_inside": 0, "yes": 0} for b in BUCKETS}
    for q in qs:
        s = q["session"]
        if cur is None or cur[0] != s:
            m = Map.load(os.path.join(DRAWINGS, s, "graph.json"))
            codes = P.codes_for(m, s)
            body = P.map_text(m, codes)
            pics = {}
            if pictures == "ok":
                for lay in render.LAYOUTS:
                    png = os.path.join(out, "pictures", "%s.%s.png" % (s, lay))
                    if not os.path.exists(png):
                        render.render(m, codes, lay, png)
                    pics[lay] = sha(open(png, "rb").read())
            cur = (s, m, codes, body, pics)
        _, m, codes, body, pics = cur
        x, y = codes[q["x"]], codes[q["y"]]
        pa = P.prompt_text(P.HEAD_A, body, x, y)
        sl = m.slice(q["x"], q["y"], 2)
        pc = P.prompt_text(P.HEAD_C, P.map_text(sl, codes), x, y)
        pb = P.prompt_picture(x, y)
        for arm, txt in (("A", pa), ("C", pc), ("B", pb)):
            with open(os.path.join(out, arm, q["qid"] + ".txt"), "w", encoding="utf-8") as fh:
                fh.write(txt)
        truth_path = m.shortest_path(q["x"], q["y"])
        slice_truth = sl.reaches(q["x"], q["y"])
        st = stats[q["bucket"]]
        st["A_chars"].append(len(pa))
        st["C_chars"].append(len(pc))
        st["C_nodes"].append(len(sl.ids))
        if q["truth"] == "YES":
            st["yes"] += 1
            st["C_path_inside"] += int(slice_truth)
        rows.append({"qid": q["qid"], "bucket": q["bucket"], "session": s, "x": x, "y": y,
                     "truth": q["truth"], "cls": q["cls"], "nodes": len(m.ids), "slice_nodes": len(sl.ids),
                     "slice_truth": "YES" if slice_truth else "NO",
                     "truth_path": [codes[i] for i in truth_path] if truth_path else None,
                     "sha_A": sha(pa.encode()), "sha_C": sha(pc.encode()), "sha_B": sha(pb.encode()),
                     "sha_pictures": pics})
    idx = os.path.join(out, "index.jsonl")
    with open(idx, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    digest = sha(open(idx, "rb").read())
    with open(os.path.join(out, "prompts.sha256"), "w") as fh:
        fh.write(digest + "  index.jsonl\n")
    summary = {"set": "debug" if debug else "test", "questions": len(rows), "pictures": pictures,
               "template_sha256": P.template_fingerprint(), "prompts_index_sha256": digest, "buckets": {}}
    for b in BUCKETS:
        st = stats[b]
        if not st["A_chars"]:
            continue
        summary["buckets"][b] = {
            "A_chars_median": int(statistics.median(st["A_chars"])), "A_chars_max": max(st["A_chars"]),
            "C_chars_median": int(statistics.median(st["C_chars"])), "C_chars_max": max(st["C_chars"]),
            "C_slice_nodes_median": int(statistics.median(st["C_nodes"])), "C_slice_nodes_max": max(st["C_nodes"]),
            "yes_questions": st["yes"], "yes_with_path_inside_slice": st["C_path_inside"]}
    with open(os.path.join(out, "prompt_counts.json"), "w") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
    print(json.dumps(summary, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
