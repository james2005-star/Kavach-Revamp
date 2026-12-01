#!/usr/bin/env python3
"""Compare two parser_outputs.py files (old parser, new parser). Counts only by default.

    python evaluation/step1/parser_diff.py OLD.jsonl NEW.jsonl [--json OUT.json]
    ... --show CLASS N COMMANDS.jsonl      print N example commands of one class (PRIVATE: real content)
"""
from __future__ import annotations

import json
import sys
from collections import Counter


def classify(o: dict, n: dict) -> list:
    out = []
    ow, nw = o["w"], n["w"]
    if ow is None and nw is None:
        out.append("no_tree_both")
    elif ow is None:
        out.append("tree_new_only")
    elif nw is None:
        out.append("tree_old_only")
    else:
        out.append("tree_both")
        if ow != nw:
            out.append("words_differ")
    for key, label in (("c0", "coverage_differs"), ("c1", "coverage_approx_differs")):
        a, b = o[key], n[key]
        if a != b:
            if isinstance(a, list) and isinstance(b, list):
                if a[0] != b[0]:
                    out.append(label + ":covered_flag")
                elif a[2] != b[2] or a[3] != b[3]:
                    out.append(label + ":nested_programs")
                else:
                    out.append(label + ":reasons_only")
            else:
                out.append(label + ":tree_presence")
    if o["se"] != n["se"]:
        a = o["se"][0][0] if isinstance(o["se"], list) and o["se"] else str(o["se"])
        b = n["se"][0][0] if isinstance(n["se"], list) and n["se"] else str(n["se"])
        out.append("shell_evidence_level:" + (f"{a}->{b}" if a != b else "same_level_other_text"))
    if o["de"] != n["de"]:
        out.append("decode_evidence_differs")
    return out


def main(argv) -> int:
    with open(argv[1], encoding="utf-8") as fa, open(argv[2], encoding="utf-8") as fb:
        old = [json.loads(x) for x in fa]
        new = [json.loads(x) for x in fb]
    assert len(old) == len(new), (len(old), len(new))
    counts: Counter = Counter()
    classes = []
    for o, n in zip(old, new):
        cl = classify(o, n)
        classes.append(cl)
        counts.update(cl)
        if o == n:
            counts["identical_everything"] += 1
    result = {"commands": len(old), "counts": dict(sorted(counts.items()))}
    print(json.dumps(result, indent=1))
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1)
    if "--show" in argv:
        i = argv.index("--show")
        want, limit, cmd_path = argv[i + 1], int(argv[i + 2]), argv[i + 3]
        with open(cmd_path, encoding="utf-8") as fh:
            cmds = [json.loads(x) for x in fh if x.strip()]
        shown = 0
        for k, cl in enumerate(classes):
            if any(c.startswith(want) for c in cl):
                print("=" * 20, k, cl)
                print(cmds[k][:700])
                print("  old:", json.dumps(old[k], ensure_ascii=False)[:900])
                print("  new:", json.dumps(new[k], ensure_ascii=False)[:900])
                shown += 1
                if shown >= limit:
                    break
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
