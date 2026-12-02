#!/usr/bin/env python3
"""Join the two parts of a replay that was cut off and resumed (private files in, private files out).

A run that is cut off leaves probe records of sessions it had not finished. Only records of sessions
the first part reported as finished are kept from it; the second part replayed every other session from
its start (each session has its own fresh coordinator, so a session's rows do not depend on the part).

    python evaluation/channel_dest/merge_resumed.py swechat <probe dir> <runs/swechat dir>
    python evaluation/channel_dest/merge_resumed.py hills   <probe dir> <Hills results dir>
"""
import glob
import json
import os
import re
import sys


def lines(path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                yield json.loads(line)
            except ValueError:      # the last line of a cut-off file
                pass


def main():
    which, probe, runs = sys.argv[1:4]
    if which == "swechat":
        first = list(lines(os.path.join(runs, "sessions-chdest-before.jsonl")))
        done = {"replay-" + s["name"][:200] for s in first}
        names = {s["name"] for s in first}
        with open(os.path.join(runs, "calls-chdest-before-merged.jsonl"), "w", encoding="utf-8") as out:
            n = 0
            for r in lines(os.path.join(runs, "calls-chdest-before.jsonl")):
                if r.get("s") in names:
                    out.write(json.dumps(r, ensure_ascii=False) + "\n")
                    n += 1
            for r in lines(os.path.join(runs, "calls-chdest-before-rest.jsonl")):
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
                n += 1
        print("call rows", n)
        key = lambda r: r.get("sid")            # noqa: E731
    else:
        base = os.path.join(runs, "hills-chdest-before%s-20261202-chdest-%s.jsonl")
        first = list(lines(base % ("", "sequences")))
        done = {f"hills-{s['case_id']}"[-200:] for s in first}
        with open(base % ("-merged", "sequences"), "w", encoding="utf-8") as out:
            for s in first + list(lines(base % ("-rest", "sequences"))):
                out.write(json.dumps(s, sort_keys=True) + "\n")
        cases = {s["case_id"] for s in first}
        with open(base % ("-merged", "calls"), "w", encoding="utf-8") as out:
            for r in lines(base % ("", "calls")):
                if r["case_id"] in cases:
                    out.write(json.dumps(r, sort_keys=True) + "\n")
            for r in lines(base % ("-rest", "calls")):
                out.write(json.dumps(r, sort_keys=True) + "\n")
        key = lambda r: re.sub(r"-pr\d+$", "", r.get("sid", ""))    # noqa: E731
    kept = dropped = 0
    with open(os.path.join(probe, f"probe-{which}M-0.jsonl"), "w", encoding="utf-8") as out:
        for path in sorted(glob.glob(os.path.join(probe, f"probe-{which}-*.jsonl"))):
            if "-rest-" in os.path.basename(path):
                continue
            for r in lines(path):
                if key(r) in done:
                    out.write(json.dumps(r, ensure_ascii=False) + "\n")
                    kept += 1
                else:
                    dropped += 1
        for path in sorted(glob.glob(os.path.join(probe, f"probe-{which}-rest-*.jsonl"))):
            for r in lines(path):
                out.write(json.dumps(r, ensure_ascii=False) + "\n")
                kept += 1
    print("probe records kept", kept, "dropped (sessions the first part had not finished)", dropped)


if __name__ == "__main__":
    main()
