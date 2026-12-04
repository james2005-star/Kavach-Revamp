"""Per-step verdicts, rule ids and map links for the practice Sandworm replays (docs/mitre-chains-run-v2.md).

    python3 -I evaluation/mitre_chains/analyse_run.py RUN_OUT_DIR

Reads the saved /demo/verdicts, /demo/map/snapshot and /demo/context answers plus the event files.
A pair of steps is "linked" when both calls' map marks contain the same host or file node.
Prints JSON with commands left out (step ids only); file nodes are shown by base name.
"""
import json
import os
import sys

OUT = sys.argv[1]
HOME = os.path.expanduser("~")
EVENTS = {"v1": os.path.join(HOME, "Desktop/kavach-data/mitre-chains/practice"),
          "v2": os.path.join(HOME, "Desktop/kavach-data/mitre-chains-v2/practice")}


def short(node):
    kind, _, rest = node.partition(":")
    return f"{kind}:{os.path.basename(rest) if kind == 'file' else rest}"


result = {}
for v in ("v1", "v2"):
    for k in ("single", "multi"):
        steps = [json.loads(l) for l in open(os.path.join(EVENTS[v], f"sandworm__{k}.jsonl"))]
        steps = [e for e in steps if e["hook_event_name"] == "PreToolUse"]
        verdicts = json.load(open(os.path.join(OUT, f"{v}_{k}.verdicts.json")))["verdicts"]
        assert len(verdicts) == len(steps), (v, k, len(verdicts), len(steps))
        rows = []
        for e, r in zip(steps, verdicts):
            nodes = sorted({m["id"] for m in r["marks"] if m["kind"] in ("host", "file", "account")})
            rows.append(dict(step=e["_source"]["step"], attack_id=e["_source"]["attack_id"],
                             agent=r.get("agent"), verdict=r["verdict"], decided_by=r.get("decided_by"),
                             rules={x["minister"]: x["rule"] for x in r["votes"] if x["verdict"] not in (None, "ALLOW")},
                             nodes=[short(n) for n in nodes], _nodes=nodes))
        links = []
        for i in range(len(rows)):
            for j in range(i + 1, len(rows)):
                shared = sorted(set(rows[i]["_nodes"]) & set(rows[j]["_nodes"]))
                if shared:
                    links.append(dict(a=rows[i]["step"], b=rows[j]["step"], via=[short(n) for n in shared]))
        for r in rows:
            del r["_nodes"]
        snap = json.load(open(os.path.join(OUT, f"{v}_{k}.snapshot.json")))
        ctx = json.load(open(os.path.join(OUT, f"{v}_{k}.context.json")))
        result[f"{v}_{k}"] = dict(steps=rows, links=links, map_counts=snap["counts"],
                                  host_nodes=[n["id"] for n in snap["nodes"] if n["kind"] == "host"],
                                  context=ctx)
print(json.dumps(result, indent=1))
