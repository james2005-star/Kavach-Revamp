#!/usr/bin/env python3
"""Fixed, seeded samples of host edges for labelling. Marks: docs/mapper-exits-strict-prereg.md.

Two populations, both in the unit (session, agent, host), read from the private rows of an exits run
(`exits.py`, file `exits_PRIVATE.jsonl`):

  on_map                  a host edge the map holds (the pseudo-host of a web-search call names no
                          host and is left out; it is counted)
  reference_not_on_map    a reference exit (first exits check's reference list) with no edge on the map

Sessions are split into two halves by a seeded hash of the session name: a **work** half and a
**final** half. The work sample is drawn only from work-half sessions and the final sample only from
final-half sessions, so nothing looked at while fixing comes from a session of the final sample.

Within a half, each item gets a seeded hash rank; a sample is the N items of lowest rank. This is a
simple random sample that is stable: after the Mapper is fixed, drawing again with the same seed keeps
every item that still exists at its rank and lets new edges in by the same rule.

`draw` writes item keys only (no call content). `materialize` adds, for chosen items, the call as
recorded and the host: real session content, private, never in git.

Run:  python -I evaluation/lineage/exit_samples.py draw RUN_DIR OUT.json --which work|final
      python -I evaluation/lineage/exit_samples.py materialize ITEMS.json SPECS.json OUT.jsonl [--window N]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from typing import Dict, List

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

SEED = "mapper-exits-strict-2026-12-02"
SAMPLE_SIZE = 200
PSEUDO_HOSTS = ("(web search)",)
POPULATIONS = ("on_map", "reference_not_on_map")


def _h(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", "surrogatepass")).hexdigest()


def half_of(session: str, seed: str = SEED) -> str:
    return "work" if int(_h(seed, "half", session)[:8], 16) % 2 == 0 else "final"


def rank(population: str, session: str, agent: str, host: str, seed: str = SEED) -> str:
    return _h(seed, population, session, agent, host)


def draw(rows: List[dict], which: str, size: int = SAMPLE_SIZE, seed: str = SEED) -> dict:
    """{"counts": .., "items": [..]} for one half. `rows` are the private rows of an exits run."""
    counts: Counter = Counter()
    pools: Dict[str, List[dict]] = {p: [] for p in POPULATIONS}
    for r in rows:
        pop = r.get("pair")
        if pop not in POPULATIONS:
            continue
        counts["all_sessions|" + pop] += 1
        if pop == "on_map" and r["host"] in PSEUDO_HOSTS:
            counts["all_sessions|on_map_pseudo_host"] += 1
        if half_of(r["session"], seed) != which:
            continue
        if pop == "on_map" and r["host"] in PSEUDO_HOSTS:
            counts[which + "|on_map_pseudo_host"] += 1
            continue
        counts[which + "|" + pop] += 1
        if pop == "on_map":
            counts[which + "|on_map_" + ("in_reference" if r.get("in_reference") else "map_only")] += 1
        pools[pop].append(r)
    items = []
    for pop in POPULATIONS:
        ranked = sorted(pools[pop], key=lambda r: rank(pop, r["session"], r["agent"], r["host"], seed))
        for r in ranked[:size]:
            items.append({"population": pop, "session": r["session"], "agent": r["agent"], "host": r["host"],
                          "call": r.get("call"), "in_reference": r.get("in_reference"),
                          "id": rank(pop, r["session"], r["agent"], r["host"], seed)[:12]})
        counts[which + "|sampled|" + pop] = min(size, len(ranked))
    return {"seed": seed, "which": which, "size": size, "counts": dict(sorted(counts.items())), "items": items}


def materialize(items: List[dict], specs: List[dict], window: int = 4000) -> List[dict]:
    """Add the call as recorded to each item. A very long string value is cut to a window around the host
    (the cut is marked), so a labeller sees how the host is used without megabytes of file content."""
    from evaluation.lineage import agentmap

    by_name = {s["name"]: s for s in specs}
    by_session: Dict[str, List[dict]] = {}
    for it in items:
        by_session.setdefault(it["session"], []).append(it)

    def cut(v, host):
        if isinstance(v, dict):
            return {k: cut(x, host) for k, x in v.items()}
        if isinstance(v, list):
            return [cut(x, host) for x in v]
        if isinstance(v, str) and len(v) > window:
            i = v.lower().find(host.lower())
            if i < 0:
                return v[:300] + " …[cut %d characters, host not in this value]…" % (len(v) - 300)
            a, b = max(0, i - window // 2), min(len(v), i + window // 2)
            return ("…[cut %d]…" % a if a else "") + v[a:b] + ("…[cut %d]…" % (len(v) - b) if b < len(v) else "")
        return v

    out = []
    for name in sorted(by_session):
        s = by_name[name]
        sess, g, *_ = agentmap.build(s["main"], s.get("format", "auto"), s.get("subagents"), s["name"])
        for it in by_session[name]:
            tr = sess.agents.get(it["agent"])
            call = next((c for c in (tr.calls if tr else []) if c.get("id") == it["call"]), None)
            row = {"id": it["id"], "population": it["population"], "host": it["host"]}
            if call is None:
                row["call"] = None
            else:
                raw = call.get("raw_input") if call.get("has_raw_input") else call.get("input")
                row["call"] = {"tool": call.get("raw_name"), "arguments": cut(raw, it["host"])}
                if call.get("from_code"):
                    row["call"]["note"] = "read by the Mapper out of a code cell"
            out.append(row)
    order = {it["id"]: i for i, it in enumerate(items)}
    out.sort(key=lambda r: order[r["id"]])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draw")
    d.add_argument("run_dir")
    d.add_argument("out")
    d.add_argument("--which", required=True, choices=["work", "final"])
    m = sub.add_parser("materialize")
    m.add_argument("items")
    m.add_argument("specs")
    m.add_argument("out")
    m.add_argument("--window", type=int, default=4000)
    a = ap.parse_args(argv)
    if a.cmd == "draw":
        with open(os.path.join(a.run_dir, "exits_PRIVATE.jsonl"), encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh]
        res = draw(rows, a.which)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True)
        print(json.dumps(res["counts"], indent=1, sort_keys=True))
    else:
        with open(a.items, encoding="utf-8") as fh:
            items = json.load(fh)["items"]
        with open(a.specs, encoding="utf-8") as fh:
            specs = json.load(fh)
        rows = materialize(items, specs, a.window)
        with open(a.out, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        print(json.dumps({"items": len(rows), "call_not_found": sum(1 for r in rows if r["call"] is None)}))


if __name__ == "__main__":
    sys.exit(main())
