#!/usr/bin/env python3
"""Mark A3 of docs/mapper-additions-prereg.md: is the direction on host edges right when it is given?

  population RUN_DIR OUT.json      every host edge of a run's drawings, counted by direction; a seeded
                                   sample of SAMPLE_SIZE edges marked sent or fetched (edge keys only)
  materialize SAMPLE.json SPECS.json ITEMS.jsonl ANSWERS.json
                                   for each sampled edge, the first call whose own drawing has that edge,
                                   as recorded (tool name and arguments). The items show the host and the
                                   call only: no edge kind, no direction. The map's directions go to a
                                   separate answers file. Real session content: private, never in git.
  score SAMPLE.json ANSWERS.json LABELS.json [--second LABELS2.json]
                                   counts only

The pseudo-host of a web-search call names no host; its edges are counted and left out of the sample.
Labels: "sent" (the call uploads or posts content to the host), "fetched" (it only retrieves), "other"
(neither: the call does not contact the host, or does both), "cannot_tell". An item is right when its
label equals the map's direction. With two labellings an item keeps its label only where both agree;
a disagreement counts as "cannot_tell".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from typing import Dict, List, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from evaluation.lineage.exit_samples import wilson  # noqa: E402

SEED = "mapper-additions-2026-12-02"
SAMPLE_SIZE = 200
PSEUDO_HOSTS = ("host:(web search)",)
LABELS = ("sent", "fetched", "other", "cannot_tell")


def _h(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", "surrogatepass")).hexdigest()


def _key(e: dict) -> List[str]:
    return [e["src"], e["dst"], e["kind"], e["basis"], e["detail"]]


def population(run_dir: str, size: int = SAMPLE_SIZE, seed: str = SEED) -> dict:
    counts: Counter = Counter()
    pool = []
    d = os.path.join(run_dir, "drawings")
    for name in sorted(os.listdir(d)):
        with open(os.path.join(d, name, "graph.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        for e in data["edges"]:
            if e["kind"] not in ("sent", "fetched"):
                continue
            host = e["dst"] if e["kind"] == "sent" else e["src"]
            direction = e.get("direction", "missing")
            counts["host_edges"] += 1
            counts["direction_" + direction] += 1
            counts["basis_%s_direction_%s" % (e["basis"], direction)] += 1
            if host in PSEUDO_HOSTS:
                counts["pseudo_host_edges"] += 1
                continue
            if direction in ("sent", "fetched"):
                pool.append({"session": name, "edge": _key(e), "direction": direction})
    for it in pool:
        it["id"] = _h(seed, it["session"], *it["edge"])[:12]
    pool.sort(key=lambda it: it["id"])
    items = pool[:size]
    counts["sample_population"] = len(pool)
    counts["sampled"] = len(items)
    counts["sampled_sent"] = sum(1 for it in items if it["direction"] == "sent")
    counts["sampled_fetched"] = sum(1 for it in items if it["direction"] == "fetched")
    return {"seed": seed, "size": size, "counts": dict(sorted(counts.items())),
            "items": [{"id": it["id"], "session": it["session"], "edge": it["edge"]} for it in items],
            "_answers": {it["id"]: it["direction"] for it in items}}


def materialize(sample: dict, specs: List[dict], window: int = 4000):
    from kavach.lineage import adapters, agentmap

    by_name = {s["name"]: s for s in specs}
    by_session: Dict[str, List[dict]] = {}
    for it in sample["items"]:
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
        sess = adapters.load_session(s["main"], s.get("format", "auto"), s.get("subagents"), s["name"])
        want = {tuple(it["edge"]): it for it in by_session[name]}
        found: Dict[str, dict] = {}
        for akey, tr in sess.agents.items():          # the offline drawer's order: agent by agent
            for seq, c in enumerate(tr.calls):
                g, st = agentmap.Graph(), agentmap.MapState()
                agentmap.draw_call(g, st, akey, dict(c), seq)
                for k in g.edges:
                    it = want.get(tuple(k))
                    if it is not None and it["id"] not in found:
                        found[it["id"]] = c
        for it in by_session[name]:
            host = (it["edge"][1] if it["edge"][2] == "sent" else it["edge"][0])[len("host:"):]
            c = found.get(it["id"])
            row = {"id": it["id"], "host": host}
            if c is None:
                row["call"] = None
            else:
                raw = c.get("raw_input") if c.get("has_raw_input") else c.get("input")
                row["call"] = {"tool": c.get("raw_name"), "arguments": cut(raw, host)}
            out.append(row)
    order = {it["id"]: i for i, it in enumerate(sample["items"])}
    out.sort(key=lambda r: order[r["id"]])
    return out


def score(sample: dict, answers: Dict[str, str], labels_a: Dict[str, str],
          labels_b: Optional[Dict[str, str]] = None) -> dict:
    final, agree = {}, 0
    for it in sample["items"]:
        a = labels_a.get(it["id"], "")
        if a not in LABELS:
            raise ValueError("item without a valid first label: " + it["id"])
        if labels_b is None:
            final[it["id"]] = a
            continue
        b = labels_b.get(it["id"], "")
        if b not in LABELS:
            raise ValueError("item without a valid second label: " + it["id"])
        agree += a == b
        final[it["id"]] = a if a == b else "cannot_tell"
    tab: Counter = Counter()
    right = judged = 0
    for it in sample["items"]:
        lab, want = final[it["id"]], answers[it["id"]]
        tab["map_%s_label_%s" % (want, lab)] += 1
        if lab != "cannot_tell":
            judged += 1
            right += lab == want
    lo, hi = wilson(right, judged)
    out = {"labellings": 2 if labels_b else 1, "items": len(sample["items"]), "judged": judged, "right": right,
           "right_pct": round(100.0 * right / judged, 2) if judged else None,
           "right_range95_pct": [None if lo is None else round(100 * lo, 2), None if hi is None else round(100 * hi, 2)],
           "cannot_tell": len(sample["items"]) - judged, "table": dict(sorted(tab.items()))}
    if labels_b is not None:
        out["agreement"] = {"same": agree, "items": len(sample["items"]),
                            "pct": round(100.0 * agree / len(sample["items"]), 2)}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("population")
    p.add_argument("run_dir")
    p.add_argument("out")
    p.add_argument("--answers", required=True)
    m = sub.add_parser("materialize")
    m.add_argument("sample")
    m.add_argument("specs")
    m.add_argument("out")
    s = sub.add_parser("score")
    s.add_argument("sample")
    s.add_argument("answers")
    s.add_argument("labels")
    s.add_argument("--second")
    a = ap.parse_args(argv)
    if a.cmd == "population":
        res = population(a.run_dir)
        answers = res.pop("_answers")
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, sort_keys=True)
        with open(a.answers, "w", encoding="utf-8") as fh:
            json.dump(answers, fh, indent=1, sort_keys=True)
        print(json.dumps(res["counts"], indent=1, sort_keys=True))
    elif a.cmd == "materialize":
        with open(a.sample, encoding="utf-8") as fh:
            sample = json.load(fh)
        with open(a.specs, encoding="utf-8") as fh:
            specs = json.load(fh)
        rows = materialize(sample, specs)
        with open(a.out, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
        print(json.dumps({"items": len(rows), "without_call": sum(1 for r in rows if r["call"] is None)}))
    else:
        loads = [json.load(open(x, encoding="utf-8")) if x else None for x in (a.sample, a.answers, a.labels, a.second)]
        print(json.dumps(score(*loads), indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
