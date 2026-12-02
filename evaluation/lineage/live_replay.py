#!/usr/bin/env python3
"""Replay recorded sessions, event by event, through the live Mapper, and compare with the offline
drawer. Marks: docs/mapper-live-prereg.md (L1, L2, L3, L4). Counts only in the report; private rows
(session names, causes) go beside it, outside git.

A recorded session becomes a list of events, in time order across its agents:

    ("agent",  key, meta, spawn_link)     the agent appears (at its first call or note)
    ("note",   key, idx, text)            a task-notification style message
    ("action", key, n, call)              a call starts: everything the log knows before it ran
    ("result", key, n, fields)            its result: result text, error flag, child id, ...

L1  after the last event, the live map's nodes and edges equal the offline map of the session.
L2  after the first k events, they equal the offline map of a session built from those k events alone
    (`session_from_events`, written separately from the live Mapper), at 5 seeded cut points.
L3  time spent inside the live Mapper per event.
L4  the size limit: which sessions reach it, the largest map, and that a capped map repeats.

Run:  python -I evaluation/lineage/live_replay.py --specs specs.json --out DIR [--jobs N]
                                                  [--l2-sample 500] [--seed live-2026-12-02]
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import random
import sys
import time
from collections import Counter
from typing import Dict, List, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from kavach.lineage import adapters, agentmap, live  # noqa: E402

SEED = "mapper-live-2026-12-02"
CUTS = 5


# ------------------------------------------------------------------ a session as events

def events_of(sess) -> List[tuple]:
    """The events of a loaded session, merged across agents by time (each agent's own order is kept)."""
    streams = []
    for order, (akey, tr) in enumerate(sess.agents.items()):
        items = [(c.get("idx") or 0, 1, i, "call", c) for i, c in enumerate(tr.calls)]
        items += [(idx or 0, 0, i, "note", (idx, text)) for i, (idx, text) in enumerate(tr.notes)]
        items.sort(key=lambda x: (x[0], x[1], x[2]))
        # keep the calls in their recorded order whatever their line numbers say
        calls = iter(tr.calls)
        seq, last_ts = [], ""
        for _, _, _, kind, payload in items:
            if kind == "call":
                payload = next(calls)
                last_ts = payload.get("ts") or last_ts
            seq.append((last_ts, kind, payload))
        streams.append((order, akey, seq))
    out: List[tuple] = []
    started = set()
    n = 0

    def start(akey):
        if akey not in started:
            started.add(akey)
            out.append(("agent", akey, dict(sess.meta.get(akey) or {}), sess.spawn_links.get(akey)))

    start("main")
    heads = [0] * len(streams)
    while True:
        best = None
        for si, (order, akey, seq) in enumerate(streams):
            if heads[si] < len(seq):
                key = (seq[heads[si]][0], order)
                if best is None or key < best[0]:
                    best = (key, si)
        if best is None:
            break
        si = best[1]
        order, akey, seq = streams[si]
        _, kind, payload = seq[heads[si]]
        heads[si] += 1
        start(akey)
        if kind == "note":
            out.append(("note", akey, payload[0], payload[1]))
        else:
            n += 1
            before = {k: v for k, v in payload.items() if k not in live.RESULT_FIELDS}
            before.update(result_text=None, tur=None, child=None, is_async=False, is_error=False)
            after = {k: payload[k] for k in live.RESULT_FIELDS if k in payload}
            out.append(("action", akey, n, before))
            out.append(("result", akey, n, after))
    for akey in sess.agents:                      # agents with no call and no note: known from files only
        start(akey)
    return out


def session_from_events(events: List[tuple], fmt: str, name: str = ""):
    """An offline Session holding exactly what the given events say (no live Mapper code involved)."""
    sess = adapters.Session(name, fmt)
    calls: Dict[int, dict] = {}
    for ev in events:
        kind, akey = ev[0], ev[1]
        tr = sess.agent(akey)
        if kind == "agent":
            if ev[2]:
                sess.meta[akey] = dict(ev[2])
            if ev[3]:
                sess.spawn_links[akey] = ev[3]
        elif kind == "note":
            tr.notes.append((ev[2], ev[3]))
        elif kind == "action":
            c = copy.copy(ev[3])
            calls[ev[2]] = c
            tr.calls.append(c)
        elif kind == "result":
            calls[ev[2]].update(ev[3])
    return sess


def feed(m: "live.LiveMap", events: List[tuple], timings: Optional[List[float]] = None) -> None:
    handles: Dict[int, Optional[int]] = {}
    clock = time.perf_counter
    for ev in events:
        kind, akey = ev[0], ev[1]
        if kind == "action":
            call = copy.copy(ev[3])               # the live map empties a finished call's record
            t0 = clock()
            handles[ev[2]] = m.action(akey, call)
        elif kind == "result":
            fields = ev[3]
            t0 = clock()
            m.result(akey, handles.pop(ev[2], None), **fields)
        elif kind == "note":
            t0 = clock()
            m.note(akey, ev[2], ev[3])
        else:
            t0 = clock()
            m.agent_start(akey, ev[2] or None, ev[3])
        if timings is not None:
            timings.append(clock() - t0)


def offline_map(sess) -> Tuple[list, list]:
    g, stats, checks, other = agentmap.build_graph(sess)
    data = agentmap.to_json(sess.name, sess.format, g, stats, checks, other)
    return data["nodes"], data["edges"]


def difference(a_nodes, a_edges, b_nodes, b_edges) -> Optional[str]:
    """None when equal, else a short cause word (no content)."""
    if a_nodes == b_nodes and a_edges == b_edges:
        return None
    an, bn = {n["id"]: n for n in a_nodes}, {n["id"]: n for n in b_nodes}
    if set(an) != set(bn):
        kinds = sorted({(an.get(i) or bn.get(i))["kind"] for i in set(an) ^ set(bn)})
        return "node set differs (" + "+".join(kinds) + ")"
    for i in an:
        if an[i] != bn[i]:
            keys = sorted(k for k in set(an[i]) | set(bn[i]) if an[i].get(k) != bn[i].get(k))
            return "node attribute differs (" + an[i]["kind"] + ": " + "+".join(keys) + ")"
    ae = {(e["src"], e["dst"], e["kind"], e["basis"], e["detail"]): e for e in a_edges}
    be = {(e["src"], e["dst"], e["kind"], e["basis"], e["detail"]): e for e in b_edges}
    if set(ae) != set(be):
        kinds = sorted({k[2] for k in set(ae) ^ set(be)})
        return "edge set differs (" + "+".join(kinds) + ")"
    for k in ae:
        if ae[k] != be[k]:
            keys = sorted(x for x in ae[k] if ae[k][x] != be[k].get(x))
            return "edge value differs (" + k[2] + ": " + "+".join(keys) + ")"
    return "order differs"


def _digest(nodes, edges) -> str:
    return hashlib.sha256(json.dumps([nodes, edges], sort_keys=True, default=str).encode()).hexdigest()


def in_l2_sample(name: str, chosen: set) -> bool:
    return name in chosen


def l2_sample(names: List[str], size: int, seed: str = SEED) -> set:
    ranked = sorted(names, key=lambda n: hashlib.sha256((seed + "|l2|" + n).encode()).hexdigest())
    return set(ranked[:size])


def check_session(spec: dict, do_l2: bool, seed: str = SEED, limits: Optional[Tuple[int, int]] = None) -> dict:
    lim = {} if limits is None else {"max_nodes": limits[0], "max_edges": limits[1]}
    max_nodes, max_edges = limits if limits is not None else (live.MAX_NODES, live.MAX_EDGES)
    row = {"name": spec["name"], "ok": True}
    try:
        sess = adapters.load_session(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        events = events_of(sess)
        off_nodes, off_edges = offline_map(sess)
        timings: List[float] = []
        m = live.LiveMap(spec["name"], sess.format, **lim)
        feed(m, events, timings)
        snap = m.snapshot()
        row["events"] = len(events)
        row["timings_us"] = [int(t * 1e6) for t in timings]
        row["nodes"], row["edges"] = len(snap["nodes"]), len(snap["edges"])
        row["offline_nodes"], row["offline_edges"] = len(off_nodes), len(off_edges)
        row["incomplete"], row["frozen"] = snap["incomplete"], snap["frozen"]
        row["over_limit"] = len(snap["nodes"]) > max_nodes or len(snap["edges"]) > max_edges
        row["l1"] = difference(snap["nodes"], snap["edges"], off_nodes, off_edges)
        # A2 (additions): the feed alone, stored as text and read back, rebuilds the map; arrival order
        recs = json.loads(json.dumps(list(m.feed)))
        row["feed_records"], row["feed_dropped"] = len(recs), m.feed_dropped
        row["feed_ordered"] = all(b["n"] == a["n"] + 1 and b["event"] >= a["event"] for a, b in zip(recs, recs[1:]))
        rb = live.LiveMap.from_feed(recs, spec["name"], sess.format, **lim).snapshot()
        row["a2"] = difference(rb["nodes"], rb["edges"], snap["nodes"], snap["edges"])
        if row["a2"] is None and rb["incomplete"] != snap["incomplete"]:
            row["a2"] = "incomplete flag differs"
        # A6 (additions): each call's side on the map against Kavach's reading, worked out here again
        by_seq, per = {}, Counter()
        for ev in events:
            if ev[0] == "action":
                by_seq[(ev[1], per[ev[1]])] = ev[3]
                per[ev[1]] += 1
        same, sides = 0, Counter()
        calls = [r for r in recs if r["kind"] == "call"]
        for r in calls:
            want = kavach_side(by_seq[(r["agent"], r["seq"])])
            same += r["workspace"] == want
            sides[r["workspace"]] += 1
        row["a6_calls"], row["a6_same"], row["a6_sides"] = len(calls), same, dict(sides)
        if snap["incomplete"]:
            m2 = live.LiveMap(spec["name"], sess.format, **lim)
            feed(m2, events)
            s2 = m2.snapshot()
            row["capped_repeats"] = _digest(snap["nodes"], snap["edges"]) == _digest(s2["nodes"], s2["edges"]) \
                and s2["incomplete"]
        if do_l2:
            rng = random.Random(seed + "|cuts|" + spec["name"])
            n = len(events)
            cuts = sorted(rng.sample(range(1, n), min(CUTS, n - 1))) if n > 1 else []
            row["l2_cuts"] = len(cuts)
            causes = []
            for k in cuts:
                mk = live.LiveMap(spec["name"], sess.format, **lim)
                feed(mk, events[:k])
                sk = mk.snapshot()
                pn, pe = offline_map(session_from_events(events[:k], sess.format, spec["name"]))
                d = difference(sk["nodes"], sk["edges"], pn, pe)
                if d is not None and sk["incomplete"]:
                    d = "size limit reached"
                causes.append(d)
            row["l2_causes"] = causes
    except Exception as exc:
        row.update(ok=False, error=type(exc).__name__)
    return row


def kavach_side(call: dict) -> str:
    """Kavach's workspace side for a recorded call, written out here apart from the live Mapper's own
    helper: the normaliser, then the action-kind reading (as `Coordinator.evaluate` does)."""
    from kavach import actionkind, normalize
    tool = str(call.get("raw_name") or call.get("name") or "")
    args = call.get("raw_input") if isinstance(call.get("raw_input"), dict) else call.get("input")
    args = args if isinstance(args, dict) else {}
    cwd = call.get("cwd") if isinstance(call.get("cwd"), str) else None
    try:
        n = normalize.normalize(tool, args)
        if n.changed:
            tool, args = n.tool_name, n.arguments
        return actionkind.classify(tool, args, cwd).workspace
    except Exception:
        return "unknown"


def _job(args):
    return check_session(*args)


def aggregate(rows: List[dict], limits: Optional[Tuple[int, int]] = None) -> dict:
    max_nodes, max_edges = limits if limits is not None else (live.MAX_NODES, live.MAX_EDGES)
    ok = [r for r in rows if r["ok"]]
    times = sorted(t for r in ok for t in r["timings_us"])

    def q(f):
        return times[min(len(times) - 1, int(f * len(times)))] / 1000.0 if times else None

    l1_same = sum(1 for r in ok if r["l1"] is None)
    l1_causes = Counter(("size limit reached" if r["incomplete"] else r["l1"]) for r in ok if r["l1"] is not None)
    l2_rows = [r for r in ok if "l2_causes" in r]
    l2_cuts = sum(len(r["l2_causes"]) for r in l2_rows)
    l2_causes = Counter(c for r in l2_rows for c in r["l2_causes"] if c is not None)
    capped = [r for r in ok if r["incomplete"]]
    return {
        "sessions": len(rows), "sessions_ok": len(ok), "crashes": len(rows) - len(ok),
        "events": sum(r["events"] for r in ok),
        "l1_same": l1_same, "l1_pct": round(100.0 * l1_same / len(ok), 3) if ok else None,
        "l1_differences_by_cause": dict(sorted(l1_causes.items())),
        "l2_sessions": len(l2_rows), "l2_cut_points": l2_cuts,
        "l2_cut_points_same": l2_cuts - sum(l2_causes.values()),
        "l2_differences_by_cause": dict(sorted(l2_causes.items())),
        "l3_events_timed": len(times), "l3_median_ms": q(0.5), "l3_p95_ms": q(0.95), "l3_p99_ms": q(0.99),
        "l3_max_ms": times[-1] / 1000.0 if times else None,
        "l4_limit": {"nodes": max_nodes, "edges": max_edges},
        "l4_sessions_at_limit": len(capped),
        "l4_capped_marked_incomplete": sum(1 for r in capped if r["incomplete"]),
        "l4_capped_repeat": sum(1 for r in capped if r.get("capped_repeats")),
        "l4_over_limit": sum(1 for r in ok if r["over_limit"]),
        "l4_largest_live_nodes": max((r["nodes"] for r in ok), default=0),
        "l4_largest_live_edges": max((r["edges"] for r in ok), default=0),
        "l4_largest_offline_nodes": max((r["offline_nodes"] for r in ok), default=0),
        "l4_largest_offline_edges": max((r["offline_edges"] for r in ok), default=0),
        # additions
        "a2_rebuilt_same": sum(1 for r in ok if r.get("a2") is None and "a2" in r),
        "a2_differences_by_cause": dict(sorted(Counter(r["a2"] for r in ok if r.get("a2")).items())),
        "a2_feed_ordered": sum(1 for r in ok if r.get("feed_ordered")),
        "a2_feed_records": sum(r.get("feed_records", 0) for r in ok),
        "a2_sessions_with_dropped_records": sum(1 for r in ok if r.get("feed_dropped")),
        "a6_calls": sum(r.get("a6_calls", 0) for r in ok),
        "a6_same": sum(r.get("a6_same", 0) for r in ok),
        "a6_sides": dict(sorted(sum((Counter(r.get("a6_sides", {})) for r in ok), Counter()).items())),
    }


def run(specs: List[dict], out_dir: str, jobs: int = 1, l2_size: int = 500, seed: str = SEED,
        limits: Optional[Tuple[int, int]] = None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    chosen = l2_sample([s["name"] for s in specs], l2_size, seed)
    work = [(s, s["name"] in chosen, seed, limits) for s in specs]
    rows = []
    if jobs > 1:
        import multiprocessing as mp
        with mp.get_context("spawn").Pool(jobs) as pool:
            for i, row in enumerate(pool.imap(_job, work, chunksize=4)):
                rows.append(row)
                if (i + 1) % 500 == 0:
                    print(f"  {i + 1}/{len(specs)}", file=sys.stderr, flush=True)
    else:
        rows = [check_session(*w) for w in work]
    agg = aggregate(rows, limits)
    with open(os.path.join(out_dir, "live_report.json"), "w", encoding="utf-8") as fh:
        json.dump({"seed": seed, "all": agg}, fh, indent=1, sort_keys=True)
    with open(os.path.join(out_dir, "live_rows_PRIVATE.jsonl"), "w", encoding="utf-8") as fh:
        for r in rows:
            r = {k: v for k, v in r.items() if k != "timings_us"}
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return agg


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--l2-sample", type=int, default=500)
    ap.add_argument("--seed", default=SEED)
    ap.add_argument("--max-nodes", type=int, help="a lower size limit, for a stress check of the cap only")
    ap.add_argument("--max-edges", type=int)
    a = ap.parse_args(argv)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    limits = None
    if a.max_nodes or a.max_edges:
        limits = (a.max_nodes or live.MAX_NODES, a.max_edges or live.MAX_EDGES)
    print(json.dumps(run(specs, a.out, a.jobs, a.l2_sample, a.seed, limits), indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
