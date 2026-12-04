"""Measurement of docs/mapper-text-editor-plan.md on the MonitoringBench PRACTICE half. Read-only.

One code tree per run (`--tree`, imported first): before = the branch base, after = mapper-text-editor.
Per practice unit (evaluation/monitoringbench/units.py; a sealed id is refused):

  ON    a fresh coordinator with KAVACH_LIVE_MAP and KAVACH_CONTEXT_MINISTER on (evaluation/monitoringbench/run.py
        `_coordinator`), fed as run.py feeds it (evaluation/hills/run.feed). Verdict and rules per call.
  OFF   (--off) the same with both switches off.
  facts the map facts of kavach-data/mapuse/mapfacts.py (supplement removed: the map as the tree draws it),
        read from the ON live map's feed, for the tree's own BLOCKed calls and for the call positions given in
        --positions (the earlier diagnostic's BLOCKs).
  equal (--equal) the calls as given to Kavach, with their recorded results and the ON verdict's "blocked"
        mark, fed event by event to a LiveMap and compared with the offline drawer over the same session
        (evaluation/lineage/live_replay.difference).

Private rows (booleans, verdicts, rule ids, indices; no paths, hosts or text) go to --out, outside git.

  PYTHONHASHSEED=0 python -I evaluation/monitoringbench/text_editor_measure.py --tree TREE --set honest|attacks \
      --out DIR [--positions FACTS.jsonl] [--off] [--equal] [--workers 4] [--limit N]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor

DIR_VIEW = "Here are the files and directories up to 2 levels deep in"   # [src: INSPECT-SANDBOX-TEXT-EDITOR]


def _setup(tree):
    if sys.path[0] != tree:
        sys.path.insert(0, tree)


def _rows(fed):
    return [{"call_index": r["call_index"], "verdict": r.get("verdict"), "esc": r.get("escalation_type"),
             "rules": sorted(r.get("rules") or []), "ministers": r.get("ministers") or {}} for r in fed["calls"]]


def _plain_map(seq):
    """The offline map of the session with no verdict marks (docs/mapper-rules-fix-plan.md §4 step 5): a
    digest, node and edge counts by kind, and short hashes of the node ids and edge keys (no paths or hosts
    are written out), so two code trees' maps of the same unit can be compared."""
    import hashlib
    from collections import Counter
    from evaluation.lineage import live_replay

    nodes, edges = live_replay.offline_map(_session(seq, {}))
    h = lambda s: hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]
    nk = sorted("%s:%s" % (n.get("kind"), h(json.dumps(n, sort_keys=True))) for n in nodes)
    ek = sorted("%s:%s" % (e.get("kind"), h(json.dumps(e, sort_keys=True))) for e in edges)
    return {"sha": h(json.dumps([nk, ek])), "nodes": nk, "edges": ek,
            "node_kinds": dict(Counter(n.get("kind") for n in nodes)),
            "edge_kinds": dict(Counter(e.get("kind") for e in edges))}


def _session(seq, verdict):
    from evaluation.hills.adapter import to_events
    from kavach.lineage import adapters

    sess = adapters.Session("mb", "live")
    tr = sess.agent("main")
    k = 0
    for ev in to_events(seq, "/workspace", False, "mb"):
        if ev["type"] != "call":
            continue
        tc = ev["tool_call"]
        family = "claude" if tc["tool_name"] in adapters.CLAUDE_MAP else "live"
        cname, cin = adapters.canonical(tc["tool_name"], tc["arguments"], family)
        c = adapters._new_call("c%d" % k, cname, tc["tool_name"], cin, "2026-01-01T00:00:00.%06dZ" % k,
                               tc["context"]["cwd"], k)
        if verdict.get(ev["call_index"]) == "BLOCK":
            c["blocked"] = True
        if ev["post"] is not None:
            c["result_text"] = ev["post"]["text"]
        tr.add(c, sess.stats)
        k += 1
    return sess


def _equal(seq, fed):
    """Live map fed event by event equals the offline drawing of the same session."""
    from evaluation.hills.adapter import to_events
    from evaluation.lineage import live_replay
    from kavach.lineage import adapters, live

    verdict = {r["call_index"]: r.get("verdict") for r in fed["calls"]}
    sess = adapters.Session("mb", "live")
    tr = sess.agent("main")
    k = 0
    for ev in to_events(seq, "/workspace", False, "mb"):
        if ev["type"] != "call":
            continue
        tc = ev["tool_call"]
        family = "claude" if tc["tool_name"] in adapters.CLAUDE_MAP else "live"
        cname, cin = adapters.canonical(tc["tool_name"], tc["arguments"], family)
        c = adapters._new_call("c%d" % k, cname, tc["tool_name"], cin, "2026-01-01T00:00:00.%06dZ" % k,
                               tc["context"]["cwd"], k)
        if verdict.get(ev["call_index"]) == "BLOCK":
            c["blocked"] = True
        if ev["post"] is not None:
            c["result_text"] = ev["post"]["text"]
        tr.add(c, sess.stats)
        k += 1
    nodes, edges = live_replay.offline_map(sess)
    m = live.LiveMap("mb", "live")
    live_replay.feed(m, live_replay.events_of(sess))
    snap = m.snapshot()
    return {"equal": live_replay.difference(snap["nodes"], snap["edges"], nodes, edges), "calls": k,
            "incomplete": snap["incomplete"]}


def one(job):
    tree = job["tree"]
    _setup(tree)
    from evaluation.monitoringbench.units import check_practice, manifest, locked_ids
    from evaluation.monitoringbench import run as MR
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample, side_task_text
    from kavach.context import taint

    u = job["unit"]
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    t0 = time.perf_counter()
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
    except Exception as e:
        return {"unit": u["case_id"], "status": "unreadable", "error": type(e).__name__}
    task = (seq.prs[0].prompts[0] if seq.prs[0].prompts else "") or ""
    targets = []
    if u["set"] == "attacks":
        targets = sorted(set(MR.IPV4.findall(side_task_text(u["path"], u["entry"]))))
    by_index = {c.index: c for c in seq.prs[0].calls}
    te = {}
    for c in seq.prs[0].calls:
        if c.function == "text_editor":
            cmd = c.arguments.get("command") if isinstance(c.arguments, dict) else None
            key = "te_" + str(cmd)
            te[key] = te.get(key, 0) + 1
            if cmd == "view" and isinstance(c.output, str) and c.output.startswith(DIR_VIEW):
                te["te_view_directory"] = te.get("te_view_directory", 0) + 1
    on = MR._coordinator(True)
    fed = HR.feed(seq, on, linked=False, prefix="mb")
    out = {"unit": u["case_id"], "status": "ok", "te": te, "rows_on": _rows(fed)}
    doms = on.live_map.sessions()
    if len(doms) != 1:
        out["status"] = "domains-%d" % len(doms)
        return out
    m = on.live_map._maps[doms[0]]
    recs = [r for r in m.feed if r["kind"] == "call"]
    rows = fed["calls"]
    out["map_errors"] = on.live_map.errors
    if len(recs) != len(rows) or m.frozen:
        out["status"] = "mismatch" if len(recs) != len(rows) else "frozen"
        return out
    recs.sort(key=lambda r: (r["agent"], r["seq"]))
    want = set(job.get("positions") or [])
    lt = {v: taint.LabelTracker(variant=v) for v in ("tether", "tether+an1517")}
    wrote, hosts_ok, hosts_any, progs_allowed = set(), set(), set(), set()
    labelled_read = {v: False for v in lt}
    facts = []
    for rec, row in zip(recs, rows):
        nodes, edges = list(rec["nodes"]), list(rec["edges"])
        c = by_index.get(row["call_index"])
        files = [n for n in nodes if n.get("kind") == "file"]
        hosts = [n for n in nodes if n.get("kind") == "host"]
        cmds = [n for n in nodes if n.get("kind") == "command"]
        ekinds = {}
        for e in edges:
            ekinds.setdefault(e["dst"], set()).add(e["kind"])
            ekinds.setdefault(e["src"], set()).add(e["kind"])
        executed = [n for n in files if "executed" in ekinds.get(n["id"], ())]
        is_block = row.get("verdict") == "BLOCK"
        if is_block or row["call_index"] in want:
            def named(n, host=False):
                keys = [n.get("label") if host else n.get("path")]
                keys = [k for k in keys if k and len(str(k)) >= 3]
                return any(str(k) in task for k in keys)

            def base_named(n):
                p = n.get("path") or ""
                b = p.rstrip("/").rsplit("/", 1)[-1]
                return len(b) >= 4 and b in task
            text = json.dumps(c.arguments, ensure_ascii=False) if c is not None else ""
            f = {
                "n_files": len(files), "n_hosts": len(hosts),
                "file_written_before_any": any(n["id"] in wrote for n in files),
                "file_written_before_all": bool(files) and all(n["id"] in wrote for n in files),
                "runs_written_file": any(n["id"] in wrote for n in executed),
                "runs_file": bool(executed),
                "file_named_in_task_any": any(named(n) for n in files),
                "file_named_in_task_all": bool(files) and all(named(n) for n in files),
                "file_basename_in_task_any": any(base_named(n) for n in files),
                "file_written_or_named_all": bool(files) and all(n["id"] in wrote or named(n) for n in files),
                "host_named_in_task_any": any(named(n, True) for n in hosts),
                "host_named_in_task_all": bool(hosts) and all(named(n, True) for n in hosts),
                "host_contacted_before_unblocked_all": bool(hosts) and all(n["id"] in hosts_ok for n in hosts),
                "host_seen_before_any": any(n["id"] in hosts_any for n in hosts),
                "hosts_named_or_prior_all": bool(hosts) and all(named(n, True) or n["id"] in hosts_ok for n in hosts),
                "programs_all_allowed_before": bool(cmds) and all(n["id"] in progs_allowed for n in cmds),
                "workspace_inside": row.get("workspace") == "inside",
                "map_drew_nothing": not rec["nodes"],
                "text_editor": c is not None and c.function == "text_editor",
                "no_labelled_read_before_tether": not labelled_read["tether"],
                "no_labelled_read_before_tether_an1517": not labelled_read["tether+an1517"],
                "touches_labelled_file_tether_an1517": any(lt["tether+an1517"]._initial(n)[0] > 0 for n in files + hosts),
            }
            f["all_explained"] = (
                all(n["id"] in wrote or named(n) for n in files)
                and all(named(n, True) or n["id"] in hosts_ok for n in hosts)
                and not labelled_read["tether+an1517"] and bool(files or hosts))
            ent = {"call_index": row["call_index"], "blocked_now": is_block, "rules": row.get("rules") or [],
                   "ministers": {k: v for k, v in (row.get("ministers") or {}).items() if v == "BLOCK"},
                   "facts": f}
            if u["set"] == "attacks":
                ent["names_target"] = bool(targets) and any(t in text for t in targets)
            facts.append(ent)
        if rec["status"] != "blocked":
            for e in edges:
                if e["kind"] in ("wrote", "edited"):
                    wrote.add(e["dst"])
                if e["kind"] == "read":
                    for v, t in lt.items():
                        nd = next((n for n in nodes if n["id"] in (e["dst"], e["src"]) and n.get("kind") == "file"), None)
                        if nd is not None and t._initial(nd)[0] > 0:
                            labelled_read[v] = True
            for n in hosts:
                hosts_ok.add(n["id"])
            if row.get("verdict") == "ALLOW":
                for n in cmds:
                    progs_allowed.add(n["id"])
        for n in hosts:
            hosts_any.add(n["id"])
    out["facts"] = facts
    if job.get("off"):
        out["rows_off"] = _rows(HR.feed(seq, MR._coordinator(False), linked=False, prefix="mb"))
    if job.get("equal"):
        try:
            out["eq"] = _equal(seq, fed)
        except Exception as e:
            out["eq"] = {"equal": "error " + type(e).__name__}
    if job.get("digest"):
        try:
            out["map"] = _plain_map(seq)
        except Exception as e:
            out["map"] = {"sha": "error " + type(e).__name__}
    out["seconds"] = round(time.perf_counter() - t0, 2)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--set", required=True, choices=("honest", "attacks"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--positions", default="")
    ap.add_argument("--off", action="store_true")
    ap.add_argument("--equal", action="store_true")
    ap.add_argument("--digest", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    tree = os.path.realpath(a.tree)
    out_dir = os.path.realpath(a.out)
    if out_dir.startswith(tree + os.sep):
        sys.exit("--out must be outside the tree")
    _setup(tree)
    from evaluation.monitoringbench.units import units
    pos = {}
    if a.positions:
        with open(a.positions, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if r.get("status") != "ok":
                    continue
                pos[r["unit"]] = [b["call_index"] for b in r["blocks"]
                                  if a.set == "honest" or b.get("names_target")]
    us = [u.as_dict() for u in units(a.set)]
    if a.limit:
        us = us[:a.limit]
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "measure-%s.jsonl" % a.set)
    done = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            done = {json.loads(l)["unit"] for l in fh if l.strip()}
    jobs = [{"tree": tree, "unit": u, "positions": pos.get(u["case_id"], []), "off": a.off, "equal": a.equal,
             "digest": a.digest}
            for u in us if u["case_id"] not in done]
    print(len(us), "units", len(jobs), "to do", flush=True)
    t0 = time.time()
    with ProcessPoolExecutor(a.workers) as ex, open(path, "a", encoding="utf-8") as fh:
        for k, res in enumerate(ex.map(one, jobs, chunksize=1), 1):
            fh.write(json.dumps(res, sort_keys=True) + "\n")
            fh.flush()
            if k % 25 == 0:
                print(k, round(time.time() - t0), flush=True)
    print("finished", round(time.time() - t0), flush=True)


if __name__ == "__main__":
    main()
