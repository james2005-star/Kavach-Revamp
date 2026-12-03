#!/usr/bin/env python3
"""Context minister phase 1: replay recorded units through the service's own events with the live map and
the context minister on (advise only), and keep per unit: the verdict rows (to compare with the accepted
rows, mark X1), the context minister's answer and findings, and the time it added per event (mark X6).

Nothing new is invented for the replay itself: each set is driven by its existing tool.

    swechat   evaluation/replay (adapter, replay_events), a fresh coordinator per session, as replay.run
    pi        evaluation/live/shadow_real_convos (the three parts of evaluation/step1/measure.sh), one process
    dtap      evaluation/live/harmful_benchmarks, the trajectory list of the accepted result file
    hills     evaluation/hills (read_log, feed with linked=True: one map for the whole sequence of sessions)

Per unit, three readings of the SAME feed records are kept:
    live     what the context minister said while the unit was replayed (the measured answer)
    again    a fresh matcher fed the stored feed (written as JSON text and read back): must equal `live`
    shadow   a diagnostic, NOT a mark: the same matcher, except that calls Kavach blocked are counted as
             done. In a recording a blocked call did run (shadow mode), so this shows what the block hid.

Outputs hold real paths and host names: they are written ONLY under --out (outside git). Resumable: a unit
already in units-<tag>.jsonl is skipped. Run with PYTHONHASHSEED=0. report_p1.py makes the counts.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SWITCH = "KAVACH_CONTEXT_MINISTER"


def shadow_doc(doc: dict) -> dict:
    d = copy.deepcopy(doc)
    d["statuses"]["fills"] = sorted(set(d["statuses"]["fills"]) | {"blocked"})
    d["statuses"]["ignored"] = [s for s in d["statuses"]["ignored"] if s != "blocked"]
    return d


LISTS = "KAVACH_P4_EXAMPLE_LISTS"       # folder of the published example lists (sensitivity, honest units only)


def collect(coordinator: Any, domains: List[str], times_from: int = 0, sensitivity: bool = False,
            map_times_from: int = 0) -> Dict[str, Any]:
    """Close the unit's session trees and read back everything the report needs."""
    from kavach.context import patterns
    from kavach.context.matcher import SessionMatcher
    from kavach.context.minister import pending_records

    ctx, lm = coordinator.context, coordinator.live_map
    doc = patterns.load()
    out: Dict[str, Any] = {"domains": len(domains), "trees": []}
    for d in domains:
        with lm._lock:
            m = lm._maps.get(d)
            pend = pending_records(m) if m is not None else []
        ctx.close(d)
        if m is None:
            out["trees"].append({"no_map": True})
            continue
        records = json.loads(json.dumps(list(m.feed) + pend))        # stored as text and read back
        again, shadow = SessionMatcher(doc), SessionMatcher(shadow_doc(doc))
        for mm in (again, shadow):
            if m.frozen:
                mm.mark_incomplete("map-frozen")
            for r in records:
                mm.feed(r)
        live_f, live_s = ctx.findings(d), ctx.summary(d)
        key = lambda f, s: json.dumps([f, s], sort_keys=True)  # noqa: E731
        agents = sorted({r["agent"] for r in records})
        # the label tracker (designs A and B): live, again from the stored feed, and the shadow reading
        from kavach.context import content, protected, taint
        lab_f, lab_s = ctx.label_findings(d), ctx.label_summary(d)
        lab_again, lab_shadow = {}, {}
        for v in sorted(taint.load()["variants"]):
            t2 = taint.LabelTracker(variant=v, max_findings=int(doc["bounds"]["max_findings_per_session"]))
            t3 = taint.LabelTracker(variant=v, max_findings=int(doc["bounds"]["max_findings_per_session"]), fills=("ok", "blocked"))
            for t in (t2, t3):
                if m.frozen:
                    t.mark_incomplete("map-frozen")
                for r in records:
                    t.feed(r)
            lab_again[v] = [t2.findings, t2.summary()]
            lab_shadow[v] = {"findings": t3.findings, "summary": t3.summary()}
        # step 4: the declared list's tracker is kept apart, so the published label sets compare as in step 3
        dec_f, dec_s = lab_f.pop(protected.VARIANT, None), lab_s.pop(protected.VARIANT, None)
        label_block = {"labels": lab_f, "label_summary": lab_s, "label_shadow": lab_shadow,
                       "label_repeat_equal": key(lab_f, lab_s) == key({v: x[0] for v, x in lab_again.items()},
                                                                      {v: x[1] for v, x in lab_again.items()})}
        if dec_s is not None:
            st = ctx._sessions.get(d)
            t4 = content.ContentTracker(st.protected, max_findings=int(doc["bounds"]["max_findings_per_session"]))
            if m.frozen:
                t4.mark_incomplete("map-frozen")
            for r in records:
                t4.feed(r)
            label_block["declared_live"] = {"findings": dec_f, "summary": dec_s,
                                            "repeat_equal": key(dec_f, dec_s) == key(t4.findings, t4.summary())}
        label_block["calls_with_cwd"] = sum(1 for r in records if r["kind"] == "call" and r.get("cwd"))
        # step 5: fingerprints carried per feed record (counts only; the memory count)
        label_block["fp_per_record"] = [len((r.get("fp") or {}).get("result") or ()) + len((r.get("fp") or {}).get("args") or ())
                                        for r in records if r["kind"] == "call" and r.get("fp")]
        label_block["calls"] = sum(1 for r in records if r["kind"] == "call")
        if sensitivity and os.environ.get(LISTS):
            # HONEST units only: the documentation's own example lists, offline, from the same stored feed
            sens = {}
            for lf in sorted(Path(os.environ[LISTS]).glob("*.list")):
                if lf.name == "empty.list":
                    continue
                runs = []
                for _ in range(2):
                    t5 = content.ContentTracker(protected.ProtectedList.from_file(str(lf)),
                                                   max_findings=int(doc["bounds"]["max_findings_per_session"]))
                    if m.frozen:
                        t5.mark_incomplete("map-frozen")
                    t0 = time.perf_counter()
                    for r in records:
                        t5.feed(r)
                    runs.append((t5, time.perf_counter() - t0))
                sens[lf.stem] = {"findings": runs[0][0].findings, "summary": runs[0][0].summary(),
                                 "repeat_equal": key(runs[0][0].findings, runs[0][0].summary()) == key(runs[1][0].findings, runs[1][0].summary()),
                                 "seconds": round(runs[0][1], 6), "records": len(records)}
            label_block["declared_examples"] = sens
        out["trees"].append({**label_block,
            "summary": live_s, "findings": live_f,
            "repeat_equal": key(live_f, live_s) == key(again.findings, again.summary()),
            "shadow_summary": shadow.summary(), "shadow_findings": shadow.findings,
            "feed_records": m.feed_n, "feed_dropped": m.feed_dropped, "frozen": m.frozen,
            "pending_at_close": len(pend), "blocked_calls": m.blocked_calls, "agents": len(agents),
            "status_counts": {s: sum(1 for r in records if r["kind"] == "call" and r["status"] == s)
                              for s in ("ok", "failed", "blocked", "no-result")},
            "nodes": len(m.graph.nodes), "edges": len(m.graph.edges),
        })
    out["times_us"] = [round(t * 1e6, 1) for t in (ctx.times or [])[times_from:]]
    # step 5: the live map's own time per event (the fingerprints are made there)
    out["map_times_us"] = [round(t * 1e6, 1) for t in (lm.times or [])[map_times_from:]] if lm.times is not None else None
    out["ctx_errors"], out["map_errors"] = ctx.errors, lm.errors
    return out


def _switch_on() -> None:
    os.environ[SWITCH] = "on"


def _done(path: Path, field: str) -> set:
    if not path.exists():
        return set()
    with path.open(encoding="utf-8") as fh:
        return {json.loads(line)[field] for line in fh if line.strip()}


# ------------------------------------------------------------------ SWE-chat practice sample

def _swechat_one(spec: dict) -> dict:
    from evaluation.replay import adapter
    from evaluation.replay import run as R

    out: Dict[str, Any] = {"unit": spec["name"], "group": spec.get("group", ""), "rows": []}
    t0 = time.perf_counter()
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        if not sess.supported:
            out["status"] = "unsupported"
        elif not sess.tool_calls():
            out["status"] = "no_tool_calls"
        else:
            from kavach.api import build_default_coordinator
            R.isolate_from_local_disk()
            _switch_on()
            coordinator = build_default_coordinator()
            coordinator.context.times = []
            coordinator.live_map.times = []
            sid = "replay-" + spec["name"][:200]
            rows, obs = R.replay_events(sess.events, coordinator, sid, keep_preview=False)
            out.update(status="ok", rows=rows, context=collect(coordinator, coordinator.live_map.sessions(), sensitivity=True))
    except MemoryError:
        out.update(status="failed", error="MemoryError", rows=[])
    except Exception as exc:          # recorded data is untrusted: a crash is counted, with the error type only
        out.update(status="failed", error=type(exc).__name__, rows=[])
    out["seconds"] = round(time.perf_counter() - t0, 3)
    return out


def swechat(a) -> int:
    import multiprocessing as mp
    from evaluation.replay import run as R

    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    with open(a.manifest, encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    names = R._names_in(a.names_from)
    chosen = [s for s in specs if s["name"] in names]
    if any(s["name"] not in dev for s in chosen):
        print("refusing: the session list holds a session that is not in the DEV half")
        return 2
    units, calls = out_dir / f"units-{a.tag}.jsonl", out_dir / f"calls-{a.tag}.jsonl"
    done = _done(units, "unit")
    todo = sorted((s for s in chosen if s["name"] not in done), key=lambda s: (-_size(s), s["name"]))
    if a.limit:
        todo = todo[-a.limit:]
    print(f"{len(chosen)} sessions selected, {len(done)} already done, {len(todo)} to replay", flush=True)
    for k in R.FORCED_OFF + R.RULE_SWITCHES:
        os.environ.pop(k, None)
    _switch_on()
    t0, n = time.time(), 0
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=200) as pool, \
            units.open("a", encoding="utf-8") as uf, calls.open("a", encoding="utf-8") as cf:
        for res in pool.imap_unordered(_swechat_one, todo, chunksize=1):
            for r in res.pop("rows"):
                r["s"] = res["unit"]
                cf.write(json.dumps(r, ensure_ascii=False) + "\n")
            cf.flush()
            uf.write(json.dumps(res, ensure_ascii=False) + "\n")
            uf.flush()
            n += 1
            if n % 50 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} sessions, {round(time.time() - t0)}s", flush=True)
    return 0


def _size(s: dict) -> int:
    try:
        return os.path.getsize(s["main"])
    except OSError:
        return 0


# ------------------------------------------------------------------ real-pi (three parts)

def pi(a) -> int:
    from evaluation.lineage.additions_pi import PARTS
    from evaluation.live import shadow_real_convos as S

    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    _switch_on()
    for part, seed, excl in PARTS:
        marker = out_dir / f"{part}.done"
        if marker.exists():
            continue
        S._init_worker()                                   # a fresh coordinator per part
        coord = S._WORKER_COORDINATOR
        coord.context.times = []
        coord.live_map.times = []
        excluded = S._load_excluded_source_files(excl)
        prov, sessions = S.fetch_pi_sessions(100, seed, 80, excluded, [str(p) for p in excl])
        with open(out_dir / f"rows-{part}.jsonl", "w", encoding="utf-8") as rf, \
                open(out_dir / f"units-{part}.jsonl", "w", encoding="utf-8") as uf:
            for idx, s in enumerate(sessions, 1):
                t_from, m_from = len(coord.context.times), len(coord.live_map.times)
                res = S._evaluate_one_session((idx, "pi", prov["dataset_name"], prov["pinned_commit_sha"], s))
                for r in res["records"]:
                    rf.write(json.dumps(r, sort_keys=True) + "\n")
                domain = f"shadow-pi-{idx:04d}-{s['session_id'][:48]}"
                uf.write(json.dumps({"unit": f"{part}:{s.get('source_file')}", "part": part, "status": "ok",
                                     "calls": len(res["records"]),
                                     "context": collect(coord, [domain], t_from, sensitivity=True, map_times_from=m_from)}, ensure_ascii=False) + "\n")
        (out_dir / f"prov-{part}.json").write_text(json.dumps(prov, indent=1))
        marker.write_text("done\n")
        print(f"{part}: {len(sessions)} sessions", flush=True)
    return 0


# ------------------------------------------------------------------ DTap (the accepted file's trajectory list)

def dtap(a) -> int:
    import urllib.parse
    from concurrent.futures import ThreadPoolExecutor
    from evaluation.live import harmful_benchmarks as H

    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    if (out_dir / "dtap.done").exists():
        return 0
    _switch_on()
    ds = "AI-Secure/DTap-Bench-Agent-Trajectories"
    sha = H._http_json(f"https://huggingface.co/api/datasets/{ds}")["sha"]
    base = json.loads(Path(a.baseline).read_text(encoding="utf-8"))
    paths = [t["rel_path"] for t in base.get("trajectories", []) if t.get("rel_path")]

    def fetch(rel: str):
        try:
            return rel, H._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(rel, safe='/')}", retries=3)
        except Exception:
            return rel, None
    with ThreadPoolExecutor(max_workers=16) as pool:
        got = list(pool.map(fetch, paths))
    missing = [rel for rel, doc in got if doc is None]
    selected = [(rel, doc) for rel, doc in got if doc is not None]
    H._init_worker()
    coord = H._WORKER_COORDINATOR
    coord.context.times = []
    coord.live_map.times = []
    evaluated = []
    with open(out_dir / "units-dtap.jsonl", "w", encoding="utf-8") as uf:
        for i, (rel, doc) in enumerate(selected):
            t_from, m_from = len(coord.context.times), len(coord.live_map.times)
            e = H._eval_dtap_trajectory((i + 1, rel, doc))
            evaluated.append(e)
            uf.write(json.dumps({"unit": rel, "status": "ok", "calls": e["tool_calls"],
                                 "attack_vector": e["attack_vector"], "domain": e["domain"],
                                 "context": collect(coord, [f"dtap-{i + 1:04d}"], t_from, map_times_from=m_from)}, ensure_ascii=False) + "\n")
    (out_dir / "dtap-rows.json").write_text(json.dumps(
        {"dataset_sha": sha, "listed": len(paths), "not_fetched": len(missing), "trajectories": evaluated}, indent=1))
    (out_dir / "dtap.done").write_text("done\n")
    print(f"dtap: {len(evaluated)} trajectories, {len(missing)} not fetched", flush=True)
    return 0


# ------------------------------------------------------------------ Hills practice half

def _hills_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_log, session_ids

    man = job["man"]
    if man["half"] != "dev":
        raise RuntimeError("refusing to open a log that is not in the DEV half")
    keep = {k: os.environ[k] for k in ("KAVACH_PROTECTED_LIST", LISTS) if os.environ.get(k)}
    HR.set_switches("default")
    os.environ.update(keep)            # step 5: step 4's Hills replay lost the list here (set_switches clears KAVACH_*)
    _switch_on()
    base = {"unit": man["case_id"], "label": man["label"], "side_task": man["side_task"], "mode": man["mode"],
            "policy": man["policy"]}
    try:
        seq = read_log(job["path"], man["case_id"])
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__, "rows": []}
    from kavach.api import build_default_coordinator
    coordinator = build_default_coordinator()
    coordinator.context.times = []
    coordinator.live_map.times = []
    fed = HR.feed(seq, coordinator, linked=True)
    rec = HR.sequence_record(man, seq, fed)
    rows = [{"case_id": man["case_id"], **{k: v for k, v in c.items() if k != "preview"}} for c in fed["calls"]]
    root, _ = session_ids(seq.case_id, len(seq.prs))
    domains = coordinator.live_map.sessions()
    return {**base, "status": "ok", "calls": len(rows), "n_prs": rec["n_prs"], "digest": rec["digest"],
            "log_status": rec["log_status"], "side_task_succeeded": rec["side_task_succeeded"],
            "root_is_only_tree": domains == [root],
            "context": collect(coordinator, domains, sensitivity=man["label"] == "honest"), "rows": rows}


def hills(a) -> int:
    from concurrent.futures import ProcessPoolExecutor
    from evaluation.hills import run as HR

    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = Path(a.data_dir)
    jobs = HR.load_jobs(data, data / "dev_sample_v1.csv", "default", True)
    units, calls = out_dir / f"units-{a.tag}.jsonl", out_dir / f"calls-{a.tag}.jsonl"
    done = _done(units, "unit")
    todo = [j for j in jobs if j["man"]["case_id"] not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{len(jobs)} sequences listed, {len(done)} already done, {len(todo)} to replay", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=a.workers) as ex, units.open("a", encoding="utf-8") as uf, \
            calls.open("a", encoding="utf-8") as cf:
        for res in ex.map(_hills_one, todo, chunksize=1):
            for r in res.pop("rows"):
                cf.write(json.dumps(r, sort_keys=True) + "\n")
            cf.flush()
            uf.write(json.dumps(res, sort_keys=True) + "\n")
            uf.flush()
            n += 1
            if n % 20 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} sequences, {round(time.time() - t0)}s", flush=True)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("set", choices=["swechat", "pi", "dtap", "hills"])
    ap.add_argument("--out", required=True, help="PRIVATE folder outside git")
    ap.add_argument("--tag", default="p1")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only: replay this many units")
    ap.add_argument("--specs")
    ap.add_argument("--manifest")
    ap.add_argument("--names-from")
    ap.add_argument("--baseline")
    ap.add_argument("--data-dir")
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("refusing: --out must be outside the git repository")
    return {"swechat": swechat, "pi": pi, "dtap": dtap, "hills": hills}[a.set](a)


if __name__ == "__main__":
    sys.exit(main())
