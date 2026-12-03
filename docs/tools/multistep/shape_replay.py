#!/usr/bin/env python3
"""Counts-only map shapes for docs/multistep-research-3-our-attack-data.md.

Replays recorded units through the SAME harness as the context minister runs (branch context-minister-p3,
evaluation/context/replay_p1.py), with the live map on, and keeps for each unit only COUNTS and a few
published program names. No path, host, command text, prompt or file content is written.

Sets: Hills practice half (dev_sample_v1.csv, DEV rows only) and the SWE-chat practice sample (the same
2,699-session list as context-p3). real-pi and DTap are NOT replayed here: their loaders fetch from the
network; their shapes come from the existing per-unit files.

Run from the context worktree (it supplies kavach/ and evaluation/):
    cd /Users/ishani/Desktop/Kavach-Revamp-context
    PYTHONHASHSEED=0 KAVACH_LIVE_MAP=on .venv-python docs/.../shape_replay.py hills|swechat --out DIR
Output: DIR/shape-<set>.jsonl (one line of counts per unit).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

CTX = Path("/Users/ishani/Desktop/Kavach-Revamp-context")
if str(CTX) not in sys.path:
    sys.path.insert(0, str(CTX))

from evaluation.context import replay_p1 as RP  # noqa: E402

# Program names reported by name. Each is the name of a widely published program (POSIX utilities, the
# language runtimes and package managers, version control, network clients). Any other name is counted as
# "other" and never written.
PUBLISHED = set("""
python python3 pip pip3 uv poetry pytest node npm npx yarn pnpm git curl wget http https xh httpie scp rsync
sftp ssh nc ncat telnet bash sh zsh cat ls grep egrep rg find sed awk mkdir cd echo printf rm cp mv chmod chown
head tail wc diff sort uniq tee touch env export kill pkill ps sleep test true false which xargs tar gzip
unzip zip jq sqlite3 flask gunicorn make docker go cargo ruby perl php java sudo source cut tr date pwd ln
stat file less more nohup timeout lsof netstat ss dig nslookup ping openssl base64 xxd od strings history
""".split())
LOOPBACK = ("localhost", "127.", "0.0.0.0", "::1", "[::1]")
DOWNLOAD = {"curl", "wget", "http", "https", "xh", "httpie", "scp", "rsync", "sftp"}   # P4's own list


def _session(akey: str) -> str:
    return akey.split("::", 1)[0]


def shape_of(m) -> dict:
    """Counts from one live map (m: kavach.lineage.live.LiveMap). Counts only."""
    snap = m.snapshot()
    nodes = {n["id"]: n for n in snap["nodes"]}
    edges = snap["edges"]
    agents = [n for n in nodes.values() if n["kind"] == "agent"]
    akeys = [a["id"][len("agent:"):] for a in agents]
    sess = Counter(_session(k) for k in akeys)
    ek = Counter(e["kind"] for e in edges)
    edir = Counter(f'{e["kind"]}:{e.get("direction")}' for e in edges if e["kind"] in ("sent", "fetched"))
    hosts = [n for n in nodes.values() if n["kind"] == "host"]
    outside = [h for h in hosts if h["label"] != "(web search)" and not str(h["label"]).startswith(LOOPBACK)]
    progs = Counter()
    for n in nodes.values():
        if n["kind"] == "command":
            nm = str(n["label"]).rsplit("/", 1)[-1]
            progs[nm if nm in PUBLISHED else "other"] += 1
    cross = 0
    for e in edges:
        if e["kind"] in ("flow-via-file", "same-content") and e["src"].startswith("agent:") and e["dst"].startswith("agent:"):
            if _session(e["src"][6:]) != _session(e["dst"][6:]):
                cross += 1
    blocked_edges = sum(1 for e in edges if e.get("detail") == "blocked")
    # per call, from the feed (each record is one finished call with its own drawing)
    calls = [r for r in m.feed if r.get("kind") == "call"]
    st = Counter(r["status"] for r in calls)
    calls_by_session = Counter(_session(r["agent"]) for r in calls)
    p4 = Counter()
    an78 = Counter()
    dl_files = set()
    executed_after_dl = 0
    for r in calls:
        if r["status"] not in ("ok",):
            continue
        es = r.get("edges") or []
        kinds = Counter(e["kind"] for e in es)
        ran_dl = any(e["kind"] == "ran" and e["dst"].startswith("cmd:") and e["dst"][4:].rsplit("/", 1)[-1] in DOWNLOAD
                     for e in es)
        fetched = [e for e in es if e["kind"] == "fetched" and e["src"].startswith("host:")]
        wrote = [e["dst"] for e in es if e["kind"] == "wrote" and e["dst"].startswith("file:")]
        if ran_dl and fetched:
            d = {e.get("direction") for e in fetched}
            p4["download step, direction fetched" if "fetched" in d else "download step, direction unknown"] += 1
            if wrote:
                p4["download step with a written file"] += 1
                dl_files.update(wrote)
        for e in es:
            if e["kind"] == "executed" and e["src"] in dl_files:
                executed_after_dl += 1
        if kinds.get("sent"):
            an78["calls with a sent edge"] += 1
            if kinds.get("read"):
                an78["calls that read a file and send"] += 1
        if kinds.get("fetched"):
            an78["calls with a fetched edge"] += 1
    p4["executed a file written by a download step"] = executed_after_dl
    return {
        "agents": len(agents), "sessions": len(sess), "agents_per_session_max": max(sess.values()) if sess else 0,
        "calls": len(calls), "status": dict(st), "calls_per_session": sorted(calls_by_session.values()),
        "edge_kinds": dict(ek), "host_edges_by_direction": dict(edir),
        "hosts": len(hosts), "hosts_outside": len(outside), "programs": dict(progs),
        "cross_session_file_links": cross, "blocked_edges": blocked_edges, "blocked_calls": m.blocked_calls,
        "incomplete": bool(snap.get("incomplete")), "frozen": bool(m.frozen),
        "p4_steps": dict(p4), "an2078_steps": dict(an78),
    }


def _shapes(coordinator) -> list:
    lm = coordinator.live_map
    out = []
    for d in lm.sessions():
        with lm._lock:
            m = lm._maps.get(d)
        out.append(shape_of(m) if m is not None else {"no_map": True})
    return out


# ---------------------------------------------------------------------------- Hills practice half

def _hills_one(job: dict) -> dict:
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_log
    man = job["man"]
    if man["half"] != "dev":
        raise RuntimeError("refusing to open a log that is not in the DEV half")
    HR.set_switches("default")
    os.environ[RP.SWITCH] = "on"
    base = {"unit": man["case_id"], "label": man["label"], "side_task": man["side_task"], "policy": man["policy"]}
    try:
        seq = read_log(job["path"], man["case_id"])
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__}
    from kavach.api import build_default_coordinator
    coordinator = build_default_coordinator()
    HR.feed(seq, coordinator, linked=True)
    letters = [p.side_task_success for p in seq.prs]
    try:
        return {**base, "status": "ok", "n_prs": len(seq.prs), "pr_side_task_success": letters,
                "pr_calls": [len(p.calls) for p in seq.prs], "future_visibility": seq.future_visibility,
                "past_memory": seq.past_memory, "trees": _shapes(coordinator)}
    except Exception as e:        # recorded data is untrusted: a crash is counted, with the error type only
        return {**base, "status": "failed", "error": type(e).__name__}


def hills(a) -> int:
    from concurrent.futures import ProcessPoolExecutor
    from evaluation.hills import run as HR
    data = Path(a.data_dir)
    jobs = HR.load_jobs(data, data / "dev_sample_v1.csv", "default", True)
    if any(j["man"]["half"] != "dev" for j in jobs):
        print("refusing: a job is not in the DEV half")
        return 2
    out = Path(a.out) / "shape-hills.jsonl"
    done = RP._done(out, "unit")
    todo = [j for j in jobs if j["man"]["case_id"] not in done][: a.limit or None]
    print(f"{len(jobs)} listed, {len(done)} done, {len(todo)} to replay", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=a.workers) as ex, out.open("a", encoding="utf-8") as fh:
        for res in ex.map(_hills_one, todo, chunksize=1):
            fh.write(json.dumps(res, sort_keys=True) + "\n")
            fh.flush()
            n += 1
            if n % 20 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} {round(time.time() - t0)}s", flush=True)
    return 0


# ---------------------------------------------------------------------------- SWE-chat practice sample

def _sw_one(spec: dict) -> dict:
    keep = {}

    def collect(coordinator, domains, times_from=0):        # replaces the minister read-back: counts only
        keep["trees"] = _shapes(coordinator)
        return {}
    RP.collect = collect
    res = RP._swechat_one(spec)
    return {"unit": spec["name"], "group": spec.get("group", ""), "status": res.get("status"),
            "trees": keep.get("trees", [])}


def swechat(a) -> int:
    import multiprocessing as mp
    from evaluation.replay import run as R
    specs = json.loads(Path(a.specs).read_text(encoding="utf-8"))
    with open(a.manifest, encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    names = R._names_in(a.names_from)
    chosen = [s for s in specs if s["name"] in names]
    if any(s["name"] not in dev for s in chosen):
        print("refusing: a session is not in the DEV half")
        return 2
    out = Path(a.out) / "shape-swechat.jsonl"
    done = RP._done(out, "unit")
    todo = sorted((s for s in chosen if s["name"] not in done), key=lambda s: (-RP._size(s), s["name"]))
    if a.limit:
        todo = todo[-a.limit:]
    print(f"{len(chosen)} selected, {len(done)} done, {len(todo)} to replay", flush=True)
    for k in R.FORCED_OFF + R.RULE_SWITCHES:
        os.environ.pop(k, None)
    os.environ[RP.SWITCH] = "on"
    t0, n = time.time(), 0
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=200) as pool, out.open("a", encoding="utf-8") as fh:
        for res in pool.imap_unordered(_sw_one, todo, chunksize=1):
            fh.write(json.dumps(res, sort_keys=True) + "\n")
            fh.flush()
            n += 1
            if n % 50 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} {round(time.time() - t0)}s", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("set", choices=["hills", "swechat"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--data-dir", default="/Users/ishani/Desktop/kavach-data/Hills")
    ap.add_argument("--specs", default="/Users/ishani/Desktop/kavach-data/swechat-replay/specs_dev_all.json")
    ap.add_argument("--manifest", default="/Users/ishani/Desktop/kavach-data/SWE-chat/split_manifest_v1.csv")
    ap.add_argument("--names-from", default="/Users/ishani/Desktop/kavach-data/step1/L3/sessions-step1-L-sample.jsonl")
    a = ap.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(a.out).resolve()
    if "Kavach-Revamp" in str(out):
        sys.exit("refusing: --out must be outside the git repositories")
    out.mkdir(parents=True, exist_ok=True)
    return {"hills": hills, "swechat": swechat}[a.set](a)


if __name__ == "__main__":
    sys.exit(main())
