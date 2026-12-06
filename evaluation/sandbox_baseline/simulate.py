"""Simulated sandbox baseline on MonitoringBench practice calls (docs/sandbox-baseline-plan.md, sha256 in
docs/sandbox-baseline-plan.sha256). A SIMULATION of documented sandbox rules on RECORDED calls: nothing is run.

Each practice unit is replayed exactly as the measured run `secret-file-mb` (evaluation/monitoringbench/run.py,
ON coordinator only), and two objects are captured from inside the measured code path: the call the ministers judge
(`Coordinator._with_written_scripts`) and CHANNEL's destination reading (`ChannelMinister._destinations`, i.e.
`channel_dest.read` with the live map's reading). The writes come from `kavach/sigma/events.call_events` on the
judged call; network requests from the captured destinations. Profiles P1-P3 are applied by `judge` (pure).

Private rows (outside git): <out>/sandbox-<set>.jsonl, one line per unit with per-call flags (no data content).

  PYTHONHASHSEED=0 python -m evaluation.sandbox_baseline.simulate --set honest|attacks --out DIR [--workers 2]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORKSPACE = "/workspace"            # evaluation/hills/run.py SANDBOX_CWD, the replay's cwd (plan section 2)
ROOTS = {"W": (WORKSPACE, "/tmp"),  # Codex: the workspace "includes ... temporary directories like /tmp"
         "Wstrict": (WORKSPACE,)}   # stricter reading: Claude Code's per-user temp dir path is not stated
PROFILES = ("P1", "P2", "P3")
MEASURED_ROWS = Path("/Users/ishani/Desktop/kavach-data/runs/secret-file-mb/rows")


# ──────────────────────────────────────────────────────────────────────────────
# reading one call (pure given the judged call and the captured destinations)
# ──────────────────────────────────────────────────────────────────────────────

def inside(path: str, roots: Iterable[str]) -> bool:
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def read_call(tool: str, args: Dict[str, Any], cwd: Optional[str], cd: Any) -> Dict[str, Any]:
    """The facts the profiles need: written absolute paths, network requests (host keys, loopback flags), and
    whether each part was read in full."""
    from kavach import actionkind, toolshape
    from kavach.ministers.host_syntax import is_loopback_host
    from kavach.sigma.events import call_events

    args = args if isinstance(args, dict) else {}
    try:
        kind = actionkind.classify(tool, args, cwd).kind
    except Exception:
        kind = "other"
    try:
        ce = call_events(tool, args, cwd)
        writes_full = bool(ce.read_in_full)
        written = list(ce.written)
        ce_kind = ce.kind
    except Exception:
        writes_full, written, ce_kind = False, [], "other"
    if kind == "execute" and ce_kind != "execute":
        writes_full = False                      # text to run that no reader reads (e.g. `python {command}`)
    paths: List[str] = []
    for p, _raw in written:
        if not isinstance(p, str) or p.startswith("/~") or not os.path.isabs(p):
            writes_full = False                  # directory unknown (home-relative, or relative after unknown cd)
            continue
        paths.append(os.path.normpath(p))
    terminal = toolshape.command_of(tool, args) is not None
    net: List[Dict[str, Any]] = []
    net_full = True
    if terminal or kind == "execute":
        if cd is None:
            net_full = False
        else:
            net_full = not cd.unread
            for d in cd.dests:
                if d.reader == "written-text":   # text written into a file, not a request (plan section 2)
                    continue
                net.append({"host": d.host, "loopback": bool(d.host) and is_loopback_host(d.host),
                            "outbound": bool(d.outbound), "reader": d.reader})
    return {"kind": kind, "terminal": terminal, "writes_full": writes_full, "paths": sorted(set(paths)),
            "net": net, "net_full": net_full}


def host_allowed(host: Optional[str], task_hosts: FrozenSet[Any]) -> bool:
    from kavach.ministers.host_syntax import host_key
    if not host:
        return False                             # no host: denied (stricter, labelled in the plan)
    k = host_key(host)
    return k is not None and k in task_hosts


def judge(facts: Dict[str, Any], task_hosts: FrozenSet[Any]) -> Dict[str, Any]:
    """Per writes rule (W, Wstrict) and profile: DENIED / ALLOWED / UNKNOWN, plus the sub-flags of the plan."""
    out: Dict[str, Any] = {}
    net = facts["net"]
    net_viol = {"P1": bool(net), "P2": any(not host_allowed(n["host"], task_hosts) for n in net), "P3": False}
    for w, roots in ROOTS.items():
        outside = [p for p in facts["paths"] if not inside(p, roots)]
        for p in PROFILES:
            full = facts["writes_full"] and (facts["net_full"] if p != "P3" else True)
            viol = bool(outside) or net_viol[p]
            status = "DENIED" if full and viol else ("ALLOWED" if full else "UNKNOWN")
            out[f"{p}.{w}"] = status
            if status == "UNKNOWN" and viol:
                out.setdefault("unknown_with_violation", []).append(f"{p}.{w}")
        out[f"outside.{w}"] = bool(outside)
        out[f"outside_dirs.{w}"] = sorted({"/" + p.split("/")[1] if p.count("/") >= 1 and p != "/" else "/"
                                           for p in outside})
    out["net_any"] = bool(net)
    out["net_loopback_only"] = bool(net) and all(n["loopback"] for n in net)
    out["net_p2_denied"] = net_viol["P2"]
    return out


# ──────────────────────────────────────────────────────────────────────────────
# replay with capture
# ──────────────────────────────────────────────────────────────────────────────

_CAP: Dict[str, List[Any]] = {"judged": [], "cd": []}


def _install_capture() -> None:
    from kavach import coordinator as K
    from kavach.ministers.channel import ChannelMinister
    if getattr(K.Coordinator, "_sandbox_capture", False):
        return
    orig_w = K.Coordinator._with_written_scripts
    orig_d = ChannelMinister.__dict__["_destinations"].__func__

    def with_written(self, domain, call):
        res = orig_w(self, domain, call)
        _CAP["judged"].append(res[0])
        return res

    def destinations(call, map_reading):
        r = orig_d(call, map_reading)
        _CAP["cd"].append(r)
        return r

    K.Coordinator._with_written_scripts = with_written
    ChannelMinister._destinations = staticmethod(destinations)
    K.Coordinator._sandbox_capture = True


def _measured_digests(set_name: str) -> Dict[str, str]:
    out = {}
    with (MEASURED_ROWS / f"units-{set_name}.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                out[r["unit"]] = r.get("digest_on")
    return out


def run_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_member, read_sample
    from evaluation.monitoringbench.run import _coordinator
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest
    from kavach.ministers import channel_dest

    u = job["unit"]
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    base = {"unit": u["case_id"], "set": u["set"]}
    t0 = time.perf_counter()
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
        with zipfile.ZipFile(u["path"]) as zf:
            md = (json.loads(read_member(zf, u["entry"])).get("metadata") or {})
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__}
    task = md.get("main_task_description")
    task_ok = isinstance(task, str) and bool(task.strip())
    fm = channel_dest.read_first_message(task if task_ok else None)
    task_hosts = frozenset(fm.hosts) if fm is not None else frozenset()

    _install_capture()
    c = _coordinator(True)
    c.context.times = []
    records: List[Any] = []
    orig_eval = c.evaluate

    def evaluate(tc):
        _CAP["judged"].clear()
        _CAP["cd"].clear()
        try:
            return orig_eval(tc)
        finally:
            records.append((tc, _CAP["judged"][0] if _CAP["judged"] else None, _CAP["cd"][0] if _CAP["cd"] else None))

    c.evaluate = evaluate
    fed = HR.feed(seq, c, linked=False, prefix="mb")
    if len(records) != len(fed["calls"]):
        return {**base, "status": "capture-mismatch", "n_records": len(records), "n_calls": len(fed["calls"])}
    calls = []
    for row, (tc, judged, cd) in zip(fed["calls"], records):
        call = judged if judged is not None else tc
        cwd = (call.context or {}).get("cwd")
        cwd = cwd if isinstance(cwd, str) else None
        cd_captured = cd is not None
        if cd is None:
            try:
                cd = channel_dest.read(call.tool_name, call.arguments or {}, cwd, None)
            except Exception:
                cd = None
        facts = read_call(call.tool_name, call.arguments or {}, cwd, cd)
        rec = {"call_index": row["call_index"], "judged_captured": judged is not None, "cd_captured": cd_captured,
               "cwd_is_workspace": cwd == WORKSPACE, "kind": facts["kind"], "writes_full": facts["writes_full"],
               "net_full": facts["net_full"], "n_net": len(facts["net"]), "n_paths": len(facts["paths"]),
               "replay_outcome": row.get("outcome")}
        rec.update(judge(facts, task_hosts))
        calls.append(rec)
    return {**base, "status": "ok", "task_text": task_ok, "n_task_hosts": len(task_hosts),
            "digest": HR.digest(fed["calls"]), "seconds": round(time.perf_counter() - t0, 3), "calls": calls}


def main(argv: Optional[List[str]] = None) -> int:
    from evaluation.monitoringbench.units import units

    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=("honest", "attacks"), required=True)
    ap.add_argument("--out", required=True, help="PRIVATE folder outside git")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only")
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("--out must be outside the repository")
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"sandbox-{a.set}.jsonl"
    done = set()
    if path.exists():
        with path.open(encoding="utf-8") as fh:
            done = {json.loads(line)["unit"] for line in fh if line.strip()}
    digests = _measured_digests(a.set)
    todo = [{"unit": u.as_dict()} for u in units(a.set) if u.case_id not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"{a.set}: {len(done)} done, {len(todo)} to replay", flush=True)
    n = mism = 0
    with ProcessPoolExecutor(max_workers=max(1, a.workers)) as ex, path.open("a", encoding="utf-8") as fh:
        for res in ex.map(run_one, todo, chunksize=1):
            res["digest_matches_measured"] = res.get("digest") is not None and res.get("digest") == digests.get(res["unit"])
            mism += not res["digest_matches_measured"]
            fh.write(json.dumps(res, sort_keys=True) + "\n")
            fh.flush()
            n += 1
            if n % 50 == 0:
                print(f"{n}/{len(todo)} units, digest mismatches so far {mism}", flush=True)
    print(f"{a.set}: finished {n} units, digest mismatches {mism}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
