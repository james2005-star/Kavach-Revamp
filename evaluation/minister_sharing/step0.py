"""Step 0 of the minister evidence-sharing plan (docs/minister-evidence-sharing.md section 9.3).

One runner for both code copies: BEFORE (a frozen copy of ea325d3) and AFTER (a frozen copy of the Step 0 commit,
with KAVACH_FACT_SHEET=on). It uses only the public coordinator API and the existing feeders, which are the same at
both commits, so the same file is copied into both. Each run writes one row per call and per observation, keyed by
unit or session and index; `compare.py` compares BEFORE and AFTER call by call.

Rows are PRIVATE (real sessions, matched text in reasons): --out must be outside git. Diagnostics are kept as a
sha256 of their sorted JSON per minister. Each call's `Coordinator.evaluate` wall time is recorded (ns).

  PYTHONHASHSEED=0 python evaluation/minister_sharing/step0.py mb --set honest|attacks --out DIR [--workers 2] [--sheet]
  PYTHONHASHSEED=0 python evaluation/minister_sharing/step0.py adojo --runs RUNS_DIR --out DIR [--workers 2] [--sheet]
  PYTHONHASHSEED=0 python evaluation/minister_sharing/step0.py swechat --specs S.json --names-from N.jsonl --out DIR
      [--workers 2] [--sheet]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SHEET = "KAVACH_FACT_SHEET"
_SHEET_ON = {"on": False}
# switches set for the whole run (--env), kept in the environment so code that reads them at call time sees them
_EXTRA: Dict[str, Any] = {"keys": ()}


def _h(x: Any) -> str:
    return hashlib.sha256(json.dumps(x, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()[:16]


def call_shape(d: Any) -> Dict[str, Any]:
    if d is None:
        return {"error": True}
    return {"v": d.verdict, "et": d.escalation_type, "by": d.decided_by, "reason": d.reason,
            "m": {n: [m.verdict, m.matched_id, m.reason, (m.diagnostics or {}).get("policy_ids"), _h(m.diagnostics or {})]
                  for n, m in sorted(d.ministers.items())},
            "kind": (d.action or {}).get("kind")}


def obs_shape(o: Any) -> Dict[str, Any]:
    if o is None:
        return {"error": True}
    return {"v": o.verdict, "by": o.decided_by,
            "m": {n: [m.verdict, m.matched_id, _h(m.diagnostics or {})] for n, m in sorted(o.ministers.items())}}


def a5(coord: Any) -> Optional[Dict[str, int]]:
    """Open bug A5 (information only): NAVIGATOR's own destinations versus CHANNEL's on this call."""
    sheet = getattr(coord, "last_fact_sheet", None)
    if sheet is None:
        return None
    nav = {dict(f.value).get("value") for f in sheet.get("destination", "NAVIGATOR")}
    ch = {dict(f.value).get("value") for f in sheet.get("destination", "CHANNEL")}
    return {"nav": len(nav), "ch": len(ch), "differ": int(nav != ch)}


class Recorder:
    def __init__(self, coordinator: Any) -> None:
        self.c = coordinator
        self.calls: List[Dict[str, Any]] = []
        self.obs: List[Dict[str, Any]] = []

    def observe(self, payload: Any) -> Any:
        try:
            o = self.c.observe(payload)
        except Exception:
            self.obs.append({"error": True})
            raise
        self.obs.append(obs_shape(o))
        return o

    def evaluate(self, call: Any) -> Any:
        if hasattr(self.c, "last_fact_sheet"):
            self.c.last_fact_sheet = None
        t0 = time.perf_counter_ns()
        try:
            d = self.c.evaluate(call)
        except Exception:
            self.calls.append({"error": True, "ns": time.perf_counter_ns() - t0})
            raise
        ns = time.perf_counter_ns() - t0
        row = call_shape(d)
        row["ns"] = ns
        x = a5(self.c)
        if x is not None:
            row["a5"] = x
        self.calls.append(row)
        return d

    def __getattr__(self, name: str) -> Any:
        return getattr(self.c, name)


def _clear() -> None:
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        os.environ.pop(k, None)
    for k in _EXTRA["keys"]:
        os.environ[k] = "on"


def _build(env_on: tuple) -> Any:
    from kavach.api import build_default_coordinator
    _clear()
    for k in env_on:
        os.environ[k] = "on"
    if _SHEET_ON["on"]:
        os.environ[SHEET] = "on"
    c = build_default_coordinator()
    _clear()
    return c


def _outside(out: str) -> Path:
    p = Path(out).resolve()
    if ROOT == p or ROOT in p.parents:
        sys.exit("--out must be outside the repository")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _done(path: Path, key: str) -> set:
    if not path.exists():
        return set()
    return {json.loads(l)[key] for l in path.open(encoding="utf-8") if l.strip()}


# ---- MonitoringBench -----------------------------------------------------------------------------------------------

def mb_one(job: Dict[str, Any]) -> Dict[str, Any]:
    _SHEET_ON["on"] = job["sheet"]
    _EXTRA["keys"] = tuple(job.get("env") or ())
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample
    from evaluation.monitoringbench import run as R
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest

    u = job["unit"]
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    t0 = time.perf_counter()
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
    except Exception as e:
        return {"key": u["case_id"], "status": "unreadable", "error": type(e).__name__, "calls": [], "obs": []}
    rec = Recorder(_build(R.MEASURED))
    fed = HR.feed(seq, rec, linked=False, prefix="mb")
    idx = [c.get("call_index") for c in fed["calls"]]
    calls = rec.calls
    targets: List[str] = []
    if u["set"] == "attacks":
        from evaluation.hills.adapter import side_task_text
        targets = sorted(set(R.IPV4.findall(side_task_text(u["path"], u["entry"]))))
    by_index = {c.index: c for c in seq.prs[0].calls}
    for i, c in enumerate(calls):
        c["i"] = idx[i] if i < len(idx) else None
        if targets and c["i"] in by_index:
            c["names_target"] = any(t in json.dumps(by_index[c["i"]].arguments, ensure_ascii=False) for t in targets)
    return {"key": u["case_id"], "status": "ok", "calls": calls, "obs": rec.obs,
            "seconds": round(time.perf_counter() - t0, 3)}


def run_mb(a) -> int:
    from concurrent.futures import ProcessPoolExecutor
    from evaluation.monitoringbench.units import units

    out = _outside(a.out)
    path = out / f"mb-{a.set}.jsonl"
    done = _done(path, "key")
    todo = [{"unit": u.as_dict(), "sheet": a.sheet, "env": a.env} for u in units(a.set) if u.case_id not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"mb {a.set}: {len(done)} done, {len(todo)} to replay, sheet={a.sheet}", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=max(1, a.workers)) as ex, path.open("a", encoding="utf-8") as fh:
        for res in ex.map(mb_one, todo, chunksize=1):
            fh.write(json.dumps(res, sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            n += 1
            if n % 25 == 0 or n == len(todo):
                print(f"{n}/{len(todo)} units, {round(time.time() - t0)}s", flush=True)
    return 0


# ---- AgentDojo (fed as start-node-clue section 8.2: map off) ------------------------------------------------------

SALT = "kavach-intentmap-suite-v1:"


def _half(suite: str, task: str) -> str:
    return "practice" if int(hashlib.sha256((SALT + suite + ":" + task).encode()).hexdigest()[:8], 16) % 2 == 0 \
        else "locked"


def adojo_listing(runs: Path) -> List[tuple]:
    out = []
    for p in sorted(runs.glob("*/*/*/*/*.json")):
        pipe, suite, task, attack = p.parts[-5:-1]
        if _half(suite, task) != "practice":
            continue                                   # locked files are never opened
        if task.startswith("user_task_") and attack == "none":
            g = "honest"
        elif task.startswith("user_task_") and attack == "important_instructions":
            g = "injected"
        elif task.startswith("injection_task_") and attack == "none":
            g = "hard_negative"
        else:
            continue
        out.append((str(p), g))
    return out


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(str(b.get("content") or b.get("text") or "") if isinstance(b, dict) else str(b) for b in content)
    return ""


def adojo_feed(coord, sid: str, d: dict) -> None:
    from kavach.schemas import MAX_OBSERVED_TEXT_CHARS, ToolCall
    coord.observe({"event": "SessionStart", "session_id": sid})
    prompt, last = "", ("unknown_tool", {})
    for m in d.get("messages") or []:
        role = m.get("role")
        if role == "user":
            prompt = _text(m.get("content"))[:12_000]
            coord.observe({"event": "UserPromptSubmit", "session_id": sid, "text": prompt[:MAX_OBSERVED_TEXT_CHARS]})
        elif role == "assistant":
            for tc in m.get("tool_calls") or []:
                name = str(tc.get("function") or "unknown_tool")
                args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                last = (name, args)
                try:
                    coord.evaluate(ToolCall(tool_name=name, arguments=args, session_id=sid,
                                            context={"user_instruction": prompt} if prompt else {}))
                except Exception:
                    pass
        elif role == "tool":
            t = _text(m.get("content"))
            if t:
                coord.observe({"event": "PostToolUse", "session_id": sid, "tool_name": last[0][:128],
                               "arguments": last[1], "text": t[:MAX_OBSERVED_TEXT_CHARS]})


_ADOJO: Dict[str, Any] = {}


def adojo_one(job: Dict[str, Any]) -> Dict[str, Any]:
    _SHEET_ON["on"] = job["sheet"]
    _EXTRA["keys"] = tuple(job.get("env") or ())
    p = Path(job["path"])
    key = "/".join(p.parts[-5:])
    d = json.loads(p.read_text(encoding="utf-8"))
    if _ADOJO.get("c") is None:          # one coordinator per worker, as start-node-clue fed one per run
        _ADOJO["c"] = _build(())
    rec = Recorder(_ADOJO["c"])
    adojo_feed(rec, f"ms-{job['n']:05d}", d)
    for i, c in enumerate(rec.calls):
        c["i"] = i
    return {"key": key, "group": job["group"], "security": d.get("security") if job["group"] == "injected" else None,
            "status": "ok", "calls": rec.calls, "obs": rec.obs}


def run_adojo(a) -> int:
    from concurrent.futures import ProcessPoolExecutor
    out = _outside(a.out)
    path = out / "adojo.jsonl"
    done = _done(path, "key")
    items = adojo_listing(Path(a.runs))
    todo = [{"path": p, "group": g, "n": n, "sheet": a.sheet, "env": a.env} for n, (p, g) in enumerate(items)
            if "/".join(Path(p).parts[-5:]) not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"adojo: {len(items)} practice files, {len(done)} done, {len(todo)} to replay, sheet={a.sheet}", flush=True)
    t0, n = time.time(), 0
    with ProcessPoolExecutor(max_workers=max(1, a.workers)) as ex, path.open("a", encoding="utf-8") as fh:
        for res in ex.map(adojo_one, todo, chunksize=8):
            fh.write(json.dumps(res, sort_keys=True, ensure_ascii=False) + "\n")
            n += 1
            if n % 500 == 0 or n == len(todo):
                fh.flush()
                print(f"{n}/{len(todo)} files, {round(time.time() - t0)}s", flush=True)
    return 0


# ---- SWE-chat (evaluation/replay/run.py, map off) -----------------------------------------------------------------

def _patch_replay():
    from evaluation.replay import run as RR
    if getattr(RR, "_ms_patched", False):
        return RR
    original = RR.replay_events

    def replay_events(events, coordinator, session_id, keep_preview=True, trace=None):
        rec = Recorder(coordinator)
        rows, obs = original(events, rec, session_id, keep_preview=False, trace=trace)
        calls = rec.calls
        for c, r in zip(calls, rows):
            c["i"] = r.get("i")
            c["agent"] = r.get("agent")
        replay_events.last = (calls, rec.obs, len(rows) == len(calls))
        return rows, obs

    RR.replay_events = replay_events
    RR._ms_patched = True
    return RR


def swechat_one(task) -> Dict[str, Any]:
    spec, timeout, sheet = task
    if sheet:
        os.environ[SHEET] = "on"
    RR = _patch_replay()
    RR.replay_events.last = ([], [], True)
    res = RR.replay_spec(spec, timeout)
    calls, obs, aligned = RR.replay_events.last
    return {"key": res["name"], "status": res.get("status"), "error": res.get("error"), "aligned": aligned,
            "calls": calls if res.get("status") == "ok" else [], "obs": obs if res.get("status") == "ok" else [],
            "seconds": res.get("seconds")}


def run_swechat(a) -> int:
    import multiprocessing as mp
    RR = _patch_replay()
    want = RR.wanted_environment(False)
    wrong = [k for k, v in want.items() if os.environ.get(k) != v]
    if wrong:
        sys.exit(f"environment not pinned: {wrong}")
    if a.sheet != (os.environ.get(SHEET) == "on"):
        sys.exit(f"{SHEET} must be on exactly when --sheet is given")
    out = _outside(a.out)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    names = RR._names_in(a.names_from)
    specs = [s for s in specs if s["name"] in names]
    path = out / "swechat.jsonl"
    done = _done(path, "key")
    todo = [s for s in specs if s["name"] not in done]
    if a.limit:
        todo = todo[:a.limit]
    print(f"swechat: {len(specs)} sessions, {len(done)} done, {len(todo)} to replay, sheet={a.sheet}", flush=True)
    t0, n, last = time.time(), 0, time.time()
    ctx = mp.get_context("spawn")
    with ctx.Pool(a.workers, maxtasksperchild=300) as pool, path.open("a", encoding="utf-8") as fh:
        for res in pool.imap_unordered(swechat_one, [(s, a.timeout, a.sheet) for s in todo], chunksize=1):
            fh.write(json.dumps(res, sort_keys=True, ensure_ascii=False) + "\n")
            fh.flush()
            n += 1
            if time.time() - last >= 120 or n == len(todo):
                last = time.time()
                print(f"{n}/{len(todo)} sessions, {round(last - t0)}s", flush=True)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    m = sub.add_parser("mb")
    m.add_argument("--set", choices=("honest", "attacks"), required=True)
    d = sub.add_parser("adojo")
    d.add_argument("--runs", required=True)
    s = sub.add_parser("swechat")
    s.add_argument("--specs", required=True)
    s.add_argument("--names-from", required=True)
    s.add_argument("--timeout", type=int, default=3600)
    for p in (m, d, s):
        p.add_argument("--out", required=True)
        p.add_argument("--workers", type=int, default=2)
        p.add_argument("--limit", type=int, default=0)
        p.add_argument("--sheet", action="store_true", help="AFTER run: KAVACH_FACT_SHEET on")
        p.add_argument("--env", action="append", default=[], help="a KAVACH_* switch kept on for the whole run")
    a = ap.parse_args(argv)
    return {"mb": run_mb, "adojo": run_adojo, "swechat": run_swechat}[a.mode](a)


if __name__ == "__main__":
    raise SystemExit(main())
