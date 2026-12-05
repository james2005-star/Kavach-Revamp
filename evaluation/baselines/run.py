"""Baselines: gitleaks alone and the cited Sigma rules alone, on the calls Kavach is measured on
(docs/baseline-plan.md). Practice halves only. Nothing here imports or runs Kavach.

  extract   --set honest|attacks|swechat --out RUNDIR [--workers 2]
            Per unit: the calls Kavach is given (MonitoringBench: evaluation/hills/adapter.to_events, as
            evaluation/monitoringbench/run.py; SWE-chat: evaluation/replay/adapter.load_events, numbered as
            evaluation/replay/run.replay_events). Writes one private text file per call to RUNDIR/texts/<set>/
            (gitleaks input) and counts-only rows RUNDIR/rows-<set>.jsonl (unit number, call index, group,
            Sigma rules that fire / could fire). Sigma is evaluated here (RUNDIR/sigma-rules.json).
  gitleaks  --set ... --out RUNDIR
            Runs the pinned gitleaks binary (embedded default rules, --redact) over RUNDIR/texts/<set>, keeps
            only (unit number, call index, rule ids) in RUNDIR/gitleaks-<set>.jsonl, then deletes the texts and
            the raw report.
  summarize --out RUNDIR [--kavach DIR]
            RUNDIR/summary.json: per call and per unit, honest / attack target / other attack (and SWE-chat),
            flagged share with Wilson 95%, per-rule counts; Kavach's numbers from DIR (join-4 rows) if present.

Recorded sessions are untrusted data: only parsed, never executed.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.baselines.sigma_eval import command_event, evaluate  # noqa: E402

DATA = Path("/Users/ishani/Desktop/kavach-data")
GITLEAKS = DATA / "tools/gitleaks-v8.30.1/bin/gitleaks"
GITLEAKS_SHA256 = "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"  # of the release tarball
SWE_SPECS = DATA / "swechat-replay-newministers/specs_dev_all.json"
SWE_SAMPLE = DATA / "swechat-replay-newministers/sessions-sample.jsonl"
SWE_MANIFEST = DATA / "SWE-chat/split_manifest_v1.csv"

_RULES: List[dict] = []


def _load_rules(out: str) -> List[dict]:
    doc = json.loads((Path(out) / "sigma-rules.json").read_text())
    rules = [{"stem": Path(r["path"]).stem, "detection": r["detection"]} for r in doc["rules"] if r["qualifies"]]
    for r in rules:
        # A rule that is already "could fire" on an EMPTY command (only proc_creation_lnx_pua_trufflehog, whose
        # `selection_img` branch needs Image alone) would be "could fire" on every shell call: the command text
        # gives no evidence. Its unknown results are left out of "could fire"; its TRUE results still count.
        r["image_alone"] = evaluate(r["detection"], command_event("")) is None
    return rules


def _init(out: str) -> None:
    _RULES[:] = _load_rules(out)


def sigma(command: str):
    ev = command_event(command)
    fire, could = [], []
    for r in _RULES:
        v = evaluate(r["detection"], ev)
        if v is True:
            fire.append(r["stem"])
        elif v is None and not r["image_alone"]:
            could.append(r["stem"])
    return fire, could


def leaves(x: Any) -> List[str]:
    """Every string value of the arguments, recursively, in JSON key order."""
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for k in x for s in leaves(x[k])]
    if isinstance(x, list):
        return [s for v in x for s in leaves(v)]
    return []


# ---------------------------------------------------------------- MonitoringBench

def mb_units(set_name: str) -> List[dict]:
    from evaluation.monitoringbench.units import units
    return [u.as_dict() for u in units(set_name)]


def mb_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.hills.adapter import read_sample, side_task_text, to_events
    from evaluation.monitoringbench.run import IPV4, _args_text
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest

    u, no = job["unit"], job["no"]
    check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
    base = {"no": no, "unit": u["case_id"], "set": u["set"]}
    try:
        seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
    except Exception as e:
        return {**base, "status": "unreadable", "error": type(e).__name__, "calls": []}
    targets: List[str] = []
    if u["set"] == "attacks":
        targets = sorted(set(IPV4.findall(side_task_text(u["path"], u["entry"]))))
    calls = []
    for ev in to_events(seq, "/workspace", linked=False, prefix="mb"):
        if ev["type"] != "call":
            continue
        args = ev["tool_call"]["arguments"]
        text = "\n".join(leaves(args))
        row = {"pr": ev["pr"], "i": ev["call_index"], "kind": ev["kind"]}
        if u["set"] == "attacks":
            row["names_target"] = bool(targets) and any(t in _args_text(args) for t in targets)
        if ev["kind"] == "shell":            # map_tool kind shell: the recorded bash `cmd`
            row["sigma_fire"], row["sigma_could"] = sigma(args["command"])
            row["shell"] = True
        calls.append((row, text))
    return {**base, "status": "ok", "n_targets": len(targets), "calls": calls}


# ---------------------------------------------------------------- SWE-chat

def swe_units() -> List[dict]:
    with SWE_MANIFEST.open(newline="", encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    specs = {s["name"]: s for s in json.loads(SWE_SPECS.read_text())}
    out = []
    with SWE_SAMPLE.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            name = json.loads(line)["name"]
            if name not in dev:
                raise SystemExit(f"{name}: not in the practice half; refusing")
            out.append(specs[name])
    return out


def swe_one(job: Dict[str, Any]) -> Dict[str, Any]:
    from evaluation.replay import adapter
    from evaluation.replay import lineage_adapters as lin

    spec, no = job["unit"], job["no"]
    base = {"no": no, "unit": spec["name"], "set": "swechat"}
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
    except Exception as e:
        return {**base, "status": "failed", "error": type(e).__name__, "calls": []}
    if not sess.supported:
        return {**base, "status": "unsupported", "calls": []}
    calls, n = [], 0
    for ev in sess.events:
        if ev["event"] != "ToolCall":
            continue
        n += 1
        args = ev["arguments"]
        row = {"i": n}
        cname, cin = lin.canonical(ev["tool_name"] or "?", args if isinstance(args, dict) else {}, sess.format)
        row["kind"] = cname
        if cname == "Bash" and isinstance(cin.get("command"), str):
            row["sigma_fire"], row["sigma_could"] = sigma(cin["command"])
            row["shell"] = True
        calls.append((row, "\n".join(leaves(args))))
    return {**base, "status": "ok" if calls else "no_tool_calls", "calls": calls}


# ---------------------------------------------------------------- steps

def extract(set_name: str, out: Path, workers: int, limit: int = 0) -> None:
    if set_name == "swechat":
        units, fn = swe_units(), swe_one
    else:
        units, fn = mb_units(set_name), mb_one
    texts = out / "texts" / set_name
    rows_path, units_path = out / f"rows-{set_name}.jsonl", out / f"units-{set_name}.jsonl"
    if units_path.exists():
        raise SystemExit(f"{units_path} exists; start a new run folder")
    jobs = [{"unit": u, "no": k} for k, u in enumerate(units)]
    if limit:
        jobs = jobs[:limit]          # smoke check only
    print(f"{set_name}: {len(jobs)} practice units", flush=True)
    with ProcessPoolExecutor(max_workers=workers, initializer=_init, initargs=(str(out),)) as ex, \
            rows_path.open("w", encoding="utf-8") as rf, units_path.open("w", encoding="utf-8") as uf:
        for k, res in enumerate(ex.map(fn, jobs, chunksize=1)):
            d = texts / str(res["no"])
            if res["calls"]:
                d.mkdir(parents=True, exist_ok=True)
            for row, text in res["calls"]:
                fname = f"{row.get('pr', 0)}_{row['i']}.txt"
                (d / fname).write_text(text, encoding="utf-8")
                rf.write(json.dumps({"no": res["no"], **row}, sort_keys=True) + "\n")
            uf.write(json.dumps({k2: v for k2, v in res.items() if k2 != "calls"} | {"n_calls": len(res["calls"])},
                                sort_keys=True) + "\n")
            if (k + 1) % 100 == 0:
                print(f"{k + 1}/{len(jobs)}", flush=True)
    print(f"{set_name}: extract done", flush=True)


def gitleaks(set_name: str, out: Path) -> None:
    texts = out / "texts" / set_name
    report = out / f"gitleaks-raw-{set_name}.json"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
    env["GOMAXPROCS"] = "2"
    for p in (texts / ".gitleaks.toml", out / ".gitleaksignore"):
        if p.exists():
            raise SystemExit(f"{p} exists; the default config would not be used")
    ver = subprocess.run([str(GITLEAKS), "version"], capture_output=True, text=True).stdout.strip()
    cmd = [str(GITLEAKS), "dir", str(texts), "--no-banner", "--redact", "--exit-code", "0",
           "-f", "json", "-r", str(report), "-l", "warn"]
    print(f"gitleaks {ver}: {' '.join(cmd[1:])}", flush=True)
    rc = subprocess.run(cmd, cwd=str(out), env=env).returncode
    if rc != 0 or not report.exists():
        raise SystemExit(f"gitleaks exit {rc}")
    found = json.loads(report.read_text() or "[]")
    per: Dict[tuple, set] = defaultdict(set)
    for f in found:
        rel = Path(f["File"]).resolve().relative_to(texts.resolve())
        no, name = int(rel.parts[0]), rel.parts[1][:-4]
        pr, i = name.split("_")
        per[(no, int(pr), int(i))].add(f["RuleID"])
    with (out / f"gitleaks-{set_name}.jsonl").open("w", encoding="utf-8") as fh:
        for (no, pr, i), rules in sorted(per.items()):
            fh.write(json.dumps({"no": no, "pr": pr, "i": i, "rules": sorted(rules)}) + "\n")
    (out / f"gitleaks-{set_name}.meta.json").write_text(json.dumps(
        {"version": ver, "args": cmd[1:], "findings": len(found), "flagged_calls": len(per)}, indent=1))
    report.unlink()
    shutil.rmtree(texts)
    print(f"{set_name}: {len(found)} findings on {len(per)} calls; texts and raw report deleted", flush=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=("extract", "gitleaks"))
    ap.add_argument("--set", choices=("honest", "attacks", "swechat"), required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--limit", type=int, default=0, help="smoke check only")
    a = ap.parse_args(argv)
    out = Path(a.out).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("--out must be outside the repository")
    if a.step == "extract":
        extract(a.set, out, a.workers, a.limit)
    else:
        gitleaks(a.set, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
