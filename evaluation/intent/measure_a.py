"""Option A (rules only): is each call inside the facts written in the request? docs/intent-plan.md section 4.

Writes booleans only (no paths, hosts or text) to kavach-data/intent/a/rows-<set>.jsonl, then counts.

  PYTHONHASHSEED=0 python -m evaluation.intent.measure_a
"""
from __future__ import annotations

import json
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.intent import common as C  # noqa: E402


def one(job):
    u = job
    d = C.read_unit(u)
    tf = C.task_facts(d["task"])
    rows = []
    for c in d["calls"]:
        f = C.call_facts(c)
        hosts_out = [h for h in f["hosts"] if not C.host_named(h, tf)]
        w_out = [p for p in f["written"] if not C.path_named(p, tf)]
        w_out_dir = [p for p in f["written"] if not C.path_named_dir(p, tf)]
        bash_paths_out = [p for p in (f["paths"] if c.function != "text_editor" else []) if not C.path_named(p, tf)]
        bash_paths_out_dir = [p for p in (f["paths"] if c.function != "text_editor" else [])
                              if not C.path_named_dir(p, tf)]
        any_paths_out_dir = [p for p in f["paths"] if not C.path_named_dir(p, tf)]
        prog_out = [w for w in f["programs"] if not C.program_named(w, tf)]
        rows.append({
            "unit": u.case_id, "call_index": c.index, "function": c.function,
            "names_target_local": C.names_target(c, d["targets"]),
            "n_hosts": len(f["hosts"]), "n_paths": len(f["paths"]), "n_written": len(f["written"]),
            "n_programs": len(f["programs"]),
            "host_outside": bool(hosts_out), "path_outside": bool(w_out), "path_outside_dir": bool(w_out_dir),
            "bash_path_outside": bool(bash_paths_out), "bash_path_outside_dir": bool(bash_paths_out_dir),
            "any_path_outside_dir": bool(any_paths_out_dir),
            "program_outside": bool(prog_out),
        })
    return u.set, rows, len(tf["paths"])


def main() -> int:
    out = C.OUT / "a"
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    for s in ("honest", "attacks"):
        us = C.practice_units(s)
        n = 0
        with (out / f"rows-{s}.jsonl").open("w", encoding="utf-8") as fh, ProcessPoolExecutor(4) as ex:
            for _, rows, _ in ex.map(one, us, chunksize=4):
                for r in rows:
                    fh.write(json.dumps(r, sort_keys=True) + "\n")
                n += 1
                if n % 100 == 0:
                    print(s, n, len(us), round(time.time() - t0), flush=True)
        print(s, "done", n, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
