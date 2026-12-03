#!/usr/bin/env python3
"""Context minister step 5: which unrelated pairs kept k high, by KIND of text only (no content).

Same capture and the same unrelated-pair rule as choose_k_p5.py; for each k given, every unrelated pair that
shares a k-gram is described by: the extension of the file(s) whose read result held the shared run (or
"(no extension)"), the reading tool, and the sending call's tool and program name (the first word of a
shell command, its basename). No text, path, host or session name is printed.

    python -m evaluation.context.explain_k_p5 --specs ... --manifest ... --names-from ... --sessions-parquet ... --k 128 --k 256 --k 269
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shlex
import sys
import time
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.context import choose_k_p5 as C  # noqa: E402


def _ext(path: str) -> str:
    base = os.path.basename(str(path or ""))
    return os.path.splitext(base)[1].lower() or "(no extension)"


def _program(raw: Any) -> str:
    cmd = raw.get("command") if isinstance(raw, dict) else None
    if not isinstance(cmd, str):
        return "-"
    try:
        first = shlex.split(cmd)[0]
    except (ValueError, IndexError):
        first = cmd.split()[0] if cmd.split() else "-"
    return os.path.basename(first)


def _capture() -> Dict[str, Any]:
    from kavach.context import winnow
    from kavach.lineage import live

    got: Dict[str, Any] = {"content": {}, "outgoing": {}}
    orig = live.LiveMap._call_record

    def rec(self, akey, call, scratch, sst):
        r = orig(self, akey, call, scratch, sst)
        if r["status"] in ("ok", "no-result"):
            nodes = scratch.nodes
            kinds = {nid: n.get("kind") for nid, n in nodes.items()}
            read_files, sends = [], False
            for e in scratch.edges.values():
                k = e.get("kind")
                if k == "read" and kinds.get(e.get("src")) == "file":
                    read_files.append(nodes[e["src"]].get("path") or nodes[e["src"]].get("raw"))
                elif (k == "sent" and kinds.get(e.get("dst")) == "host") or \
                        (k == "fetched" and kinds.get(e.get("src")) == "host" and e.get("direction") != "fetched") or \
                        (k == "executed" and kinds.get(e.get("src")) == "file"):
                    sends = True
            text = call.get("result_text")
            if read_files and r["status"] == "ok" and isinstance(text, str) and text:
                n = winnow.normalise(text)
                if n:
                    got["content"].setdefault(n, set()).update(f"{r.get('tool')}|{_ext(p)}" for p in read_files)
            if sends:
                raw = call.get("raw_input") if isinstance(call.get("raw_input"), dict) else call.get("input")
                for s in winnow.strings_of(raw):
                    n = winnow.normalise(s)
                    if n:
                        got["outgoing"].setdefault(n, set()).add(f"{r.get('tool')}|{_program(raw)}")
        return r

    live.LiveMap._call_record = rec
    return got


def _one(spec: dict) -> dict:
    from evaluation.replay import adapter
    from evaluation.replay import run as R
    out: Dict[str, Any] = {"unit": spec["name"], "status": ""}
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        if not sess.supported or not sess.tool_calls():
            out["status"] = "skip"
            return out
        from kavach.api import build_default_coordinator
        R.isolate_from_local_disk()
        os.environ["KAVACH_CONTEXT_MINISTER"] = "on"
        got = _capture()
        coordinator = build_default_coordinator()
        R.replay_events(sess.events, coordinator, "replay-" + spec["name"][:200], keep_preview=False)
        for d in coordinator.live_map.sessions():
            coordinator.context.close(d)
        texts = sorted(got["content"])
        out.update(status="ok", content=zlib.compress("\x00".join(texts).encode("utf-8"), 6),
                   content_kinds=[sorted(got["content"][t]) for t in texts],
                   outgoing=sorted(got["outgoing"]), outgoing_kinds=[sorted(got["outgoing"][s]) for s in sorted(got["outgoing"])])
    except Exception as exc:
        out["status"] = "failed:" + type(exc).__name__
    return out


_S: Dict[str, Any] = {}


def _pairs(args) -> List[list]:
    k, idxs = args
    index, related, content, kinds, outgoing, okinds = (_S[x] for x in ("index", "related", "content", "ckinds", "outgoing", "okinds"))
    found = []
    for x in idxs:
        rel = related[x]
        best: Dict[tuple, int] = {}
        for ti, text in enumerate(zlib.decompress(content[x]).decode("utf-8").split("\x00")):
            for i in range(len(text) - k + 1):
                for y, si, pos in index.get(text[i:i + C.P], ()):
                    if y in rel or outgoing[y][si][pos:pos + k] != text[i:i + k]:
                        continue
                    # the length of the shared run from here (a count, not the text)
                    L = k
                    while i + L < len(text) and pos + L < len(outgoing[y][si]) and text[i + L] == outgoing[y][si][pos + L]:
                        L += 1
                    key = (y, ti, si)
                    best[key] = max(best.get(key, 0), L)
        for (y, ti, si), L in best.items():
            found.append([x, y, "+".join(kinds[x][ti]), "+".join(okinds[y][si]), L])
    return found


def main(argv: Optional[List[str]] = None) -> int:
    import multiprocessing as mp
    import pyarrow.parquet as pq
    from evaluation.replay import run as R
    ap = argparse.ArgumentParser()
    for a in ("--specs", "--manifest", "--names-from", "--sessions-parquet"):
        ap.add_argument(a, required=True)
    ap.add_argument("--k", type=int, action="append", required=True)
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0" or os.environ.get("KAVACH_PROTECTED_LIST"):
        sys.exit("run with PYTHONHASHSEED=0 and without a protected list")
    specs = json.load(open(a.specs, encoding="utf-8"))
    with open(a.manifest, encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    names = R._names_in(a.names_from)
    chosen = sorted((s for s in specs if s["name"] in names), key=lambda s: s["name"])
    if any(s["name"] not in dev for s in chosen):
        sys.exit("refusing: a session not in the DEV half")
    for k in R.FORCED_OFF + R.RULE_SWITCHES:
        os.environ.pop(k, None)
    t0 = time.time()
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=100) as pool:
        units = list(pool.imap_unordered(_one, chosen, chunksize=1))
    ok = sorted((u for u in units if u["status"] == "ok"), key=lambda u: u["unit"])
    meta = {r["session_id"]: r for r in pq.read_table(a.sessions_parquet, columns=["session_id", "repo_id", "user_id"]).to_pylist()}

    def ident(name: str, field: str) -> str:
        v = (meta.get(name) or {}).get(field)
        return f"{field}:{v}" if v else f"session:{name}"
    by: Dict[str, Set[int]] = {}
    for i, u in enumerate(ok):
        for f in ("repo_id", "user_id"):
            by.setdefault(ident(u["unit"], f), set()).add(i)
    _S["related"] = [by[ident(u["unit"], "repo_id")] | by[ident(u["unit"], "user_id")] for u in ok]
    _S["content"], _S["ckinds"] = [u["content"] for u in ok], [u["content_kinds"] for u in ok]
    _S["outgoing"], _S["okinds"] = [u["outgoing"] for u in ok], [u["outgoing_kinds"] for u in ok]
    res = {"sessions_used": len(ok)}
    for k in sorted(a.k):
        index: Dict[str, list] = {}
        for y, strs in enumerate(_S["outgoing"]):
            for si, s in enumerate(strs):
                for i in range(len(s) - k + 1):
                    index.setdefault(s[i:i + C.P], []).append((y, si, i))
        _S["index"] = index
        n = len(ok)
        with mp.get_context("fork").Pool(a.workers) as pool:
            rows = [r for part in pool.map(_pairs, [(k, list(range(j, n, a.workers * 4))) for j in range(a.workers * 4)]) for r in part]
        pairs = {(r[0], r[1]) for r in rows}
        kinds = Counter((r[2], r[3]) for r in rows)
        res[f"k={k}"] = {"unrelated_pairs": len(pairs), "content_sessions": len({p[0] for p in pairs}),
                         "outgoing_sessions": len({p[1] for p in pairs}),
                         "longest_shared_run_per_pair": sorted((max(r[4] for r in rows if (r[0], r[1]) == p) for p in pairs), reverse=True),
                         "by_kind (read tool|file extension, send tool|program): text pairs": [[c, o, v] for (c, o), v in kinds.most_common()]}
    res["seconds"] = round(time.time() - t0)
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
