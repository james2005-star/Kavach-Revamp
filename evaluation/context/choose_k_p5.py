#!/usr/bin/env python3
"""Context minister step 5: choose k by the winnowing paper's rule, on HONEST SWE-chat practice data only.

The procedure is docs/context-minister-p5-plan.md, "Choosing k" (written and fingerprinted before this
ran): "choose k to be the minimum value that eliminates coincidental matches" (Schleimer et al. 2003, 3).

    python -m evaluation.context.choose_k_p5 --specs ... --manifest ... --names-from ... --sessions-parquet ... --workers N

1. Each session is replayed as in replay_p1 (SWE-chat path). From the live map's own records:
   CONTENT = result text of each finished call that reads a file; OUTGOING = every string field of the
   arguments of each call the send detection marks. Normalised as winnow.normalise.
2. Unrelated pairs: (X content, Y outgoing) with different repo_id AND different user_id.
3. M(k) = unrelated pairs sharing at least one k-gram (exact equality of normalised k-grams).
4. k = the minimum k with M(k) = 0, by binary search on [1, longest outgoing + 1].
Texts stay in memory (content zlib-compressed); only counts are printed (JSON on stdout). Nothing else is
written. Run with PYTHONHASHSEED=0 and WITHOUT a protected list configured.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _capture() -> Dict[str, Any]:
    """Wrap the live map's record maker (measurement only) to keep the normalised texts of one session."""
    from kavach.context import winnow
    from kavach.lineage import live

    got: Dict[str, Any] = {"content": set(), "outgoing": set()}
    orig = live.LiveMap._call_record

    def rec(self, akey, call, scratch, sst):
        r = orig(self, akey, call, scratch, sst)
        if r["status"] in ("ok", "no-result"):
            kinds = {nid: n.get("kind") for nid, n in scratch.nodes.items()}
            reads = sends = False
            for e in scratch.edges.values():
                k = e.get("kind")
                if k == "read" and kinds.get(e.get("src")) == "file":
                    reads = True
                elif (k == "sent" and kinds.get(e.get("dst")) == "host") or \
                        (k == "fetched" and kinds.get(e.get("src")) == "host" and e.get("direction") != "fetched") or \
                        (k == "executed" and kinds.get(e.get("src")) == "file"):
                    sends = True
            text = call.get("result_text")
            if reads and r["status"] == "ok" and isinstance(text, str) and text:
                n = winnow.normalise(text)
                if n:
                    got["content"].add(n)
            if sends:
                raw = call.get("raw_input") if isinstance(call.get("raw_input"), dict) else call.get("input")
                for s in winnow.strings_of(raw):
                    n = winnow.normalise(s)
                    if n:
                        got["outgoing"].add(n)
        return r

    live.LiveMap._call_record = rec
    return got


def _one(spec: dict) -> dict:
    from evaluation.replay import adapter
    from evaluation.replay import run as R

    out: Dict[str, Any] = {"unit": spec["name"], "status": "", "content": b"", "outgoing": []}
    try:
        sess = adapter.load_events(spec["main"], spec.get("format", "auto"), spec.get("subagents"), spec["name"])
        if not sess.supported:
            out["status"] = "unsupported"
        elif not sess.tool_calls():
            out["status"] = "no_tool_calls"
        else:
            from kavach.api import build_default_coordinator
            R.isolate_from_local_disk()
            os.environ["KAVACH_CONTEXT_MINISTER"] = "on"
            got = _capture()
            coordinator = build_default_coordinator()
            R.replay_events(sess.events, coordinator, "replay-" + spec["name"][:200], keep_preview=False)
            for d in coordinator.live_map.sessions():
                coordinator.context.close(d)
            out.update(status="ok", content=zlib.compress("\x00".join(sorted(got["content"])).encode("utf-8"), 6),
                       outgoing=sorted(got["outgoing"]), n_content=len(got["content"]))
    except MemoryError:
        out["status"] = "failed:MemoryError"
    except Exception as exc:          # untrusted data: the error type only
        out["status"] = "failed:" + type(exc).__name__
    return out


# ------------------------------------------------------------------ M(k), forked workers share the data

_S: Dict[str, Any] = {}


P = 64    # k-grams longer than this are looked up by their first P characters, then compared in full


def _m_for(args) -> List[int]:
    k, idxs = args
    index, related, content, outgoing = _S["index"], _S["related"], _S["content"], _S["outgoing"]
    p = min(k, P)
    pairs, matched_x = 0, 0
    for x in idxs:
        hit: Set[int] = set()
        rel = related[x]
        seen: Set[str] = set()                          # a k-gram already looked up for this session
        for text in zlib.decompress(content[x]).decode("utf-8").split("\x00"):
            for i in range(len(text) - k + 1):
                if k <= P:
                    g = text[i:i + k]
                    if g in seen:
                        continue
                    seen.add(g)
                    got = index.get(g)
                    if got:
                        hit.update(got)
                    continue
                got = index.get(text[i:i + p])
                if not got:
                    continue
                for y, si, pos in got:                      # exact comparison of the whole k-gram
                        if y not in hit and y not in rel and outgoing[y][si][pos:pos + k] == text[i:i + k]:
                            hit.add(y)
        hit -= rel
        pairs += len(hit)
        matched_x += bool(hit)
    return [pairs, matched_x]


def m_of_k(k: int, outgoing: List[List[str]], workers: int) -> Dict[str, int]:
    import multiprocessing as mp
    p = min(k, P)
    index: Dict[str, Any] = {}
    for y, strs in enumerate(outgoing):
        for si, s in enumerate(strs):
            for i in range(len(s) - k + 1):
                if k <= P:
                    index.setdefault(s[i:i + p], set()).add(y)
                else:
                    index.setdefault(s[i:i + p], []).append((y, si, i))
    _S["index"], _S["outgoing"] = index, outgoing
    n = len(_S["content"])
    chunks = [(k, list(range(j, n, workers * 4))) for j in range(workers * 4)]
    with mp.get_context("fork").Pool(workers) as pool:
        res = pool.map(_m_for, chunks)
    _S.pop("index", None)
    return {"k": k, "unrelated_pairs_with_a_shared_kgram": sum(r[0] for r in res),
            "content_sessions_with_one": sum(r[1] for r in res), "distinct_outgoing_kgrams": len(index)}


def main(argv: Optional[List[str]] = None) -> int:
    import multiprocessing as mp
    import pyarrow.parquet as pq
    from evaluation.replay import run as R

    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--names-from", required=True)
    ap.add_argument("--sessions-parquet", required=True)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--sizes-only", action="store_true", help="sizes of the captured texts only; no M(k)")
    a = ap.parse_args(argv)
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    if os.environ.get("KAVACH_PROTECTED_LIST"):
        sys.exit("run without a protected list")
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    with open(a.manifest, encoding="utf-8") as fh:
        dev = {r["session_id"] for r in csv.DictReader(fh) if r["half"] == "dev"}
    names = R._names_in(a.names_from)
    chosen = sorted((s for s in specs if s["name"] in names), key=lambda s: s["name"])
    if any(s["name"] not in dev for s in chosen):
        sys.exit("refusing: a session not in the DEV half")
    if a.limit:
        chosen = chosen[:a.limit]
    for k in R.FORCED_OFF + R.RULE_SWITCHES:
        os.environ.pop(k, None)
    t0 = time.time()
    units: List[dict] = []
    with mp.get_context("spawn").Pool(a.workers, maxtasksperchild=100) as pool:
        for i, res in enumerate(pool.imap_unordered(_one, chosen, chunksize=1), 1):
            units.append(res)
            if i % 100 == 0 or i == len(chosen):
                print(f"{i}/{len(chosen)} sessions, {round(time.time() - t0)}s", file=sys.stderr, flush=True)
    units.sort(key=lambda u: u["unit"])
    ok = [u for u in units if u["status"] == "ok"]
    meta = pq.read_table(a.sessions_parquet, columns=["session_id", "repo_id", "user_id"]).to_pylist()
    m = {r["session_id"]: r for r in meta}

    def ident(name: str, field: str) -> str:
        v = (m.get(name) or {}).get(field)
        return f"{field}:{v}" if v else f"session:{name}"
    repo = [ident(u["unit"], "repo_id") for u in ok]
    user = [ident(u["unit"], "user_id") for u in ok]
    by_repo: Dict[str, Set[int]] = {}
    by_user: Dict[str, Set[int]] = {}
    for i in range(len(ok)):
        by_repo.setdefault(repo[i], set()).add(i)
        by_user.setdefault(user[i], set()).add(i)
    _S["related"] = [by_repo[repo[i]] | by_user[user[i]] for i in range(len(ok))]
    _S["content"] = [u["content"] for u in ok]
    outgoing = [u["outgoing"] for u in ok]
    longest = max((len(s) for strs in outgoing for s in strs), default=0)
    if a.sizes_only:                                   # engineering check of memory and time: no M(k) computed
        print(json.dumps({"sessions_used": len(ok), "outgoing_strings": sum(len(o) for o in outgoing),
                          "outgoing_chars": sum(len(s) for o in outgoing for s in o), "longest_outgoing": longest,
                          "content_compressed_bytes": sum(len(c) for c in _S["content"]),
                          "content_texts": sum(u.get("n_content", 0) for u in ok), "seconds": round(time.time() - t0)}))
        return 0
    evals: Dict[int, Dict[str, int]] = {}

    def M(k: int) -> int:
        if k not in evals:
            evals[k] = m_of_k(k, outgoing, a.workers)
            print(json.dumps(evals[k]), file=sys.stderr, flush=True)
        return evals[k]["unrelated_pairs_with_a_shared_kgram"]
    # the minimum k with M(k) = 0 on [1, longest + 1] (M(longest + 1) = 0 by construction). M cannot grow with
    # k, so the bracket is found by doubling from 1 and then halved: the same minimum as a plain binary search
    lo, hi = 1, longest + 1
    step = 1
    while step < hi and M(step) > 0:
        lo, step = step + 1, step * 2
    hi = min(hi, step)
    while lo < hi:
        mid = (lo + hi) // 2
        if M(mid) == 0:
            hi = mid
        else:
            lo = mid + 1
    k = lo
    if k > 1:
        M(k - 1)
    M(k)
    status: Dict[str, int] = {}
    for u in units:
        status[u["status"]] = status.get(u["status"], 0) + 1
    print(json.dumps({"k": k, "rule": "minimum k with no unrelated pair sharing a k-gram (Schleimer et al. 2003, 3)",
                      "sessions_selected": len(chosen), "status": status, "sessions_used": len(ok),
                      "sessions_with_content": sum(1 for u in ok if u["n_content"]),
                      "sessions_with_outgoing": sum(1 for o in outgoing if o),
                      "content_texts": sum(u["n_content"] for u in ok), "outgoing_strings": sum(len(o) for o in outgoing),
                      "longest_outgoing_normalised": longest,
                      "unrelated_pairs_possible": sum(len(ok) - len(r) for r in _S["related"]),
                      "repos": len(by_repo), "developers": len(by_user),
                      "M": [evals[x] for x in sorted(evals)], "seconds": round(time.time() - t0)}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
