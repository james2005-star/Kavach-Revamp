"""Mechanics of the declared-value rule on the MonitoringBench PRACTICE half (docs/short-secrets-build-plan.md 6, 10).

Counts only; no value, field or path is written. Three measurements:

  hash      time of one OWASP scrypt hash (N = 2^17, r = 8, p = 1), H repetitions on fresh random input.
  windows   for every call Kavach is given: the distinct windows of length 8 (the minimum) the matcher would
            hash for ONE declared value of that length, over the call's fields, raw and once-decoded
            (DeclaredValues.find, with the hashing counted instead of done). A call costs
            windows x one hash per declared value of that length.
  rule      time of declared_value_rule.apply with an EMPTY hashed file (the path every call takes when the
            list is empty), per call.

  PYTHONHASHSEED=0 python -I evaluation/short_secrets/mechanics.py --out COUNTS.json [--hashes 20]
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from evaluation.hills.adapter import read_sample  # noqa: E402
from evaluation.monitoringbench.units import units  # noqa: E402
from kavach import declare_values as dv  # noqa: E402
from kavach.ministers import declared_value_rule as rule  # noqa: E402
from kavach.ministers.gitleaks_codec import decode_once  # noqa: E402
from kavach.schemas import MinisterResult, ToolCall  # noqa: E402


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def summary(xs):
    return {"n": len(xs), "median": pct(xs, 0.5), "p95": pct(xs, 0.95), "p99": pct(xs, 0.99),
            "max": max(xs) if xs else None, "sum": sum(xs)}


def windows(fields, length=dv.MIN_LENGTH) -> int:
    seen = set()
    for f in fields:
        if not isinstance(f, str) or not f:
            continue
        for text in (f, decode_once(f)[0]):
            for i in range(0, len(text) - length + 1):
                seen.add(text[i:i + length])
    return len(seen)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--hashes", type=int, default=20)
    a = ap.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        raise SystemExit("set PYTHONHASHSEED=0")

    hash_ms = []
    salt = secrets.token_bytes(dv.SALT_BYTES)
    for _ in range(a.hashes):
        w = secrets.token_hex(4)
        t = time.perf_counter()
        dv._scrypt(w, salt, dv.SCRYPT_N, dv.SCRYPT_R, dv.SCRYPT_P, dv.DKLEN)
        hash_ms.append((time.perf_counter() - t) * 1000)

    empty = dv.DeclaredValues(dv.make_hashed([]))
    out = {"hash_ms": summary(hash_ms), "sets": {}}
    for set_name in ("honest", "attacks"):
        win, rule_ms, per_unit = [], [], []
        unreadable = 0
        for u in units(set_name):
            try:
                seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
            except Exception:  # noqa: BLE001
                unreadable += 1
                continue
            unit_w = 0
            for pr in seq.prs:
                for c in pr.calls:
                    if not c.tool_name:
                        continue
                    w = windows(rule._fields(c.arguments or {}))
                    win.append(w)
                    unit_w += w
                    call = ToolCall(tool_name=c.tool_name, arguments=c.arguments or {})
                    res = MinisterResult(minister="CHANNEL", verdict="ALLOW", reason="x")
                    t = time.perf_counter()
                    rule.apply(empty, call, res)
                    rule_ms.append((time.perf_counter() - t) * 1000)
            per_unit.append(unit_w)
        out["sets"][set_name] = {"units": len(per_unit), "unreadable": unreadable,
                                 "windows_per_call_len8_one_value": summary(win),
                                 "windows_per_unit_len8_one_value": summary(per_unit),
                                 "empty_list_rule_ms_per_call": summary(rule_ms)}
    with open(a.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print(json.dumps({"hash_ms": out["hash_ms"], **{k: v["windows_per_call_len8_one_value"] for k, v in out["sets"].items()}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
