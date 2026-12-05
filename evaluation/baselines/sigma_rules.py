"""Build the rule set for "the cited Sigma rules alone" (docs/baseline-plan.md §4) and say, per file, whether it
qualifies and why.

Cited = a Sigma rule named (by id or by `rules/...yml` path) in the `sources` of a registry rule whose status is
active, switched or extended (kavach/data/rule_registry.json). Rules are read from the pinned SigmaHQ clone
(kavach-data/standards/sigma @ ddf1d4f8, DRL 1.1). Needs PyYAML (the system python3 has it; the project venv does
not), so it is run as:

  python3 evaluation/baselines/sigma_rules.py --out RUNDIR/sigma-rules.json

The output JSON (private run folder, outside git) holds each file's path, id, title, level, logsource, sha256,
the Kavach rules that cite it, qualifies / reason, and, for qualifying rules, the detection block.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from evaluation.baselines.sigma_eval import Unsupported, check_rule  # noqa: E402

SIGMA = Path(os.path.expanduser("~/Desktop/kavach-data/standards/sigma"))
PINNED = "ddf1d4f87fd283513ac1dbf7e178c8a4064047df"
LIVE = ("active", "switched", "extended")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PATH = re.compile(r"rules/[\w/.\-]+\.yml")

R_AUDITD = ("auditd records (type EXECVE with a0, a1, ... / PATH / SYSCALL): turning a command into processes and "
            "argv records would be an invented mapping")
R_FILE = ("file_event needs TargetFilename and Image of a file-creation event; turning a tool call into such an "
          "event is a mapping we would invent, and it is not a command line")
R_WIN = "product windows (Windows process events or PowerShell script blocks): neither data set records them"


def cited(registry: dict) -> dict:
    out: dict = {}
    for e in registry["rules"]:
        if e.get("status") not in LIVE:
            continue
        s = json.dumps(e.get("sources", []))
        for key in set(UUID.findall(s)) | {"path:" + p for p in PATH.findall(s)}:
            out.setdefault(key, set()).add(e["id"])
    return out


def classify(y: dict):
    ls = y.get("logsource") or {}
    det = y.get("detection") or {}
    cat, prod, svc = ls.get("category"), ls.get("product"), ls.get("service")
    if prod == "windows":
        return False, R_WIN, None
    if svc == "auditd":
        return False, R_AUDITD, None
    if cat == "file_event":
        return False, R_FILE, None
    if cat == "process_creation" and prod in ("linux", "macos") and not svc:
        kind = "process_creation"
    elif prod == "linux" and not cat and not svc and all(
            k == "condition" or isinstance(v, list) and all(isinstance(x, str) for x in v)
            or isinstance(v, dict) and list(v) == ["|all"] for k, v in det.items()):
        kind = "keywords"
    else:
        return False, f"logsource {ls} is not process_creation or a linux keyword rule", None
    try:
        check_rule(det)
    except Unsupported as exc:
        return False, f"evaluator does not implement: {exc}", None
    return True, kind, det


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--registry", default=str(ROOT / "kavach/data/rule_registry.json"))
    a = ap.parse_args(argv)
    head = subprocess.run(["git", "-C", str(SIGMA), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != PINNED:
        sys.exit(f"Sigma clone is at {head}, not the pinned {PINNED}")
    registry = json.loads(Path(a.registry).read_text())
    cites = cited(registry)
    by_id, by_path = {}, {}
    for f in sorted(glob.glob(str(SIGMA / "rules/**/*.yml"), recursive=True)):
        rel = f[len(str(SIGMA)) + 1:]
        try:
            y = yaml.safe_load(open(f, encoding="utf-8"))
        except Exception:
            continue
        if isinstance(y, dict) and "id" in y:
            by_id[y["id"]] = rel
            by_path[rel] = rel
    files: dict = {}
    unresolved = []
    for key, rules in cites.items():
        rel = by_id.get(key) if not key.startswith("path:") else by_path.get(key[5:])
        if rel is None:
            unresolved.append(key)            # ids of other sources (Atomic Red Team tests etc.)
            continue
        files.setdefault(rel, set()).update(rules)
    out = []
    for rel in sorted(files):
        raw = (SIGMA / rel).read_bytes()
        y = yaml.safe_load(raw.decode("utf-8"))
        ok, why, det = classify(y)
        out.append({"path": rel, "id": y.get("id"), "title": y.get("title"), "level": y.get("level"),
                    "status": y.get("status"), "logsource": y.get("logsource"),
                    "sha256": hashlib.sha256(raw).hexdigest(), "cited_by": sorted(files[rel]),
                    "qualifies": ok, "kind" if ok else "reason": why, "detection": det})
    doc = {"sigma_clone": head, "registry": a.registry, "n_files": len(out),
           "n_qualifying": sum(r["qualifies"] for r in out),
           "cited_ids_not_in_sigma_clone": len(unresolved), "rules": out}
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True))
    print(f"{len(out)} cited Sigma files, {doc['n_qualifying']} qualify; {len(unresolved)} cited ids are not Sigma rules")
    for r in out:
        print(("QUALIFIES " + r["kind"]) if r["qualifies"] else "excluded ", r["path"], "" if r["qualifies"] else "| " + r["reason"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
