"""Compile the pinned SigmaHQ Linux and macOS rules into kavach/data/sigma_linux_macos.json.

Run with a Python that has PyYAML (the project venv does not; the system python3 does):

    python3 tools/build_sigma_rules.py

Source: SigmaHQ/sigma shallow clone at ddf1d4f87fd283513ac1dbf7e178c8a4064047df (kavach-data/standards/sigma,
PROVENANCE.txt), folders rules/linux and rules/macos (280 files). Licence: Detection Rule License 1.1, which asks
that the rule's attribution is kept: each entry keeps id, title, author, date, path and the file's sha256.
Nothing in a rule is changed: the detection block is copied as YAML parses it. ATT&CK tactics of technique tags
are looked up in enterprise-attack.json (v20.1) for rules that carry technique tags only.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
STANDARDS = Path(os.path.expanduser("~/Desktop/kavach-data/standards"))
SIGMA = STANDARDS / "sigma"
PINNED = "ddf1d4f87fd283513ac1dbf7e178c8a4064047df"
OUT = ROOT / "kavach/data/sigma_linux_macos.json"


def technique_tactics() -> dict:
    """ATT&CK technique id (lower case, e.g. t1059.004) -> sorted tactic short names (kill_chain_phases)."""
    data = json.loads((STANDARDS / "enterprise-attack.json").read_text())
    out = {}
    for o in data["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if ext:
            out[ext.lower()] = sorted({p["phase_name"] for p in o.get("kill_chain_phases", [])
                                       if p.get("kill_chain_name") == "mitre-attack"})
    return out


def _plain(v):
    """YAML dates and other scalars as strings, so the JSON is stable."""
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return str(v)


def main() -> int:
    head = subprocess.run(["git", "-C", str(SIGMA), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != PINNED:
        sys.exit(f"Sigma clone is at {head!r}, not the pinned {PINNED}")
    tactics = technique_tactics()
    rules = []
    for f in sorted(glob.glob(str(SIGMA / "rules/linux/**/*.yml"), recursive=True)
                    + glob.glob(str(SIGMA / "rules/macos/**/*.yml"), recursive=True)):
        raw = Path(f).read_bytes()
        y = yaml.safe_load(raw.decode("utf-8"))
        tags = [str(t) for t in y.get("tags") or []]
        tech = sorted({t[7:] for t in tags if t.startswith("attack.t") and t[8:9].isdigit()})
        rules.append({
            "id": y["id"], "title": y.get("title"), "status": y.get("status"), "level": y.get("level"),
            "author": y.get("author"), "date": _plain(y.get("date")), "modified": _plain(y.get("modified")),
            "path": f[len(str(SIGMA)) + 1:], "sha256": hashlib.sha256(raw).hexdigest(),
            "logsource": _plain(y.get("logsource") or {}), "tags": tags,
            "technique_tactics": {t: tactics.get(t, []) for t in tech},
            "falsepositives": _plain(y.get("falsepositives") or []),
            "detection": _plain(y.get("detection") or {}),
            "description": y.get("description"),
        })
    doc = {"source": "SigmaHQ/sigma", "commit": head, "licence": "Detection Rule License 1.1",
           "folders": ["rules/linux", "rules/macos"], "attack": "enterprise-attack.json v20.1",
           "n_rules": len(rules), "rules": rules}
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(f"{len(rules)} rules -> {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
