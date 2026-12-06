"""Proposed registry entries for the switch-off helper (one per evaluable Sigma rule), from the engine's catalogue.

    ~/Desktop/Kavach-Revamp/.venv/bin/python tools/build_registry_entries.py

Writes docs/new-executor-registry-entries.json. This file is a proposal; kavach/data/rule_registry.json is not
touched here (its owner loads these entries).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kavach.sigma import engine  # noqa: E402



def main() -> int:
    doc = json.loads((ROOT / "kavach/data/sigma_linux_macos.json").read_text())
    raw = {r["id"]: r for r in doc["rules"]}
    used, skipped = engine.catalogue()
    lv = engine.config()["level_verdict"]
    test_text = (ROOT / "tests/test_new_executor.py").read_text()
    entries = []
    for r in used:
        y = raw[r.id]
        tech = sorted(t[7:].upper() for t in y["tags"] if t.startswith("attack.t") and t[8:9].isdigit())
        entries.append({
            "id": engine.RULE_PREFIX + r.id, "minister": r.owner, "kind": "detection", "class": "sigma",
            "asserts": f"Sigma rule '{r.title}' as written, on events from the new readers ({r.kind})",
            "status": "active", "outcome": "NEW",
            "sources": [{"source": "SigmaHQ rules (Detection Rule License 1.1)", "type": "sigma", "id": r.id,
                         "name": r.title, "where": f"{y['path']} @ {doc['commit'][:8]}; level {r.level}; status "
                         f"{r.status}; author {y.get('author')}", "support": json.dumps(y["detection"])[:2000]}],
            "standard_ids": tech, "attack_tactics": list(r.tactics), "sigma_level": r.level, "sigma_status": r.status,
            "logsource": y["logsource"], "event_kind": r.kind, "fields_never_yielded": list(r.unknown_fields),
            "verdict_policy": f"coded: {lv.get(r.level, 'ESCALATE')}",
            "history": {"derivation_recorded_in_repo": {"kind": "external-source", "corpus_derived": False,
                        "corpus_ids": [], "note": "Run as written by the Sigma engine (docs/new-executor-plan.md); "
                        "verdict from the rule's level by the owner's mapping (kavach/data/sigma_config.json)."}},
            "introduced": {"date": "2026-12-06", "branch": "new-executor"},
            "tests": {"file": "tests/test_new_executor.py", "covered": r.id in test_text},
            "falsepositives": y.get("falsepositives"),
        })
    out = {"about": "Proposed registry entries, new-only EXECUTOR engine (branch new-executor). One entry per "
                    "evaluable Sigma Linux/macOS rule; `not_evaluable` lists the others with the reason.",
           "sigma_commit": doc["commit"], "summary": engine.summary(), "entries": entries,
           "not_evaluable": list(skipped)}
    (ROOT / "docs/new-executor-registry-entries.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(len(entries), "entries;", len(skipped), "not evaluable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
