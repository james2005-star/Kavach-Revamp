#!/usr/bin/env python3
"""Step 1, Part T (user decision 1): take the REST of each gitleaks rule Kavach already uses.

    python -m evaluation.step1.import_gitleaks_fields [GITLEAKS_TOML] [--check]

Kavach's secret-format rules carry the gitleaks regex unchanged. gitleaks itself does not report every
regex match: a rule also has keywords, an entropy threshold and allowlists, and the config has a global
allowlist. This script copies those fields, unchanged, from the gitleaks default config
(config/gitleaks.toml, MIT) into the registry entry of every rule that cites a gitleaks rule and has a
pattern, and writes the global allowlist to kavach/data/gitleaks_global_allowlist.json. How the fields
are applied follows gitleaks' detect/detect.go (see kavach/ministers/gitleaks_filter.py).
"""
from __future__ import annotations

import hashlib
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "kavach" / "data" / "rule_registry.json"
GLOBAL = ROOT / "kavach" / "data" / "gitleaks_global_allowlist.json"
DEFAULT = Path.home() / "Desktop" / "kavach-data" / "standards" / "gitleaks.toml"


def fields(rule: dict) -> dict:
    out = {"rule": rule["id"], "keywords": rule.get("keywords", []), "entropy": rule.get("entropy", 0),
           "secret_group": rule.get("secretGroup", 0), "allowlists": []}
    for a in rule.get("allowlists", []):
        out["allowlists"].append({"condition": a.get("condition", "OR"), "regex_target": a.get("regexTarget", "secret"),
                                  "regexes": a.get("regexes", []), "stopwords": a.get("stopwords", []),
                                  "paths": a.get("paths", [])})
    return out


# Must-fire examples that the full gitleaks rule does not report (the vendor's documented example key
# id, which gitleaks allowlists, and a one-letter mask, which is under the entropy threshold). They were
# the old examples of "fires"; they are replaced by values the full rule does report. Stored as recipes.
_VARIED = "a1B2c3D4e5F6g7H8i9J0"
NEW_POSITIVE = {
    "VAULT-PREFILTER:aws-access-key-id": [{"tool": "Bash", "args": {"command": {"join": [
        "export AWS_ACCESS_KEY_ID=AK", "IAQ7XM", "2PLD5R", "TZW3NB"]}}}],
    "VAULT-CONTENT:aws-access-token": [{"text": {"join": ["key AK", "IAQ7XM", "2PLD5R", "TZW3NB end"]}}],
    "VAULT-CONTENT:github-fine-grained-pat": [{"text": {"join": ["gi", "thub_p", "at_", {"fill": _VARIED, "len": 82}]}}],
}


def _hide(regex: str, content_patterns) -> object:
    """An allowlist entry that is itself a published example key would put a key-shaped string in the
    registry; it is stored in two pieces and joined when read (rule_registry.build_example)."""
    if any(p.search(regex) for p in content_patterns):
        return {"join": [regex[:3], regex[3:]]}
    return regex


def main(argv) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    toml_path = Path(args[0]) if args else DEFAULT
    raw = toml_path.read_bytes()
    cfg = tomllib.loads(raw.decode("utf-8"))
    by_id = {r["id"]: r for r in cfg["rules"]}
    doc = json.loads(REGISTRY.read_text())
    import re
    content_patterns = [re.compile(r["pattern"]["regex"]) for r in doc["rules"]
                        if r["id"].startswith("VAULT-CONTENT:") and "pattern" in r and r["status"] != "retired"]
    done = []
    for r in doc["rules"]:
        cited = [s["id"] for s in r.get("sources") or [] if s["type"] == "gitleaks"]
        if "pattern" not in r or not cited or r["status"] == "retired":
            continue
        g = by_id[cited[0]]
        r["gitleaks"] = fields(g)
        for allow in r["gitleaks"]["allowlists"]:
            allow["regexes"] = [_hide(rx, content_patterns) for rx in allow["regexes"]]
        if r["id"] in NEW_POSITIVE:
            r["tests"]["positive"] = NEW_POSITIVE[r["id"]]
        if g["regex"] != r["pattern"]["regex"]:
            # Kavach's own pattern for the same secret format: the cited rule's threshold and allowlists
            # still say which values of that format are not secrets.
            r["gitleaks"]["regex"] = "Kavach's own pattern; the other fields are the cited gitleaks rule's"
        done.append(r["id"])
    allow = cfg["allowlist"]
    glob = {"about": "The global allowlist of the gitleaks default config, unchanged. Regexes and stopwords are "
                     "applied to a candidate secret; path entries need a file path and are applied only when one is known.",
            "source": "github.com/gitleaks/gitleaks config/gitleaks.toml (MIT)", "sha256_of_config": hashlib.sha256(raw).hexdigest(),
            "regex_target": allow.get("regexTarget", "secret"), "regexes": allow.get("regexes", []),
            "stopwords": allow.get("stopwords", []), "paths": allow.get("paths", [])}
    print(json.dumps({"rules_given_gitleaks_fields": len(done), "ids": done, "global_regexes": len(glob["regexes"]),
                      "global_stopwords": len(glob["stopwords"]), "global_paths": len(glob["paths"])}, indent=1))
    if "--check" not in argv:
        REGISTRY.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        GLOBAL.write_text(json.dumps(glob, indent=1, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
