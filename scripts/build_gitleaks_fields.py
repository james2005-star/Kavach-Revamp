#!/usr/bin/env python3
"""Copy, unchanged, the fields of gitleaks' default config that decide whether a regex match is a
finding: per rule `entropy`, `keywords` and `allowlists`; and the global allowlist's `regexes`,
`stopwords` and `paths`. Source: gitleaks default config (MIT), a local copy of
https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml.

    python scripts/build_gitleaks_fields.py <gitleaks.toml> kavach/data/gitleaks_fields.json

Rules copied: `curl-auth-header` (with its regex), and every gitleaks rule that an active Kavach
VAULT-CONTENT rule already uses with the SAME regex (the rule registry names the gitleaks id).

One thing is NOT copied: an allowlist regex that is itself a key-shaped literal (it matches the
rule's own regex; gitleaks lists a few published example keys this way). The repository must hold no
key-shaped string. The number left out is written per rule as `omitted_key_shaped_literals`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from kavach import rule_registry  # noqa: E402
from kavach.ministers import gitleaks  # noqa: E402

OWN_REGEX = ("curl-auth-header",)       # rules whose regex is taken from gitleaks here (not in the registry)


def main(src: str, dst: str) -> int:
    raw = open(src, "rb").read()
    doc = tomllib.loads(raw.decode("utf-8"))
    by_id = {r["id"]: r for r in doc["rules"]}
    wanted = {}
    for entry in rule_registry.load():
        if entry["status"] == "retired" or not entry["id"].startswith("VAULT-CONTENT:") or "pattern" not in entry:
            continue
        for s in entry["sources"]:
            if s["type"] == "gitleaks" and s["id"] in by_id and by_id[s["id"]]["regex"] == entry["pattern"]["regex"]:
                wanted[s["id"]] = by_id[s["id"]]
    for rid in OWN_REGEX:
        wanted[rid] = by_id[rid]
    rules = {}
    for rid in sorted(wanted):
        r = wanted[rid]
        own = re.compile(gitleaks.go_to_python(r["regex"]))
        allowlists, omitted = [], 0
        for a in r.get("allowlists", []):
            a = dict(a)
            kept = []
            for rx in a.get("regexes", []):
                if own.fullmatch(rx) or own.search(rx):
                    omitted += 1
                else:
                    kept.append(rx)
            if "regexes" in a:
                a["regexes"] = kept
            allowlists.append(a)
        out = {"entropy": r.get("entropy"), "keywords": r.get("keywords", []), "allowlists": allowlists,
               "regex_sha256": hashlib.sha256(r["regex"].encode()).hexdigest()}
        if rid in OWN_REGEX:
            out["regex"] = r["regex"]
        if omitted:
            out["omitted_key_shaped_literals"] = omitted
        rules[rid] = out
    g = doc["allowlist"]
    data = {"source": "gitleaks default config (MIT), config/gitleaks.toml, https://github.com/gitleaks/gitleaks",
            "minVersion": doc.get("minVersion"), "toml_sha256": hashlib.sha256(raw).hexdigest(),
            "global_allowlist": {"regexes": g.get("regexes", []), "stopwords": g.get("stopwords", []),
                                 "paths": g.get("paths", [])},
            "rules": rules}
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("wrote", dst, len(rules), "rules")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
