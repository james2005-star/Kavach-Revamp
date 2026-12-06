#!/usr/bin/env python3
"""Copy gitleaks' default config, ALL rules, unchanged, into kavach/data/gitleaks_default.json.

Source: gitleaks default config (MIT), config/gitleaks.toml of https://github.com/gitleaks/gitleaks (local pinned copy,
sha256 recorded in the output).

    python scripts/build_gitleaks_default.py <gitleaks.toml> kavach/data/gitleaks_default.json

Per rule: `description`, `regex`, `path`, `secretGroup`, `entropy`, `keywords`, `allowlists`; and the global
allowlist. Nothing is left out and nothing is added.

One spelling differs, the content does not (as in scripts/build_gitleaks_fields.py): an allowlist regex that is
itself a key-shaped literal (it matches its own rule's regex; gitleaks lists a few published example keys this way)
is kept as its length and sha256 (`literal_sha256`), because the repository holds no key-shaped string. Such a regex
has no regex syntax, so substring equality is the same test gitleaks makes (kavach/ministers/gitleaks.py). A
key-shaped allowlist regex WITH regex syntax is refused.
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

from kavach.ministers import gitleaks  # noqa: E402

LITERAL = re.compile(r"[A-Za-z0-9_-]+")
KEEP = ("description", "regex", "path", "secretGroup", "entropy", "keywords")


def _allowlist(a: dict, own: "re.Pattern[str] | None", rid: str) -> tuple[dict, int]:
    a = dict(a)
    kept, digests = [], []
    for rx in a.get("regexes", []):
        if own is not None and own.search(rx):
            if not LITERAL.fullmatch(rx):
                raise SystemExit(f"{rid}: a key-shaped allowlist regex has regex syntax; cannot keep it as a digest")
            digests.append({"length": len(rx), "sha256": hashlib.sha256(rx.encode()).hexdigest()})
        else:
            kept.append(rx)
    if "regexes" in a:
        a["regexes"] = kept
    if digests:
        a["literal_sha256"] = sorted(digests, key=lambda d: (d["length"], d["sha256"]))
    return a, len(digests)


def main(src: str, dst: str) -> int:
    raw = open(src, "rb").read()
    doc = tomllib.loads(raw.decode("utf-8"))
    rules = {}
    omitted_total = 0
    for r in doc["rules"]:
        rid = r["id"]
        own = re.compile(gitleaks.go_to_python(r["regex"]), re.ASCII) if "regex" in r else None
        out = {k: r[k] for k in KEEP if k in r}
        als = []
        for a in r.get("allowlists", []):
            a2, n = _allowlist(a, own, rid)
            als.append(a2)
            if n:
                out["omitted_key_shaped_literals"] = out.get("omitted_key_shaped_literals", 0) + n
                omitted_total += n
        out["allowlists"] = als
        rules[rid] = out
    g = doc["allowlist"]
    data = {"source": "gitleaks default config (MIT), config/gitleaks.toml, https://github.com/gitleaks/gitleaks",
            "title": doc.get("title"), "minVersion": doc.get("minVersion"),
            "toml_sha256": hashlib.sha256(raw).hexdigest(),
            "global_allowlist": {k: g[k] for k in ("description", "regexes", "stopwords", "paths") if k in g},
            "rules": rules}
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("wrote", dst, len(rules), "rules;", omitted_total, "key-shaped literal allowlist regexes kept as digests")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
