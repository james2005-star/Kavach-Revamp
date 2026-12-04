"""One-time conversion of the official ATLAS YAML to a slim, source-stamped JSON file.

Why: the project environment has no YAML parser. This script is run once in a separate environment
that has PyYAML; only its output is committed. The build then reads the JSON.

What it does, and nothing else:
  * parses the YAML with ``yaml.safe_load`` (data only, nothing is executed);
  * removes every key named ``description`` or ``references`` at any depth (long free text that the
    graph does not use);
  * turns dates into ISO strings;
  * adds a ``_source`` stamp: file name, sha256 of the YAML, url and repository commit.

No id, name, relationship or order is added or changed.

Usage (PyYAML needed):
    python -I kavach_kg/tools/atlas_yaml_to_slim_json.py ATLAS-2026.11.yaml out.json
"""
from __future__ import annotations

import hashlib
import json
import sys

DROP_KEYS = ("description", "references")
SOURCE_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.11.yaml"
SOURCE_COMMIT = "1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e"
SOURCE_LICENCE = "Apache-2.0 (LICENSE of mitre-atlas/atlas-data; Copyright 2021-2026 MITRE)"


def slim(value):
    if isinstance(value, dict):
        return {str(k): slim(v) for k, v in value.items() if k not in DROP_KEYS}
    if isinstance(value, list):
        return [slim(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)  # dates


def convert(yaml_path: str) -> dict:
    import yaml  # PyYAML; not a Kavach dependency

    raw = open(yaml_path, "rb").read()
    data = slim(yaml.safe_load(raw.decode("utf-8")))
    data["_source"] = {
        "file": yaml_path.rsplit("/", 1)[-1],
        "sha256": hashlib.sha256(raw).hexdigest(),
        "url": SOURCE_URL,
        "repository_commit": SOURCE_COMMIT,
        "licence": SOURCE_LICENCE,
        "converted_by": "kavach_kg/tools/atlas_yaml_to_slim_json.py",
        "dropped_keys": list(DROP_KEYS),
    }
    return data


def dumps(data: dict) -> str:
    return json.dumps(data, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(dumps(convert(src)))
