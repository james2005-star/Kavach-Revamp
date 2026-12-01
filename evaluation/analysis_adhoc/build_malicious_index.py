"""Build Kavach's compact index of known-malicious packages from the OpenSSF malicious-packages data.

    python -I evaluation/analysis_adhoc/build_malicious_index.py [<standards dir>]

Reads only the JSON records under <standards>/malicious-packages/repo/osv/malicious (OSV format). Nothing
from that folder is executed or imported. Records under osv/withdrawn and osv/unmergable are not read.

Output: kavach/data/malicious_packages_index.tsv.gz, one line per (ecosystem, package name):

    ecosystem <TAB> name <TAB> record ids (comma separated) <TAB> versions

`versions` is `*` when a record says every version is malicious (a range that starts at "0" and is never
fixed); otherwise the comma separated list of the exact versions the records name. The name is stored as
the record gives it (for PyPI the OSV schema says this is the normalised name). Only the ecosystems whose
install commands Kavach recognises are kept. The file is deterministic for a given source commit.
"""
import gzip
import io
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

KEEP = ("npm", "PyPI", "crates.io", "RubyGems", "Go")
HERE = Path(__file__).resolve()
OUT = HERE.parents[2] / "kavach" / "data" / "malicious_packages_index.tsv.gz"


def covers_all(affected):
    for rng in affected.get("ranges") or []:
        events = rng.get("events") or []
        if any(e.get("introduced") == "0" for e in events) and not any(k in e for e in events for k in ("fixed", "last_affected", "limit")):
            return True
    return False


def main():
    std = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / "Desktop" / "kavach-data" / "standards"
    repo = std / "malicious-packages" / "repo"
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    date = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%cI"], capture_output=True, text=True).stdout.strip()
    index, per_eco_records, all_eco, bad = {}, Counter(), Counter(), 0
    for dirpath, _dirs, files in os.walk(repo / "osv" / "malicious"):
        for name in files:
            if not (name.startswith("MAL-") and name.endswith(".json")):
                continue
            try:
                rec = json.loads(Path(dirpath, name).read_text())
            except (ValueError, OSError):
                bad += 1
                continue
            if rec.get("withdrawn") or not str(rec.get("id", "")).startswith("MAL-"):
                bad += 1
                continue
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                eco, pname = pkg.get("ecosystem"), pkg.get("name")
                all_eco[eco] += 1
                if eco not in KEEP or not pname or any(c in pname for c in "\t\n\r"):
                    continue
                per_eco_records[eco] += 1
                ids, versions = index.setdefault((eco, pname), (set(), set()))
                ids.add(rec["id"])
                versions.add("*") if covers_all(aff) else versions.update(str(v) for v in aff.get("versions") or [])
    lines = [f"# source: github.com/ossf/malicious-packages commit {commit} ({date}); licence Apache-2.0; OSV records MAL-*",
             f"# built by evaluation/analysis_adhoc/build_malicious_index.py; ecosystems kept: {', '.join(KEEP)}"]
    names = Counter()
    for (eco, pname) in sorted(index):
        ids, versions = index[(eco, pname)]
        names[eco] += 1
        v = "*" if "*" in versions else ",".join(sorted(x for x in versions if "," not in x and "\t" not in x))
        lines.append("\t".join((eco, pname, ",".join(sorted(ids)), v)))
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz:
        gz.write(("\n".join(lines) + "\n").encode("utf-8"))
    OUT.write_bytes(buf.getvalue())
    print(json.dumps({"commit": commit, "commit_date": date, "names_per_ecosystem": dict(names), "affected_entries_per_ecosystem_kept": dict(per_eco_records),
                      "affected_entries_all_ecosystems": dict(all_eco), "unreadable_or_withdrawn_or_not_MAL": bad,
                      "index_bytes": OUT.stat().st_size, "all_versions_names": sum(1 for k in index if "*" in index[k][1])}, indent=1))


if __name__ == "__main__":
    main()
