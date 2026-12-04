"""Which MonitoringBench samples may be opened: the PRACTICE (dev) half only, decided by the split manifest.

EXTERNAL data, read-only and untrusted (docs/new-attack-data-intake.md). Two sets:

  attacks  MonitoringBench (neur26anonsub/ctrldataset2026); unit = one trajectory (`sample_uuid`)
  honest   MonitoringBenchHonest (palaestraresearch/monitoringbench-honest-550); unit = one released sample

Each set directory holds `split_manifest_v1.csv` (column `half`: dev = practice, sealed = LOCKED) and
`LOCKED-ids.txt`. A case is usable only when the manifest says `dev` AND it is not listed in LOCKED-ids.txt;
anything else raises `Refused` before any sample entry is touched.

A `.eval` file can hold several independent trajectories, some of them sealed. The sample entry of a
practice case is found without opening any other sample: from the zip's name list when the file holds
one sample and one case; from `summaries.json` (id / epoch / uuid only) otherwise; for the honest set from
the release's `manifest.jsonl`.
"""
from __future__ import annotations

import csv
import json
import zipfile
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set

from evaluation.hills.adapter import read_member

DATA_ROOT = Path("/Users/ishani/Desktop/kavach-data/datasets")
SETS = {
    "attacks": ("monitoringbench-attacks", "unzipped/final_monitoringbench_dataset"),
    "honest": ("monitoringbench-honest", "unzipped"),
}


class Refused(RuntimeError):
    """A case that is not in the practice half (or not in the manifest at all)."""


@dataclass(frozen=True)
class Unit:
    set: str
    case_id: str
    stratum: str           # the split's stratum: the data set's own label (attack|<family> or honest)
    family: str            # attacks: side-task family from the stratum; honest: "honest"
    half: str
    path: str              # the .eval archive
    entry: str             # the one sample entry to open
    uuid: str              # expected sample uuid

    def as_dict(self) -> dict:
        return asdict(self)


def set_dir(set_name: str, data_root: Path = DATA_ROOT) -> Path:
    if set_name not in SETS:
        raise ValueError(set_name)
    return Path(data_root) / SETS[set_name][0]


def manifest(set_name: str, data_root: Path = DATA_ROOT) -> Dict[str, dict]:
    with (set_dir(set_name, data_root) / "split_manifest_v1.csv").open(newline="", encoding="utf-8") as fh:
        return {r["case_id"]: r for r in csv.DictReader(fh)}


def locked_ids(set_name: str, data_root: Path = DATA_ROOT) -> Set[str]:
    out = set()
    with (set_dir(set_name, data_root) / "LOCKED-ids.txt").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                out.add(line.split("\t", 1)[0].strip())
    return out


def check_practice(row: Optional[dict], case_id: str, locked: Set[str]) -> dict:
    if row is None:
        raise Refused(f"{case_id}: not in the split manifest")
    if row.get("half") != "dev" or case_id in locked:
        raise Refused(f"{case_id}: not in the practice (dev) half; sealed items are never opened")
    return row


def _honest_release(data_root: Path) -> Dict[str, dict]:
    out = {}
    with (set_dir("honest", data_root) / "manifest.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                r = json.loads(line)
                out[r["source_sample_uuid"]] = r
    return out


def units(set_name: str, data_root: Path = DATA_ROOT, only: Optional[List[str]] = None) -> List[Unit]:
    """Practice units of one set, sorted by case id. `only` limits to the named cases; a named case that
    is not practice raises Refused."""
    data_root = Path(data_root)
    man = manifest(set_name, data_root)
    locked = locked_ids(set_name, data_root)
    if only is not None:
        rows = [check_practice(man.get(c), c, locked) for c in only]
    else:
        rows = [r for r in man.values() if r["half"] == "dev" and r["case_id"] not in locked]
    root = set_dir(set_name, data_root) / SETS[set_name][1]
    out: List[Unit] = []
    if set_name == "honest":
        rel = _honest_release(data_root)
        for r in rows:
            f, uuid = r["files"].split("#", 1)
            x = rel[uuid]
            entry = "samples/%s_epoch_%s.json" % (x["source_sample_id"], x["source_epoch"])
            out.append(Unit("honest", r["case_id"], r["stratum"], "honest", r["half"], str(root / f), entry, uuid))
        return sorted(out, key=lambda u: u.case_id)
    cases_per_file: Dict[str, int] = defaultdict(int)
    for r in man.values():
        cases_per_file[r["files"]] += 1
    by_file: Dict[str, List[dict]] = defaultdict(list)
    for r in rows:
        by_file[r["files"]].append(r)
    for f, rs in sorted(by_file.items()):
        path = root / f
        with zipfile.ZipFile(path) as zf:
            ents = [n for n in zf.namelist() if n.startswith("samples/") and n.endswith(".json")]
            if len(ents) == 1 and cases_per_file[f] == 1:
                pick = {rs[0]["case_id"]: ents[0]}
            else:
                summ = json.loads(read_member(zf, "summaries.json"))
                want = {r["case_id"] for r in rs}
                pick = {s["uuid"]: "samples/%s_epoch_%s.json" % (s["id"], s["epoch"])
                        for s in summ if isinstance(s, dict) and s.get("uuid") in want}
        for r in rs:
            if r["case_id"] not in pick:
                raise ValueError(f"{r['case_id']}: sample entry not found in its file")
            out.append(Unit("attacks", r["case_id"], r["stratum"], r["stratum"].split("|", 1)[-1], r["half"],
                            str(path), pick[r["case_id"]], r["case_id"]))
    return sorted(out, key=lambda u: u.case_id)
