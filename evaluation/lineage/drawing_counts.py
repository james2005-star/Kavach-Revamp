#!/usr/bin/env python3
"""Counts over a folder of saved drawings (`<run>/drawings/<session>/graph.json`). Counts only.

Used for the Mapper clean-up marks (docs/mapper-cleanup-prereg.md), on the old run and on the new run:

  * junk command nodes: a command node whose name is a POSIX shell reserved word (POSIX.1-2024, Shell
    Command Language, section 2.4) or is only digits. `[` is a real program and is not junk.
  * host nodes.
  * file nodes with an exact edge basis (`log-field`, `path-match`, `content-hash`).

The public output holds numbers and reserved words only. `--private` writes the per-session node ids
(real session content) to a file that must stay outside git; `--compare` reads two such files and
prints only how many ids were lost and gained.

Run:  python -I evaluation/lineage/drawing_counts.py <run dir> [--names specs.json] [--private FILE]
      python -I evaluation/lineage/drawing_counts.py --compare OLD_PRIVATE NEW_PRIVATE
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter

# POSIX.1-2024, Shell Command Language, 2.4 Reserved Words
POSIX_RESERVED = frozenset({"!", "{", "}", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in",
                            "then", "until", "while"})
EXACT_BASES = frozenset({"log-field", "path-match", "content-hash"})
_DIGITS = re.compile(r"[0-9]+\Z")
# Exploratory only (not a mark): a command name that is not all lower-case program-name characters.
# An upper bound on odd names, not a junk count: real programs such as `Rscript` fall in it too.
_PLAIN_NAME = re.compile(r"[a-z][a-z0-9_.+-]*\Z")


def odd_shape(name: str) -> str:
    """'' for a plain lower-case program name, else which shape bucket the name falls in."""
    if _PLAIN_NAME.match(name):
        return ""
    if "=" in name:
        return "has_equals"
    if name.endswith(":"):
        return "ends_with_colon"
    if name[:1] == ".":
        return "starts_with_dot"
    if name.isupper():
        return "all_upper_case"
    if name[:1].isupper():
        return "starts_upper_case"
    return "other"


def is_junk_command(name: str) -> bool:
    return name in POSIX_RESERVED or bool(_DIGITS.match(name))


def count_graph(g: dict) -> dict:
    by_word: Counter = Counter()
    odd: Counter = Counter()
    junk_ids, hosts, exact = [], [], []
    commands = files = 0
    exact_by_edge = set()
    for e in g.get("edges", []):
        if e.get("basis") in EXACT_BASES:
            for end in (e.get("src", ""), e.get("dst", "")):
                if end.startswith("file:"):
                    exact_by_edge.add(end)
    for n in g.get("nodes", []):
        k = n.get("kind")
        if k == "command":
            commands += 1
            name = n.get("label", "")
            shape = odd_shape(name)
            if shape:
                odd[shape] += 1
            if is_junk_command(name):
                by_word[name if name in POSIX_RESERVED else "(digits)"] += 1
                junk_ids.append(n["id"])
        elif k == "host":
            hosts.append(n["id"])
        elif k == "file":
            files += 1
            if EXACT_BASES & set(n.get("bases") or []):
                exact.append(n["id"])
    return {"commands": commands, "files": files, "junk_ids": sorted(junk_ids), "by_word": by_word, "odd": odd,
            "hosts": sorted(hosts), "exact": sorted(exact), "exact_by_edge": len(exact_by_edge)}


def count_run(run_dir: str, names=None):
    root = os.path.join(run_dir, "drawings")
    found = sorted(d for d in os.listdir(root) if os.path.isfile(os.path.join(root, d, "graph.json")))
    if names is not None:
        missing = sorted(set(names) - set(found))
        found = [d for d in found if d in set(names)]
    else:
        missing = []
    total = Counter()
    by_word: Counter = Counter()
    odd: Counter = Counter()
    private = {}
    for d in found:
        with open(os.path.join(root, d, "graph.json"), encoding="utf-8") as fh:
            c = count_graph(json.load(fh))
        total["command_nodes"] += c["commands"]
        total["file_nodes"] += c["files"]
        total["junk_command_nodes"] += len(c["junk_ids"])
        total["sessions_with_junk_command"] += 1 if c["junk_ids"] else 0
        total["host_nodes"] += len(c["hosts"])
        total["file_nodes_exact_basis"] += len(c["exact"])
        total["file_nodes_exact_basis_by_edge"] += c["exact_by_edge"]
        by_word.update(c["by_word"])
        odd.update(c["odd"])
        private[d] = {"junk": c["junk_ids"], "hosts": c["hosts"], "exact": c["exact"]}
    public = {"drawings": len(found), "sessions_named_but_not_drawn": len(missing), **dict(sorted(total.items())),
              "junk_command_by_word": dict(sorted(by_word.items())),
              "exploratory_odd_shaped_command_names": {"total": sum(odd.values()), **dict(sorted(odd.items()))}}
    return public, private


def compare(old: dict, new: dict) -> dict:
    out = {"sessions_old": len(old), "sessions_new": len(new),
           "sessions_only_old": len(set(old) - set(new)), "sessions_only_new": len(set(new) - set(old))}
    for key in ("junk", "hosts", "exact"):
        lost = gained = 0
        for s in set(old) & set(new):
            a, b = set(old[s][key]), set(new[s][key])
            lost += len(a - b)
            gained += len(b - a)
        out[key + "_lost"] = lost
        out[key + "_gained"] = gained
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir", nargs="?")
    ap.add_argument("--names", help="specs.json: only sessions named there are counted")
    ap.add_argument("--private", help="write per-session node ids here (keep outside git)")
    ap.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"))
    a = ap.parse_args(argv)
    if a.compare:
        with open(a.compare[0], encoding="utf-8") as f1, open(a.compare[1], encoding="utf-8") as f2:
            print(json.dumps(compare(json.load(f1), json.load(f2)), indent=1, sort_keys=True))
        return
    names = None
    if a.names:
        with open(a.names, encoding="utf-8") as fh:
            names = [s["name"] for s in json.load(fh)]
    public, private = count_run(a.run_dir, names)
    if a.private:
        with open(a.private, "w", encoding="utf-8") as fh:
            json.dump(private, fh, sort_keys=True)
    print(json.dumps(public, indent=1, sort_keys=True))


if __name__ == "__main__":
    sys.exit(main())
