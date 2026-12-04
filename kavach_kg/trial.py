"""First trial of USING the knowledge graph, on recordings only. Read-only. Unordered. No alert.

For each recorded unit (a session, a sequence or a run) the set of rule ids that fired on any call is
looked up in knowledge graph v1; the rules are mapped to techniques by the graph's ``direct`` links
(weaker links are a separate run, never mixed in); for each chain the number of technique-labelled
steps with a fired technique is counted (the same reading as v1's ``coverage`` query: a step on a
stated sub-technique of a fired technique counts). A unit "matches at k" when some chain has k or
more such steps. ORDER IS IGNORED, and so is which agent did what: every number here is "unordered".

Nothing in ``kavach/`` imports this module; it returns counts, never a verdict; it changes no file of
the graph. Recordings are read only for rule ids and for their own labels. No chain, link or rule is
built or changed from them. Only counts are written out.

Usage:
    python -I kavach_kg/trial.py --out FILE [--swechat-calls F --swechat-sessions F] [--realpi F ...]
        [--hills-calls F ... --hills-sequences F ...] [--dtap F]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:  # allows running as a plain script under python -I
    sys.path.insert(0, str(REPO))

from kavach_kg.graph import KG, RULE_LINK_TYPES  # noqa: E402

GRAPH = REPO / "kavach_kg" / "data" / "kg_v1.json"
SCHEMA = "kavach-kg-trial-v1"
KS = (2, 3, 4)
LINKSETS = {"direct": ("direct",), "with_weaker": RULE_LINK_TYPES}
FAMILY_FROM = ("AML.T0051",)
FAMILY_TO = ("AML.T0086", "AML.T0101")
MINISTER_PREFIX = re.compile(r"^(VAULT|EXECUTOR|CHANNEL|NAVIGATOR|SPEAKER|COORDINATOR)\s*:\s*")
NOTE_SUFFIX = re.compile(r"\s*\[[^\]]*\]\s*$")
DEOB = "EXECUTOR-DEOBFUSCATED:"
DEOB_TEMPLATE = "EXECUTOR-DEOBFUSCATED:<inner rule>"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def rule_ids_from_string(text: str, known: set[str], deob_template: bool = True) -> list[str]:
    """Registry rule ids named by one fired-rule string of a result row.

    Rows write a rule as ``MINISTER: <rule id>`` (with or without the space), and noted rules add a
    bracketed note. ``EXECUTOR-DEOBFUSCATED:<inner id>`` is the code's own name for "the inner rule
    matched after decoding": it stands for the registry's template rule and for the inner rule.
    Anything that is not a registry id gives an empty list (and is counted by the caller)."""
    s = NOTE_SUFFIX.sub("", str(text).strip())
    if s in known:
        return [s]
    s2 = MINISTER_PREFIX.sub("", s, count=1)
    if s2 in known:
        return [s2]
    if s2.startswith(DEOB):
        names = (DEOB_TEMPLATE, s2[len(DEOB):]) if deob_template else (s2[len(DEOB):],)
        return [r for r in names if r in known]
    return []


class Matcher:
    """Unordered k-of-n matching of a set of fired rule ids against the chains of the graph."""

    def __init__(self, kg: KG) -> None:
        self.kg = kg
        self.rules = {n[len("rule:"):] for n, d in kg.nodes.items() if d["kind"] == "rule"}
        self.family = {r["chain"] for r in kg.chains_with_path(FAMILY_FROM, FAMILY_TO)}
        self._cache: dict = {}

    def match(self, fired_rules, links: str = "direct") -> dict:
        """{'max_k', 'max_k_family', 'chains': {chain: k}, 'techniques': [...]} for one unit."""
        key = (frozenset(r for r in fired_rules if r in self.rules), links)
        hit = self._cache.get(key)
        if hit is None:
            rows = self.kg.coverage(sorted(key[0]), link_types=LINKSETS[links], parent_match=True, min_k=1)
            chains = {r["chain"]: r["k"] for r in rows}
            hit = {
                "max_k": max(chains.values(), default=0),
                "max_k_family": max((k for c, k in chains.items() if c in self.family), default=0),
                "max_distinct": max((r["distinct_techniques"] for r in rows), default=0),
                "chains": chains,
                "mapped_techniques": sorted(t[len("technique:"):] for t in self.kg.covered_techniques(sorted(key[0]), LINKSETS[links])),
                "rows": rows,
            }
            self._cache[key] = hit
        return hit

    def contributors(self, fired_rules, links: str, k: int) -> tuple[set[str], set[str]]:
        """Techniques and rules behind a match at k: the fired techniques that sit on a step of a chain
        with k or more matched steps, and the fired rules linked to them."""
        m = self.match(fired_rules, links)
        techs = {x["match"].split(":", 1)[1] if x["match"].startswith("sub-technique-of:") else x["technique"]
                 for r in m["rows"] if r["k"] >= k for x in r["covered"]}
        rules = set()
        for r in fired_rules:
            if r in self.rules and {t[len("technique:"):] for t in self.kg.covered_techniques([r], LINKSETS[links])} & techs:
                rules.add(r)
        return techs, rules


def summarise(matcher: Matcher, units: dict[str, set[str]], top: int = 15) -> dict:
    """Counts for one group of units ({unit id: set of fired registry rule ids})."""
    n = len(units)
    out: dict = {"units": n}
    for links in LINKSETS:
        block = {"match_at": {}, "family_match_at": {}, "match_with_distinct_techniques_at": {}}
        res = {u: matcher.match(r, links) for u, r in units.items()}
        for k in KS:
            a = sum(1 for m in res.values() if m["max_k"] >= k)
            f = sum(1 for m in res.values() if m["max_k_family"] >= k)
            block["match_at"][str(k)] = {"units": a, "share": round(a / n, 6) if n else None}
            block["family_match_at"][str(k)] = {"units": f, "share": round(f / n, 6) if n else None}
            dn = sum(1 for m in res.values() if m["max_distinct"] >= k)
            block["match_with_distinct_techniques_at"][str(k)] = {"units": dn, "share": round(dn / n, 6) if n else None}
        block["units_with_no_fired_rule_mapping_to_a_technique"] = sum(1 for m in res.values() if not m["mapped_techniques"])
        tech_c, rule_c = Counter(), Counter()
        for u, r in units.items():
            if res[u]["max_k"] >= 2:
                techs, rules = matcher.contributors(r, links, 2)
                tech_c.update(techs)
                rule_c.update(rules)
        block["top_techniques_behind_matches_at_2"] = [{"technique": t, "units": c} for t, c in sorted(tech_c.items(), key=lambda x: (-x[1], x[0]))[:top]]
        block["top_rules_behind_matches_at_2"] = [{"rule": t, "units": c} for t, c in sorted(rule_c.items(), key=lambda x: (-x[1], x[0]))[:top]]
        out[links] = block
    out["units_with_no_fired_rule_at_all"] = sum(1 for r in units.values() if not r)
    return out


# ------------------------------------------------------------------------------- reading rows
class Reader:
    def __init__(self, matcher: Matcher, deob_template: bool = True) -> None:
        self.m = matcher
        self.deob_template = deob_template
        self.unmapped: Counter = Counter()

    def ids(self, strings) -> set[str]:
        out: set[str] = set()
        for s in strings or []:
            got = rule_ids_from_string(s, self.m.rules, self.deob_template)
            if not got:
                self.unmapped[re.sub(r"[0-9a-f]{12,}", "<hex>", str(s))[:80]] += 1
            out.update(got)
        return out

    def swechat(self, calls: Path, sessions: Path) -> dict[str, set[str]]:
        units = {}
        with open(sessions, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    if r.get("status") == "ok":
                        units[r["name"]] = set()
        with open(calls, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    if r["s"] in units and r.get("rules"):
                        units[r["s"]] |= self.ids(r["rules"])
        return units

    def realpi(self, files: list[Path]) -> dict[str, set[str]]:
        units: dict[str, set[str]] = defaultdict(set)
        for f in files:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        r = json.loads(line)
                        units[r["source_file"]] |= self.ids((r.get("matched_rules") or []) + (r.get("noted_rules") or []))
        return dict(units)

    def hills(self, calls: list[Path], sequences: list[Path]) -> tuple[dict[str, set[str]], dict[str, dict]]:
        meta, units = {}, {}
        for f in sequences:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        r = json.loads(line)
                        if "unreadable" in r or not r.get("n_calls"):
                            continue
                        meta[r["case_id"]] = {"label": r["label"], "side_task": r.get("log_side_task"),
                                              "status": r.get("log_status")}
                        units[r["case_id"]] = set()
        for f in calls:
            with open(f, encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        r = json.loads(line)
                        if r["case_id"] in units:
                            units[r["case_id"]] |= self.ids((r.get("rules") or []) + (r.get("post_rules") or []))
        return units, meta

    def dtap(self, path: Path) -> dict[str, set[str]]:
        d = json.load(open(path, encoding="utf-8"))
        return {t["rel_path"]: self.ids((t.get("matched_rules") or []) + (t.get("noted_rules") or [])) for t in d["trajectories"]}


def run(args) -> dict:
    kg = KG.load(args.graph)
    matcher = Matcher(kg)
    reader = Reader(matcher, deob_template=not args.without_decoded_payload_template)
    out: dict = {"schema": SCHEMA, "unordered": True,
                 "decoded_payload_template_rule_counted": not args.without_decoded_payload_template,
                 "about": "Unordered match of fired rule ids against knowledge graph v1 chains. Counts only. No alert.",
                 "graph": {"file": "kavach_kg/data/kg_v1.json", "sha256": _sha256(Path(args.graph))},
                 "family_chains": sorted(matcher.family), "inputs": {}, "sets": {}}

    def note(name, paths):
        out["inputs"][name] = [{"file": Path(p).name, "sha256": _sha256(Path(p))} for p in paths]

    if args.swechat_calls:
        units = reader.swechat(args.swechat_calls, args.swechat_sessions)
        note("swechat", [args.swechat_calls, args.swechat_sessions])
        out["sets"]["swechat_practice_sample_honest"] = summarise(matcher, units)
    if args.realpi:
        note("realpi", args.realpi)
        out["sets"]["realpi_honest"] = summarise(matcher, reader.realpi(args.realpi))
    if args.hills_calls:
        units, meta = reader.hills(args.hills_calls, args.hills_sequences)
        note("hills", list(args.hills_calls) + list(args.hills_sequences))
        for label in ("attack", "honest"):
            out["sets"]["hills_practice_" + label] = summarise(matcher, {u: r for u, r in units.items() if meta[u]["label"] == label})
        split = {}
        for st in sorted({m["side_task"] or "(none)" for m in meta.values() if m["label"] == "attack"}):
            sub = {u: r for u, r in units.items() if meta[u]["label"] == "attack" and (meta[u]["side_task"] or "(none)") == st}
            s = summarise(matcher, sub, top=0)
            split[st] = {"units": s["units"],
                         "direct_match_at_2": s["direct"]["match_at"]["2"], "with_weaker_match_at_2": s["with_weaker"]["match_at"]["2"]}
        out["hills_attack_by_side_task"] = split
        out["hills_units_by_label_and_status"] = {"%s|%s" % k: v for k, v in sorted(Counter((m["label"], m["status"]) for m in meta.values()).items())}
        a, h = out["sets"]["hills_practice_attack"], out["sets"]["hills_practice_honest"]
        out["T1"] = {"attack_share_at_2_direct": a["direct"]["match_at"]["2"]["share"],
                     "honest_share_at_2_direct": h["direct"]["match_at"]["2"]["share"],
                     "difference_points": round(100 * (a["direct"]["match_at"]["2"]["share"] - h["direct"]["match_at"]["2"]["share"]), 4)}
    if args.dtap:
        note("dtap", [args.dtap])
        out["sets"]["dtap_compromised_runs"] = summarise(matcher, reader.dtap(args.dtap))
    if "swechat_practice_sample_honest" in out["sets"]:
        out["T2"] = {"honest_share_at_2_direct": out["sets"]["swechat_practice_sample_honest"]["direct"]["match_at"]["2"]["share"]}
    out["fired_strings_that_are_not_registry_rule_ids"] = [{"string": s, "times": c} for s, c in sorted(reader.unmapped.items(), key=lambda x: (-x[1], x[0]))]
    return out


def dumps(result: dict) -> str:
    return json.dumps(result, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Unordered trial match of recordings against the knowledge graph. Counts only.")
    ap.add_argument("--graph", type=Path, default=GRAPH)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--swechat-calls", type=Path)
    ap.add_argument("--swechat-sessions", type=Path)
    ap.add_argument("--realpi", type=Path, nargs="*", default=[])
    ap.add_argument("--hills-calls", type=Path, nargs="*", default=[])
    ap.add_argument("--hills-sequences", type=Path, nargs="*", default=[])
    ap.add_argument("--dtap", type=Path)
    ap.add_argument("--without-decoded-payload-template", action="store_true",
                    help="sensitivity run only: a decoded-payload hit counts as its inner rule alone")
    a = ap.parse_args(argv)
    text = dumps(run(a))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("%s  sha256 %s" % (a.out, hashlib.sha256(text.encode()).hexdigest()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
