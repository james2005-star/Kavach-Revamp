#!/usr/bin/env python3
"""Does the agent map see where data leaves? Compares the map of a session with a reference list of
exits made by Kavach's own accepted reading of the same recorded tool calls. Marks:
docs/mapper-exits-prereg.md. Readings only: no minister verdict is used, nothing is executed, no
service is needed.

**Reference list.** For every recorded tool call (the tool name and the arguments as the log holds
them, and the working folder the log gives):

  1. `kavach.normalize.normalize(tool, arguments)`            the Clerk: the call in the common form
  2. `kavach.actionkind.classify(tool, arguments, cwd).kind`  the action kind
  3. `kavach.ministers.channel_taint.check_provenance(wire text, fresh state)[1]`
        CHANNEL's destination reading of this one call: one record per destination-shaped value it
        would check (the same function ChannelMinister.check calls; the state is new for every call,
        so no session history and no verdict enters)
  4. for a terminal tool also `channel_taint._remote_targets(call)` (`user@host:` and ssh targets) and
     `channel_taint._terminal_outbound_values(call)` (which addresses the command can send to; the
     others are fetched from)

The call is a reference exit when its action kind is `send`, or when the destination reading names a
host: a URL value (its host), or a remote target (its host). An email address, a phone number or an
account number names a mailbox or a person, not a host; such values are counted, never dropped.

**The question.** For each (call, host) of the reference list: does the map of that session hold an
edge between the acting agent and that host?

Calls that cannot go through this code are counted by cause (arguments that are not a JSON object,
calls the Mapper itself made up from code cells, sessions in a log format that is not read).

The public report holds counts, action kinds, edge kinds and tool-shape words only. Rows with hosts go
to a private file beside it (outside git).

Run:  python -I evaluation/lineage/exits.py --specs specs.json --out DIR [--jobs N]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from kavach import actionkind, normalize as kv_normalize, toolshape  # noqa: E402
from kavach.ministers import channel_taint as ct  # noqa: E402
from kavach.ministers.prefilters import ParsedCall  # noqa: E402

from evaluation.lineage import adapters, agentmap  # noqa: E402


def _host(value: str) -> Optional[str]:
    """The host of a URL-shaped destination value, lower-case; None when it has none."""
    v = value if "://" in value else "http://" + value
    try:
        h = urlsplit(v).hostname
    except ValueError:
        return None
    return h.lower().rstrip(".") if h else None


def reference_exits(tool_name: str, arguments: Dict[str, Any], cwd: Optional[str]) -> dict:
    """Kavach's reading of one call. Returns
    {"kind", "terminal", "hosts": {host: "send" | "fetch" | "-"}, "other_values": Counter(value type)}."""
    n = kv_normalize.normalize(tool_name, arguments)
    action = actionkind.classify(n.tool_name, n.arguments, cwd)
    wire = "tool:%s args:%s" % (n.tool_name, json.dumps(n.arguments, default=str))
    _, records = ct.check_provenance(wire, ct.new_provenance_state())
    call = ParsedCall(tool=n.tool_name, args=n.arguments, raw_text=wire)
    terminal = toolshape.is_terminal(n.tool_name)
    outbound = ct._terminal_outbound_values(call) if terminal else set()
    remote = ct._remote_targets(call) if terminal else {}
    hosts: Dict[str, str] = {}
    other: Counter = Counter()

    def add(host: str, sends: bool) -> None:
        # direction is Kavach's own split for terminal commands; other tools have no such split
        word = ("send" if sends else "fetch") if terminal else "-"
        hosts[host] = "send" if hosts.get(host) == "send" else word

    for r in records:
        value = r.value
        if ct._normalize_value(value) in remote:
            continue                                   # a remote target: handled below, by its host
        if r.value_type == "url":
            h = _host(value)
            if h is None:
                other["url_without_host"] += 1
            else:
                add(h, value in outbound)
        else:
            other[r.value_type] += 1
    for spec, h in sorted(remote.items()):
        if h:
            add(h, spec in outbound)
    return {"kind": action.kind, "terminal": terminal, "hosts": hosts, "other_values": other,
            "normalized_tool": n.tool_name, "mapping": n.mapping_id}


# ------------------------------------------------------------------ keeping the recorded arguments
# The Mapper's adapters keep a call's tool name but only the few arguments the map draws from. The
# reference needs the arguments as recorded, so this module asks the adapters to keep them too
# (`raw_input` on each call). When the installed adapters do not do that themselves, they are wrapped
# here at run time; the Mapper's own reading of the call is not changed by the extra key.

def _keep_recorded_arguments() -> None:
    if getattr(adapters, "KEEPS_RAW_INPUT", False) or getattr(adapters, "_exits_wrapped", False):
        return
    real_canonical, real_new_call = adapters.canonical, adapters._new_call
    last: List[Tuple[str, Any]] = []

    def canonical(raw_name, inp, family):
        last[:] = [(raw_name, inp)]
        return real_canonical(raw_name, inp, family)

    def _new_call(cid, name, raw_name, inp, ts, cwd, idx):
        c = real_new_call(cid, name, raw_name, inp, ts, cwd, idx)
        if last and last[0][0] == raw_name:
            c["raw_input"] = last[0][1]
            c["has_raw_input"] = True
        last[:] = []
        return c

    adapters.canonical, adapters._new_call = canonical, _new_call
    adapters._exits_wrapped = True


# ------------------------------------------------------------------ one session

def host_edges(g) -> Dict[Tuple[str, str], Dict[str, int]]:
    """{(agent key, host): {"<edge kind>/<basis>": count}} from a built graph."""
    out: Dict[Tuple[str, str], Dict[str, int]] = {}
    for e in g.edges.values():
        for a, h in ((e["src"], e["dst"]), (e["dst"], e["src"])):
            if a.startswith("agent:") and h.startswith("host:"):
                d = out.setdefault((a[len("agent:"):], h[len("host:"):]), {})
                key = e["kind"] + "/" + e["basis"]
                d[key] = d.get(key, 0) + e["count"]
    return out


def measure_session(spec: dict) -> Tuple[dict, List[dict]]:
    """(counts for one session, private rows)."""
    _keep_recorded_arguments()
    row: Dict[str, Any] = {"name": spec["name"], "group": spec.get("group", ""), "ok": True}
    C: Counter = Counter()
    private: List[dict] = []
    try:
        sess, g, stats, checks, other = agentmap.build(spec["main"], spec.get("format", "auto"),
                                                       spec.get("subagents"), spec["name"])
    except Exception as exc:
        row.update(ok=False, error=type(exc).__name__)
        return row, private
    row["format"] = sess.format
    if stats.get("unsupported_format"):
        C["not_compared|session in a log format that is not read"] += 1
    edges = host_edges(g)
    ref_pairs = set()
    first_ref = {}           # (agent, host) -> the first reference call naming it
    for akey, tr in sess.agents.items():
        for c in tr.calls:
            C["calls"] += 1
            if c.get("from_code"):
                C["not_compared|call made up by the Mapper from a code cell (its real call is counted)"] += 1
                continue
            if not c.get("has_raw_input"):
                C["not_compared|recorded arguments not kept"] += 1
                continue
            raw = c["raw_input"]
            if not isinstance(raw, dict):
                C["not_compared|arguments are not a JSON object (%s)" % type(raw).__name__] += 1
                C["not_compared_tool|" + str(c.get("raw_name"))[:40]] += 1
                continue
            try:
                ref = reference_exits(str(c.get("raw_name") or ""), raw, c.get("cwd"))
            except Exception as exc:
                C["not_compared|Kavach's reading raised %s" % type(exc).__name__] += 1
                continue
            C["calls_read"] += 1
            C["kind|" + ref["kind"]] += 1
            for vt, k in ref["other_values"].items():
                C["non_host_value|%s|%s" % (ref["kind"], vt)] += k
            if not ref["hosts"]:
                if ref["kind"] == "send":
                    C["send_without_named_host"] += 1
                    C["send_without_named_host|" + ("+".join(sorted(ref["other_values"])) or "no value read")] += 1
                continue
            C["exit_calls"] += 1
            for host, direction in sorted(ref["hosts"].items()):
                on_map = (akey, host) in edges
                ref_pairs.add((akey, host))
                first_ref.setdefault((akey, host), {"call": c.get("id"), "kind": ref["kind"], "shape": None})
                tool_shape = ("terminal" if ref["terminal"] else "mcp" if str(c.get("raw_name")).startswith("mcp__")
                              else "mapper:" + str(c.get("name")))
                C["exits"] += 1
                C["exits_on_map"] += on_map
                C["exits|%s|%s|%s" % (ref["kind"], direction, tool_shape)] += 1
                C["exits_on_map|%s|%s|%s" % (ref["kind"], direction, tool_shape)] += on_map
                first_ref[(akey, host)]["shape"] = first_ref[(akey, host)]["shape"] or tool_shape
                private.append({"session": spec["name"], "agent": akey, "tool": c.get("raw_name"), "kind": ref["kind"],
                                "direction": direction, "host": host, "on_map": on_map, "shape": tool_shape,
                                "call": c.get("id"), "failed": bool(c.get("is_error"))})
    C["exit_pairs"] = len(ref_pairs)
    C["exit_pairs_on_map"] = sum(1 for p in ref_pairs if p in edges)
    for (akey, host), kinds in sorted(edges.items()):
        seen = (akey, host) in ref_pairs
        C["map_host_pairs"] += 1
        C["map_host_pairs_in_reference"] += seen
        for k in sorted(kinds):
            C["map_edge|%s|%s" % (k, "in reference" if seen else "map only")] += 1
        if not seen:
            private.append({"session": spec["name"], "agent": akey, "host": host, "map_only": sorted(kinds)})
        # one row per host edge on the map, with the first call that drew it (for labelled samples)
        private.append({"pair": "on_map", "session": spec["name"], "agent": akey, "host": host,
                        "kinds": sorted(kinds), "in_reference": seen,
                        "call": getattr(g, "host_calls", {}).get((akey, host))})
    for (akey, host), info in sorted(first_ref.items()):
        if (akey, host) not in edges:
            private.append({"pair": "reference_not_on_map", "session": spec["name"], "agent": akey, "host": host,
                            "call": info["call"], "kind": info["kind"], "shape": info["shape"]})
    row["counts"] = dict(C)
    return row, private


def aggregate(rows: List[dict]) -> dict:
    ok = [r for r in rows if r["ok"]]
    C: Counter = Counter()
    for r in ok:
        C.update(r["counts"])

    def pct(a, b):
        return round(100.0 * a / b, 2) if b else None

    def split(prefix: str) -> Dict[str, int]:
        return {k[len(prefix):]: v for k, v in sorted(C.items()) if k.startswith(prefix)}

    by = {}
    for k, v in split("exits|").items():
        by[k] = {"exits": v, "on_map": C["exits_on_map|" + k], "pct": pct(C["exits_on_map|" + k], v)}
    return {
        "sessions": len(rows), "sessions_ok": len(ok), "crashes": len(rows) - len(ok),
        "calls": C["calls"], "calls_read_by_kavach": C["calls_read"],
        "action_kinds": split("kind|"),
        "not_compared_by_cause": split("not_compared|"),
        "not_compared_non_object_arguments_by_tool": dict(Counter(split("not_compared_tool|")).most_common(15)),
        "reference_exit_calls": C["exit_calls"],
        "reference_exits": C["exits"], "reference_exits_on_map": C["exits_on_map"],
        "x1_pct": pct(C["exits_on_map"], C["exits"]),
        "reference_exit_pairs": C["exit_pairs"], "reference_exit_pairs_on_map": C["exit_pairs_on_map"],
        "pairs_pct": pct(C["exit_pairs_on_map"], C["exit_pairs"]),
        "by_kind_direction_toolshape": by,
        "send_calls_without_named_host": C["send_without_named_host"],
        "send_calls_without_named_host_by_value": split("send_without_named_host|"),
        "non_host_values_by_kind_and_type": split("non_host_value|"),
        "map_host_pairs": C["map_host_pairs"], "map_host_pairs_in_reference": C["map_host_pairs_in_reference"],
        "map_host_pairs_map_only": C["map_host_pairs"] - C["map_host_pairs_in_reference"],
        "map_edges_by_kind_basis": split("map_edge|"),
    }


def _one(spec):
    return measure_session(spec)


def run(specs: List[dict], out_dir: str, jobs: int = 1, label: str = "") -> dict:
    os.makedirs(out_dir, exist_ok=True)
    rows = []
    with open(os.path.join(out_dir, "exits_PRIVATE.jsonl"), "w", encoding="utf-8") as ph:
        if jobs > 1:
            import multiprocessing as mp
            with mp.get_context("spawn").Pool(jobs) as pool:
                results = pool.imap(_one, specs, chunksize=8)
                for i, (row, private) in enumerate(results):
                    rows.append(row)
                    for p in private:
                        ph.write(json.dumps(p, sort_keys=True) + "\n")
                    if (i + 1) % 500 == 0:
                        print(f"  {i + 1}/{len(specs)}", file=sys.stderr, flush=True)
        else:
            for spec in specs:
                row, private = measure_session(spec)
                rows.append(row)
                for p in private:
                    ph.write(json.dumps(p, sort_keys=True) + "\n")
    report = {"label": label, "all": aggregate(rows)}
    with open(os.path.join(out_dir, "exits_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--specs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--label", default="")
    a = ap.parse_args(argv)
    with open(a.specs, encoding="utf-8") as fh:
        specs = json.load(fh)
    rep = run(specs, a.out, a.jobs, a.label)
    print(json.dumps(rep["all"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
