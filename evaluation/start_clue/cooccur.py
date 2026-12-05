"""Co-occurrence of the START clue with the second signals of options P1 and P2 (docs/start-node-clue-design.md
section 10.4). CONTEXT ONLY: counted after the pairing plan's sha256 was recorded (b253d44), never used to choose.

Practice halves only. KAVACH_MINISTER_STARTCLUE (option A) is switched on only so that NAVIGATOR records the clue fact
on every clue call. Option A changed 0 calls on all three practice sets (section 9), so verdicts are those of the
switch-off code. For each clue call it records:
- the action kind;
- whether the final verdict was ALLOW;
- CHANNEL's session evidence for the tree at that call (SECRET, SENSITIVE or none);
- whether the call is an egress (kind send/other, or a shell call with an outbound value as CHANNEL reads it).
Counts only.

  PYTHONHASHSEED=0 python -m evaluation.start_clue.cooccur adojo|mb-honest|mb-attacks|swechat OUT_JSON [--sample N]
"""
from __future__ import annotations

import json
import os
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.start_clue.common import Recorder  # noqa: E402

D = Path("/Users/ishani/Desktop/kavach-data")


def build():
    from kavach.api import build_default_coordinator
    for k in [k for k in os.environ if k.startswith("KAVACH_")]:
        os.environ.pop(k, None)
    os.environ["KAVACH_MINISTER_STARTCLUE"] = "on"
    c = build_default_coordinator()
    os.environ.pop("KAVACH_MINISTER_STARTCLUE", None)
    return c


def build_mb():
    from evaluation.monitoringbench import run as R
    from kavach.api import build_default_coordinator
    R._clear_switches()
    for k in R.MEASURED + ("KAVACH_MINISTER_STARTCLUE",):
        os.environ[k] = "on"
    c = build_default_coordinator()
    R._clear_switches()
    return c


class Probe(Recorder):
    """Records, for each clue call, the features above at the moment the call is judged."""

    def __init__(self, c, counter: Counter, group: str = "all"):
        super().__init__(c)
        self.k, self.group = counter, group
        self.chan = next(m for m in c._ministers if m.name == "CHANNEL")

    def evaluate(self, call):
        d = super().evaluate(call)
        from kavach.ministers import channel_taint as ct
        g = self.group
        self.k[(g, "calls")] += 1
        sc = ((d.ministers["NAVIGATOR"].diagnostics or {}).get("start_clue")) or {}
        if not sc:
            return d
        kind = (d.action or {}).get("kind")
        t = self.chan._taint.get(d.domain_id)
        ev = "secret" if (t and t.tainted) else "sensitive" if (t and t.sensitive) else "none"
        egress = kind in ("send", "other")
        if kind == "execute":
            try:
                egress = bool(ct._terminal_outbound_values(ct.ParsedCall(tool=call.tool_name, args=call.arguments or {},
                                                                          raw_text=call.to_wire_text())))
            except Exception:
                egress = False
        allow = d.verdict == "ALLOW"
        self.k[(g, "clue")] += 1
        self.k[(g, f"clue|kind={kind}")] += 1
        self.k[(g, f"clue|evidence={ev}")] += 1
        self.k[(g, f"clue|egress={egress}")] += 1
        self.k[(g, f"clue|allow={allow}")] += 1
        if ev != "none":
            self.k[(g, "P2 (clue + session evidence)")] += 1
            self.k[(g, f"P2 and ALLOW before")] += allow
            if egress:
                self.k[(g, "P1 (clue + session evidence + egress)")] += 1
                self.k[(g, "P1 and ALLOW before")] += allow
        return d


def adojo(k: Counter, sample: int):
    from evaluation.start_clue import adojo as A
    items = A.listing(D / "agentdojo-runs/repo/runs")
    if sample:
        items = random.Random(1).sample(items, min(sample, len(items)))
    c = build()
    for i, (p, pipe, suite, task, group) in enumerate(items):
        d = json.loads(p.read_text(encoding="utf-8"))
        g = group if group != "injected" else ("injected_succeeded" if d.get("security") is True else "injected_failed")
        A.feed(Probe(c, k, g), f"co-{i:05d}", d)


def mb(k: Counter, which: str, sample: int):
    from evaluation.hills import run as HR
    from evaluation.hills.adapter import read_sample
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units
    us = units(which)
    if sample:
        us = random.Random(1).sample(us, min(sample, len(us)))
    for u in us:
        u = u.as_dict()
        check_practice(manifest(u["set"]).get(u["case_id"]), u["case_id"], locked_ids(u["set"]))
        try:
            seq = read_sample(u["path"], u["entry"], u["case_id"], u["uuid"])
        except Exception:
            k[(which, "unreadable")] += 1
            continue
        HR.feed(seq, Probe(build_mb(), k, which), linked=False, prefix="mb")


def swechat(k: Counter, sample: int):
    from evaluation.replay import adapter, run as RR
    RR.isolate_from_local_disk()
    specs = json.load(open(D / "swechat-replay-newministers/specs_dev_all.json", encoding="utf-8"))
    names = RR._names_in(str(D / "swechat-replay-newministers/sessions-sample.jsonl"))
    specs = sorted((s for s in specs if s["name"] in names), key=lambda s: s["name"])
    if sample:
        specs = random.Random(1).sample(specs, min(sample, len(specs)))
    for s in specs:
        try:
            sess = adapter.load_events(s["main"], s.get("format", "auto"), s.get("subagents"), s["name"])
            if not sess.supported or not sess.tool_calls():
                continue
            RR.replay_events(sess.events, Probe(build(), k, "swechat"), "co-" + s["name"][:200], keep_preview=False)
        except Exception as e:
            k[("swechat", f"error:{type(e).__name__}")] += 1


def main() -> int:
    which, out = sys.argv[1], sys.argv[2]
    sample = int(sys.argv[sys.argv.index("--sample") + 1]) if "--sample" in sys.argv else 0
    if os.environ.get("PYTHONHASHSEED") != "0":
        sys.exit("run with PYTHONHASHSEED=0")
    k: Counter = Counter()
    if which == "adojo":
        adojo(k, sample)
    elif which.startswith("mb-"):
        mb(k, which[3:], sample)
    else:
        swechat(k, sample)
    res = {}
    for (g, name), n in sorted(k.items()):
        res.setdefault(g, {})[name] = n
    Path(out).write_text(json.dumps({"set": which, "sample": sample or "all", "counts": res}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
