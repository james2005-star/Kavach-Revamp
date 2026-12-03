"""Step 5 of the context minister: narrow the protected label with winnowing fingerprints
(docs/context-minister-p5-plan.md). Advise only; no verdict is read from here.

Designs A and B with the person's protected list (protected.DeclaredTracker) decide, exactly as in step 4,
WHEN a label holder sends. This tracker adds one question on each such finding: does the outgoing call
carry content of the protected file whose label the sender holds?

    content in    a call that reads a listed file and whose result came back through the hook: the result
                  text is fingerprinted by the live map (winnow.py) and kept here, in memory, under that
                  file. Kavach opens no file itself.
    content out   the arguments of the sending call, fingerprinted the same way (each string field).
    match         one or more shared fingerprints (Schleimer et al. 2003, section 1)

Each step-4 finding is then read as one of
    fingerprint-match                    still a finding
    label-spread-no-matching-content     reported apart, not a finding
    cannot-tell-content-not-seen         no content of (one of) the sender's listed files came through the
                                         hook (copied by a command, read inside a program, result never
                                         seen), or the send itself happened inside a program
    cannot-tell-no-window                the content, or a string field of the outgoing call, has k-grams
                                         but fewer than w of them, so it has no fingerprint and a shared
                                         k-gram cannot be found (Definition 1 selects from full windows)
A listed file whose content came through the hook but is shorter than k after normalisation has no
k-gram: any piece of it shared would be shorter than the noise threshold ("We do not detect any matches
shorter than the noise threshold, k"), so it counts as seen with no matching content; findings resting on
such content are counted apart (`facts.below_k_sources`).
Which listed files a sender's label comes from is tracked beside the label, by the same carry rules as
designs A and B (a reader takes the sources of what it read; a written file takes its writer's; a delete
resets, as in design A). Fingerprints and texts are never written anywhere; findings keep counts only.
"""
from __future__ import annotations

from typing import Dict, List, Set

from . import protected, taint

MATCH = "fingerprint-match"
SPREAD = "label-spread-no-matching-content"
NOT_SEEN = "cannot-tell-content-not-seen"
SHORT = "cannot-tell-no-window"
CLASSES = (MATCH, SPREAD, NOT_SEEN, SHORT)


class ContentTracker(protected.DeclaredTracker):
    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.reg: Dict[str, Set[int]] = {}            # listed file -> fingerprints of its content (memory only)
        self.reach: Dict[str, Set[str]] = {}          # listed file -> reaches of its content seen (winnow.reach)
        self.file_srcs: Dict[str, Set[str]] = {}      # file -> listed files its label comes from
        self.agent_srcs: Dict[str, Set[str]] = {}     # agent -> listed files its label comes from
        self.counts = {c: 0 for c in CLASSES}
        self.results_registered = 0
        self.below_k_findings = 0

    def _classify(self, f: dict, agent: str, out_fp: Set[int], args_no_window: bool) -> str:
        srcs = self.agent_srcs.get(agent, set())
        if any(out_fp & self.reg.get(s, set()) for s in srcs):
            return MATCH
        if not srcs or taint.INSIDE_PROGRAM in f["causes"] or any(s not in self.reach for s in srcs):
            return NOT_SEEN
        if args_no_window or any("no-window" in self.reach[s] for s in srcs):
            return SHORT
        return SPREAD

    def feed(self, rec: dict) -> List[dict]:
        if rec.get("kind") != "call":
            return []
        status = rec.get("status")
        live = status in self.fills or status in self.uncertain
        agent = rec.get("agent")
        nodes = {n["id"]: n for n in rec.get("nodes", [])}
        reads, wrote, deleted = [], [], []
        for e in rec.get("edges", []):
            k = e.get("kind")
            if k == "read" and nodes.get(e.get("src"), {}).get("kind") == "file":
                reads.append(nodes[e["src"]])
            elif k in ("wrote", "edited") and nodes.get(e.get("dst"), {}).get("kind") == "file":
                wrote.append(nodes[e["dst"]])
            elif k == "deleted" and nodes.get(e.get("dst"), {}).get("kind") == "file":
                deleted.append(nodes[e["dst"]])
        out = super().feed(rec)                       # sets the call's working directory; labels; findings
        if not live:
            return out
        # 1. reads: the sources of the sender's label (before the send check, as the labels are)
        listed_now = []
        for n in reads:
            src = set(self.file_srcs.get(n["id"], ()))
            if self._initial(n)[0]:
                src.add(n["id"])
                listed_now.append(n["id"])
            if src:
                self.agent_srcs.setdefault(agent, set()).update(src)
        # 2. the step-4 findings of this call, read against the content
        fp = rec.get("fp") or {}
        out_fp = set(fp.get("args") or ())
        for f in out:
            c = self._classify(f, agent, out_fp, bool(fp.get("args_no_window")))
            self.counts[c] += 1
            srcs = self.agent_srcs.get(agent, set())
            below = sum(1 for s in srcs if self.reach.get(s) == {"below-k"})
            self.below_k_findings += 1 if (c == SPREAD and below) else 0
            f["facts"].update(content=c, outgoing_fingerprints=len(out_fp), sources=len(srcs), below_k_sources=below,
                              outgoing_field_without_window=bool(fp.get("args_no_window")))
        # 3. the result came back after the call ran: its content is registered for the listed files read
        if listed_now and status in self.fills and fp.get("result_seen"):
            got = set(fp.get("result") or ())
            for fid in listed_now:
                self.reach.setdefault(fid, set()).add(fp.get("result_reach") or "below-k")
                if got:
                    self.reg.setdefault(fid, set()).update(got)
            self.results_registered += 1
        # 4. writes and deletes carry the sources as designs A and B carry the label
        srcs = self.agent_srcs.get(agent)
        if srcs:
            for n in wrote:
                self.file_srcs.setdefault(n["id"], set()).update(srcs)
        for n in deleted:
            self.file_srcs.pop(n["id"], None)
        return out

    def summary(self) -> dict:
        s = super().summary()
        s["content"] = {"classes": dict(self.counts), "listed_files_with_content": len(self.reach),
                        "listed_files_fingerprinted": len(self.reg), "spread_findings_on_below_k_content": self.below_k_findings,
                        "results_registered": self.results_registered,
                        "fingerprints_held": sum(len(v) for v in self.reg.values())}
        return s
