#!/usr/bin/env python3
"""score.py -- score the saved answers against the marks R1-R4 (docs/map-reading-test-prereg.md).

Run:  python3 -I evaluation/maptest/score.py [--set test|debug]
Reads answers OUTSIDE git; writes counts only: evaluation/maptest/results/summary.json and the
block between the RESULTS markers in docs/map-reading-test-report.md (test set only).

How each mark is applied (fixed before the first test call):
  R1  correct = strictly parsed answer equals the path-search truth on the WHOLE map. An answer that
      cannot be parsed, a timeout, or a prompt that does not fit the model counts as wrong.
      PASS >= 95%; FAIL < 85% or less than 20 points above "always NO"; otherwise UNCLEAR.
  R2  over every answer parsed as YES (right or wrong): a named path is "fully real" if every named
      node is on the whole map and every named step has an edge on the whole map from the first node
      to the second (any kind). A YES with no well-formed PATH line counts as a path that is not
      real. Invented share = (invented nodes + invented steps) / (named nodes + named steps).
      PASS: fully real >= 95% and invented share <= 1%. With no YES answers at all: "nothing named".
      Side counts (not the mark): steps that are real FLOW edges; paths that truly join X to Y.
  R3  median wall-clock seconds per question; PASS <= 10, else "background use only".
  R4  arm B: R1 of layout "spring" minus R1 of layout "circle", per bucket.
  usable at a size = R1 PASS and R2 PASS.
"""
from __future__ import annotations

import glob
import json
import os
import re
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import prompts as P  # noqa: E402
from flow import BUCKETS, FLOW_KINDS, Map  # noqa: E402

DRAWINGS = "/Users/ishani/Desktop/kavach-data/agentmap-runs/round4-full/drawings"
DATA = "/Users/ishani/Desktop/kavach-data/maptest"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPORT = os.path.join(REPO, "docs", "map-reading-test-report.md")
BEGIN, END = "<!-- RESULTS:BEGIN (written by score.py) -->", "<!-- RESULTS:END -->"
NAMES = {"upto25": "up to 25", "26to75": "26 to 75", "76to150": "76 to 150", "over150": "over 150"}
_LENIENT = re.compile(r"ANSWER:\s*\**\s*(YES|NO)\b", re.I)


def pct(a, b):
    return "%.1f%%" % (100.0 * a / b) if b else "n/a"


def score_file(path, index, maps):
    rows = {}
    for ln in open(path, encoding="utf-8"):
        r = json.loads(ln)
        rows[r["qid"]] = r               # the last row for a question wins
    per = {}
    seen_maps = set()
    for qid, r in sorted(rows.items()):
        q = index.get(qid)
        if q is None:
            continue
        b = per.setdefault(q["bucket"], {
            "asked": 0, "correct": 0, "unparsed": 0, "not_run": 0, "truth_no": 0, "lenient_correct": 0,
            "said_yes": 0, "said_no": 0, "yes_right": 0, "no_right": 0, "truth_yes": 0,
            "by_cls": {}, "paths_named": 0, "paths_fully_real": 0, "yes_without_path": 0,
            "named_nodes": 0, "invented_nodes": 0, "named_steps": 0, "invented_steps": 0,
            "steps_not_flow": 0, "paths_join_x_to_y": 0, "secs": [], "secs_first": [], "slice_code_correct": 0,
            "hit_token_cap": 0, "does_not_fit": 0, "cut_short": 0, "timeout": 0, "fit_context": 0,
            "max_prompt_tokens": 0, "max_num_ctx": 0})
        b["asked"] += 1
        b["truth_no"] += q["truth"] == "NO"
        b["truth_yes"] += q["truth"] == "YES"
        b["slice_code_correct"] += q["slice_truth"] == q["truth"]
        c = b["by_cls"].setdefault(q["cls"], [0, 0])
        c[1] += 1
        if "wall_s" in r:
            b["secs"].append(r["wall_s"])
            if q["session"] not in seen_maps:      # first question on this map: nothing to reuse
                b["secs_first"].append(r["wall_s"])
        seen_maps.add(q["session"])
        if r.get("error"):
            b["not_run"] += 1
            if r["error"] == "context too small":
                b["does_not_fit"] += 1
            elif r["error"] == "prompt cut short":
                b["cut_short"] += 1
            elif r["error"] == "timeout":
                b["timeout"] += 1
            continue
        b["fit_context"] += 1
        b["max_prompt_tokens"] = max(b["max_prompt_tokens"], r.get("prompt_tokens", 0))
        b["max_num_ctx"] = max(b["max_num_ctx"], r.get("num_ctx", 0))
        if r.get("done_reason") == "length":
            b["hit_token_cap"] += 1
        ans, path, _ = P.parse_answer(r.get("content", ""))
        ml = _LENIENT.findall(r.get("content", ""))
        if ml and ml[-1].upper() == q["truth"]:
            b["lenient_correct"] += 1
        if ans is None:
            b["unparsed"] += 1
            continue
        if ans == q["truth"]:
            b["correct"] += 1
            c[0] += 1
            b["yes_right" if ans == "YES" else "no_right"] += 1
        if ans == "NO":
            b["said_no"] += 1
            continue
        b["said_yes"] += 1
        b["paths_named"] += 1
        if path is None:
            b["yes_without_path"] += 1
            continue
        m, back = maps(q["session"])
        b["named_nodes"] += len(path)
        b["named_steps"] += len(path) - 1
        bad_n = sum(1 for cde in path if cde not in back)
        bad_s = not_flow = 0
        for u, v in zip(path, path[1:]):
            iu, iv = back.get(u), back.get(v)
            if iu is None or iv is None or (iu, iv) not in m.any_dir:
                bad_s += 1
                not_flow += 1
            elif iv not in m.fwd[iu]:
                not_flow += 1
        b["invented_nodes"] += bad_n
        b["invented_steps"] += bad_s
        b["steps_not_flow"] += not_flow
        if bad_n == 0 and bad_s == 0:
            b["paths_fully_real"] += 1
        if not_flow == 0 and bad_n == 0 and path[0] == q["x"] and path[-1] == q["y"]:
            b["paths_join_x_to_y"] += 1
    for b in per.values():
        n = b["asked"]
        acc = 100.0 * b["correct"] / n if n else 0.0
        base = 100.0 * b["truth_no"] / n if n else 0.0
        b["r1_pct"] = round(acc, 1)
        b["always_no_pct"] = round(base, 1)
        b["R1"] = "PASS" if acc >= 95 and acc - base >= 20 else "FAIL" if (acc < 85 or acc - base < 20) else "UNCLEAR"
        named = b["named_nodes"] + b["named_steps"]
        inv = b["invented_nodes"] + b["invented_steps"]
        if b["paths_named"] == 0:
            b["R2"] = "nothing named"
        else:
            real_ok = b["paths_fully_real"] >= 0.95 * b["paths_named"]
            inv_ok = named > 0 and inv <= 0.01 * named
            b["R2"] = "PASS" if real_ok and inv_ok else "FAIL"
        b["median_s"] = round(statistics.median(b["secs"]), 1) if b["secs"] else None
        b["R3"] = "n/a" if b["median_s"] is None else "PASS" if b["median_s"] <= 10 else "background use only"
        b["median_s_first_on_map"] = round(statistics.median(b["secs_first"]), 1) if b["secs_first"] else None
        del b["secs_first"]
        b["usable"] = b["R1"] == "PASS" and b["R2"] == "PASS"
        b["complete"] = n == 200
        del b["secs"]
    return per


def main():
    which = "debug" if "--set" in sys.argv and sys.argv[sys.argv.index("--set") + 1] == "debug" else "test"
    pdir = os.path.join(DATA, "prompts" if which == "test" else "prompts_debug")
    adir = os.path.join(DATA, "answers" if which == "test" else "answers_debug")
    index = {}
    for ln in open(os.path.join(pdir, "index.jsonl"), encoding="utf-8"):
        r = json.loads(ln)
        index[r["qid"]] = r
    cache = {}

    def maps(session):
        if session not in cache:
            cache.clear()
            m = Map.load(os.path.join(DRAWINGS, session, "graph.json"))
            cache[session] = (m, {c: i for i, c in P.codes_for(m, session).items()})
        return cache[session]

    summary = {}
    for path in sorted(glob.glob(os.path.join(adir, "*.jsonl"))):
        summary[os.path.basename(path)[:-len(".jsonl")]] = score_file(path, index, maps)
    if which == "debug":
        for tag, per in summary.items():
            for b in BUCKETS:
                if b in per:
                    s = per[b]
                    print(tag, b, "correct %d/%d unparsed %d not_run %d lenient %d median_s %s" % (
                        s["correct"], s["asked"], s["unparsed"], s["not_run"], s["lenient_correct"], s["median_s"]))
        return
    os.makedirs(os.path.join(REPO, "evaluation", "maptest", "results"), exist_ok=True)
    with open(os.path.join(REPO, "evaluation", "maptest", "results", "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)

    out = []
    order = sorted(summary, key=lambda t: (t.split("__")[0], t))
    out.append("Reference lines for every row: **always NO = 100/200 (50.0%)** in each bucket; "
               "**code path search on the whole map = 200/200 (100.0%)**, no invented nodes or edges, "
               "well under a second per question.\n")
    out.append("| Arm | Model | Size (nodes) | Asked | R1 right | R1 | YES right | NO right | Unparsed | Not run | "
               "R2 paths fully real | R2 invented | R2 | R3 median s | R3 | Usable |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for tag in order:
        parts = tag.split("__")
        arm = parts[0] + (" (" + parts[2] + ")" if len(parts) > 2 else "")
        for b in BUCKETS:
            s = summary[tag].get(b)
            if not s:
                continue
            named = s["named_nodes"] + s["named_steps"]
            inv = s["invented_nodes"] + s["invented_steps"]
            out.append("| %s | %s | %s | %d%s | %d (%s) | %s | %d/%d | %d/%d | %d | %d | %d/%d (%s) | %d/%d (%s) | %s | %s | %s | %s |" % (
                arm, parts[1].replace("_", ":", 1), NAMES[b], s["asked"], "" if s["complete"] else " (partial)",
                s["correct"], pct(s["correct"], s["asked"]), s["R1"] if s["complete"] else "(" + s["R1"] + " so far)",
                s["yes_right"], s["truth_yes"], s["no_right"], s["truth_no"], s["unparsed"], s["not_run"],
                s["paths_fully_real"], s["paths_named"], pct(s["paths_fully_real"], s["paths_named"]),
                inv, named, pct(inv, named), s["R2"], s["median_s"], s["R3"],
                ("YES" if s["usable"] else "no") if s["complete"] else "-"))
    out.append("")
    out.append("**Right answers by question type** (right/asked). L1..L4+ = YES questions by shortest path "
               "length; NO-rev = Y reaches X but X does not reach Y; NO-other = no path either way.\n")
    out.append("| Arm | Model | Size | L1 | L2 | L3 | L4+ | NO-rev | NO-other | YES paths that truly join X to Y | "
               "YES with no usable PATH line | Lenient-parse right (side number) | Hit the token cap |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for tag in order:
        parts = tag.split("__")
        arm = parts[0] + (" (" + parts[2] + ")" if len(parts) > 2 else "")
        for b in BUCKETS:
            s = summary[tag].get(b)
            if not s:
                continue
            cl = s["by_cls"]
            cells = ["%d/%d" % tuple(cl.get(k, [0, 0])) for k in ("L1", "L2", "L3", "L4plus", "NOrev", "NOother")]
            out.append("| %s | %s | %s | %s | %d/%d | %d | %d/%d | %d |" % (
                arm, parts[1].replace("_", ":", 1), NAMES[b], " | ".join(cells), s["paths_join_x_to_y"],
                s["paths_named"], s["yes_without_path"], s["lenient_correct"], s["asked"], s["hit_token_cap"]))
    out.append("")
    out.append("**Did the prompt fit the model's context window?** Every call sets its own window (`num_ctx`) "
               "from the prompt length and checks the token count Ollama reports back. \"Does not fit\" = too long "
               "even for the model's largest window (not sent; wrong for R1). \"Cut short\" = the reply's token "
               "count shows the prompt was cut (wrong for R1).\n")
    out.append("| Arm | Model | Size | Fit and answered | Does not fit the model's context | Cut short | Timed out | "
               "Largest prompt (tokens) | Largest window used | Median s, first question on a map |")
    out.append("|---|---|---|---|---|---|---|---|---|---|")
    for tag in order:
        parts = tag.split("__")
        arm = parts[0] + (" (" + parts[2] + ")" if len(parts) > 2 else "")
        for b in BUCKETS:
            s = summary[tag].get(b)
            if s:
                out.append("| %s | %s | %s | %d/%d | %d | %d | %d | %d | %d | %s |" % (
                    arm, parts[1].replace("_", ":", 1), NAMES[b], s["fit_context"], s["asked"], s["does_not_fit"],
                    s["cut_short"], s["timeout"], s["max_prompt_tokens"], s["max_num_ctx"],
                    s["median_s_first_on_map"]))
    out.append("")
    # arm C: what code could know from the slice alone
    cs = [t for t in order if t.startswith("C__")]
    if cs:
        out.append("**Arm C, code path search on the slice alone** (same for every model): " + "; ".join(
            "%s %d/%d" % (NAMES[b], summary[cs[0]][b]["slice_code_correct"], summary[cs[0]][b]["asked"])
            for b in BUCKETS if b in summary[cs[0]]) + ".\n")
    # R4
    bs = sorted({t.rsplit("__", 1)[0] for t in order if t.startswith("B__")})
    for base in bs:
        sp, ci = summary.get(base + "__spring", {}), summary.get(base + "__circle", {})
        cells = []
        for b in BUCKETS:
            if b in sp and b in ci and sp[b]["complete"] and ci[b]["complete"]:
                cells.append("%s: spring %s, circle %s, difference %+.1f points" % (
                    NAMES[b], pct(sp[b]["correct"], 200), pct(ci[b]["correct"], 200), sp[b]["r1_pct"] - ci[b]["r1_pct"]))
        if cells:
            out.append("**R4, picture layout (%s):** " % base.split("__")[1].replace("_", ":", 1) + "; ".join(cells) + ".\n")
    block = BEGIN + "\n" + "\n".join(out) + "\n" + END
    if os.path.exists(REPORT):
        txt = open(REPORT, encoding="utf-8").read()
        if BEGIN in txt and END in txt:
            txt = txt[:txt.index(BEGIN)] + block + txt[txt.index(END) + len(END):]
            open(REPORT, "w", encoding="utf-8").write(txt)
    print("\n".join(out))


if __name__ == "__main__":
    main()
