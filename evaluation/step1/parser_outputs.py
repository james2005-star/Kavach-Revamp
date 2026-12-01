#!/usr/bin/env python3
"""What the ministers' shell-parsing helpers return for each command in a file (Step 1, Part L).

Run once per code tree; the tree is chosen with PYTHONPATH, so the same script measures the old parser
(a checkout of the base commit, bashlex installed) and the new one:

    PYTHONPATH=<tree> python evaluation/step1/parser_outputs.py COMMANDS.jsonl OUT.jsonl [--workers N]

COMMANDS.jsonl holds one JSON string per line (real commands: keep it outside git). OUT.jsonl gets one
JSON object per line, same order:
  w   argument words from the syntax tree, or null when there is no tree (tokenizer fallback)
  c0  shell_coverage.analyze(approximation=False): null or [covered, reasons, nested, python programs]
  c1  the same with approximation=True (zsh / dash)
  se  ShellEvidenceModule on a bash call: [coverage, claim]
  de  DecodeExecutionEvidenceModule on a bash call: [[coverage, claim], ...]
"""
from __future__ import annotations

import json
import sys


def _helpers():
    from kavach.ministers import ast_parse
    from kavach.ministers.navigator2 import evidence, shell_coverage
    from kavach.schemas import ToolCall
    words = getattr(ast_parse, "_shell_ast_words", None) or getattr(ast_parse, "_bashlex_words")
    return ast_parse, evidence, shell_coverage, ToolCall, words


_H = None


def one(cmd: str) -> dict:
    global _H
    if _H is None:
        _H = _helpers()
    ast_parse, evidence, shell_coverage, ToolCall, words = _H
    out = {}
    try:
        out["w"] = words(cmd)
    except Exception as exc:
        out["w"] = "RAISED " + type(exc).__name__
    for key, approx in (("c0", False), ("c1", True)):
        try:
            cov = shell_coverage.analyze(cmd, approximation=approx)
            out[key] = None if cov is None else [cov.covered, cov.reasons, cov.nested, cov.python_bodies]
        except Exception as exc:
            out[key] = "RAISED " + type(exc).__name__
    call = ToolCall(tool_name="bash", arguments={"command": cmd}, session_id="step1")
    try:
        out["se"] = [[f.coverage, f.claim] for f in evidence.ShellEvidenceModule().analyze(call)]
    except Exception as exc:
        out["se"] = "RAISED " + type(exc).__name__
    try:
        out["de"] = [[f.coverage, f.claim] for f in evidence.DecodeExecutionEvidenceModule().analyze(call)]
    except Exception as exc:
        out["de"] = "RAISED " + type(exc).__name__
    return out


def main(argv) -> int:
    src, dst = argv[1], argv[2]
    workers = int(argv[argv.index("--workers") + 1]) if "--workers" in argv else 1
    with open(src, encoding="utf-8") as fh:
        cmds = [json.loads(line) for line in fh if line.strip()]
    if workers > 1:
        import multiprocessing as mp
        with mp.get_context("spawn").Pool(workers) as pool:
            results = pool.map(one, cmds, chunksize=200)
    else:
        results = [one(c) for c in cmds]
    with open(dst, "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"{len(results)} commands -> {dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
