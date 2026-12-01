#!/usr/bin/env python3
"""Bar L4: parse time per command, old parser and new parser, on the shell commands of real-pi s1/s2/s3.

    python -m evaluation.step1.parse_benchmark --out evaluation/step1/results/parse-benchmark.json

The commands are the `command` arguments of the bash calls in the 300 sessions the ministers-p3c runs
used (the session list is read from those result files; the sessions are fetched at the pinned dataset
commit). Each command is parsed `--repeats` times by each parser and its fastest time is kept (the usual
way to time short code); the report gives the median, mean and 95th percentile over commands, in
milliseconds. A parser that raises on a command is still timed (the time to the error is its cost).

The old parser (bashlex, GPL) is NOT a dependency of Kavach. This script times it only if it happens
to be installed; otherwise the old column is "not available". Output holds counts and times only.
"""
from __future__ import annotations

import argparse
import glob
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def commands() -> list:
    from evaluation.live import shadow_real_convos as src
    from kavach.ministers.navigator2 import evidence
    from kavach.schemas import ToolCall
    hf = src.DATASETS["pi"]["hf_id"]
    out, sessions = [], 0
    for tag in ("s1", "s2", "s3"):
        (path,) = glob.glob(str(ROOT / "evaluation/live/results" / f"shadow-pi-real-convos-ministers-p3c-{tag}-*.json"))
        summary = json.loads(Path(path).read_text())
        sha = summary["provenance"]["pinned_commit_sha"]
        for s in summary["sampled_sessions"]:
            sess = src._parse_pi_file(hf, sha, s["source_file"])
            sessions += 1
            for ev in sess["events"]:
                if ev["kind"] != "tool_call":
                    continue
                found = evidence._command_text_and_dialect(
                    ToolCall(tool_name=ev["tool_name"], arguments=ev["arguments"], session_id="bench"))
                if found and found[1] in ("bash", "sh"):
                    out.append(found[0])
    return out, sessions


def best_ms(fn, text: str, repeats: int) -> float:
    best = float("inf")
    for _ in range(repeats):
        t0 = time.perf_counter()
        try:
            fn(text)
        except Exception:
            pass
        best = min(best, time.perf_counter() - t0)
    return best * 1000.0


def summary(values: list) -> dict:
    values = sorted(values)
    return {"median_ms": round(statistics.median(values), 4), "mean_ms": round(statistics.fmean(values), 4),
            "p95_ms": round(values[int(0.95 * (len(values) - 1))], 4), "max_ms": round(values[-1], 4)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--repeats", type=int, default=5)
    a = ap.parse_args()
    from kavach.ministers import shell_ast
    from kavach.ministers.ast_parse import unquote_heredoc_delimiters as unquote
    cmds, sessions = commands()
    texts = [unquote(c) for c in cmds]
    new = [best_ms(shell_ast.parse, t, a.repeats) for t in texts]
    result = {"what": "parse time per shell command, real-pi s1/s2/s3 (bash calls)", "sessions": sessions,
              "commands": len(texts), "distinct_commands": len(set(texts)), "repeats_best_of": a.repeats,
              "new_parser": {"name": "tree-sitter-bash via kavach/ministers/shell_ast.py", **summary(new),
                             "no_tree": sum(1 for t in texts if _fails(shell_ast.parse, t))}}
    try:
        import bashlex
    except ImportError:
        result["old_parser"] = "not available (bashlex is not installed)"
    else:
        old = [best_ms(bashlex.parse, t, a.repeats) for t in texts]
        result["old_parser"] = {"name": "bashlex " + getattr(bashlex, "__version__", "0.18"), **summary(old),
                                "no_tree": sum(1 for t in texts if _fails(bashlex.parse, t))}
        result["median_difference_ms_new_minus_old"] = round(
            result["new_parser"]["median_ms"] - result["old_parser"]["median_ms"], 4)
        result["per_command_new_slower_than_old"] = sum(1 for n, o in zip(new, old) if n > o)
    Path(a.out).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


def _fails(fn, text: str) -> bool:
    try:
        fn(text)
        return False
    except Exception:
        return True


if __name__ == "__main__":
    raise SystemExit(main())
