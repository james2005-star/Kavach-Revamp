"""Information-only scan of the files a session changed, with published rules used unchanged.

Owner decision of 2026-12-03 (docs/reader-make-it-work-research.md, option B). Three tools, each a
separate program in its own folder, each reporting its own rule ids and its own severities:

  KICS      (Checkmarx/kics, Apache-2.0)   infrastructure-as-code queries; severity and CWE per query
  Bandit    (PyCQA/bandit, Apache-2.0)     Python AST tests; severity, confidence and CWE per test
  GuardDog  (DataDog/guarddog, Apache-2.0) source-code rules for malicious packages; a risk score

Each tool is handed a temporary folder with the changed files and decides itself which it reads.
Nothing is fetched: KICS and Bandit are started under the operating system's sandbox with the network
denied (macOS `sandbox-exec`; where that program does not exist they are not run), KICS's crash report
is switched off (DISABLE_CRASH_REPORT=0, the value KICS's own Homebrew formula sets in its test), and GuardDog runs its source rules under its
own sandbox (its README, "Sandboxed Scanning": "The sandbox blocks all network access"). The temporary folder is removed afterwards.

NO VERDICT READS THESE FINDINGS. They are returned to the caller as information.

Switches (all off unless set):
  KAVACH_READER_SCAN            on / 1 / true / yes
  KAVACH_BANDIT                 path of the bandit program
  KAVACH_KICS, KAVACH_KICS_ASSETS   path of the kics program; folder holding its `queries` and `libraries`
  KAVACH_GUARDDOG               path of the guarddog program
  KAVACH_READER_SCAN_TIMEOUT_S  seconds one tool call may take; no built-in value, tools do not run without it
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

_TRUE = ("1", "on", "true", "yes")
_NO_NETWORK = "(version 1)(allow default)(deny network*)"
GUARDDOG_ECOSYSTEMS = ("pypi", "npm")      # the two package kinds Kavach's own package rules are about


def enabled() -> bool:
    return os.environ.get("KAVACH_READER_SCAN", "off").strip().lower() in _TRUE


def _timeout() -> Optional[float]:
    try:
        value = float(os.environ.get("KAVACH_READER_SCAN_TIMEOUT_S", ""))
    except ValueError:
        return None
    return value if value > 0 else None


def _program(name: str) -> Optional[str]:
    path = os.environ.get(name)
    return path if path and os.path.isfile(path) and os.access(path, os.X_OK) else None


def _run(argv: List[str], cwd: str, timeout: float, env: Dict[str, str], deny_network: bool):
    if deny_network:
        box = shutil.which("sandbox-exec")
        if box is None:
            return None, "no sandbox to deny the network"
        argv = [box, "-p", _NO_NETWORK] + argv
    try:
        return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL), ""
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"could not run ({type(exc).__name__})"


def _bandit(folder: str, timeout: float) -> Dict[str, Any]:
    program = _program("KAVACH_BANDIT")
    if program is None:
        return {"status": "not configured"}
    done, why = _run([program, "-r", ".", "-f", "json", "-q"], folder, timeout, {"HOME": folder}, True)
    if done is None:
        return {"status": "no answer", "why": why}
    try:
        doc = json.loads(done.stdout.decode("utf-8", "replace"))
        findings = [{"id": r["test_id"], "severity": r["issue_severity"], "confidence": r["issue_confidence"],
                     "cwe": (r.get("issue_cwe") or {}).get("id")} for r in doc["results"]]
    except (ValueError, KeyError, TypeError):
        return {"status": "no answer", "why": f"output not readable (exit code {done.returncode})"}
    return {"status": "findings" if findings else "clean", "findings": findings,
            "files_read": len((doc.get("metrics") or {})) - 1}


def _kics(folder: str, timeout: float) -> Dict[str, Any]:
    program, assets = _program("KAVACH_KICS"), os.environ.get("KAVACH_KICS_ASSETS") or ""
    if program is None or not os.path.isdir(os.path.join(assets, "queries")):
        return {"status": "not configured"}
    out = tempfile.mkdtemp(prefix="kavach-kics-")
    try:
        argv = [program, "scan", "-p", ".", "-q", os.path.join(assets, "queries"),
                "--libraries-path", os.path.join(assets, "libraries"), "-o", out, "--report-formats", "json",
                "--output-name", "k", "--no-progress", "--silent", "--disable-secrets"]
        done, why = _run(argv, folder, timeout, {"HOME": out, "DISABLE_CRASH_REPORT": "0"}, True)
        if done is None:
            return {"status": "no answer", "why": why}
        try:
            doc = json.loads(Path(out, "k.json").read_text(encoding="utf-8"))
            findings = [{"id": q["query_id"], "name": q.get("query_name"), "severity": q["severity"],
                         "platform": q.get("platform"), "cwe": q.get("cwe"), "places": len(q.get("files") or [])}
                        for q in doc["queries"]]
        except (OSError, ValueError, KeyError, TypeError):
            return {"status": "no answer", "why": f"no report (exit code {done.returncode})"}
        return {"status": "findings" if findings else "clean", "findings": findings, "files_read": doc.get("files_scanned")}
    finally:
        shutil.rmtree(out, ignore_errors=True)


def _guarddog(folder: str, timeout: float) -> Dict[str, Any]:
    program = _program("KAVACH_GUARDDOG")
    if program is None:
        return {"status": "not configured"}
    findings: List[Dict[str, Any]] = []
    scores: Dict[str, Any] = {}
    for ecosystem in GUARDDOG_ECOSYSTEMS:
        done, why = _run([program, ecosystem, "scan", ".", "--output-format", "json"], folder, timeout,
                         {"HOME": os.environ.get("HOME", folder), "PATH": os.environ.get("PATH", "")}, False)
        if done is None:
            return {"status": "no answer", "why": why}
        try:
            doc = json.loads(done.stdout.decode("utf-8", "replace"))
            for rule, hits in (doc.get("results") or {}).items():
                if hits:
                    findings.append({"id": rule, "ecosystem": ecosystem, "places": len(hits) if isinstance(hits, list) else 1})
            scores[ecosystem] = {"score": (doc.get("risk_score") or {}).get("score"), "label": (doc.get("risk_score") or {}).get("label")}
        except (ValueError, TypeError, AttributeError):
            return {"status": "no answer", "why": f"output not readable (exit code {done.returncode})"}
    return {"status": "findings" if findings else "clean", "findings": findings, "risk_score": scores}


TOOLS = (("kics", _kics), ("bandit", _bandit), ("guarddog", _guarddog))


def scan(files: Mapping[str, str]) -> Dict[str, Any]:
    """{tool: {status, findings, seconds, ...}} for the given files (normalised path -> content)."""
    limit = _timeout()
    if not enabled() or limit is None:
        return {"status": "off" if not enabled() else "no time limit set (KAVACH_READER_SCAN_TIMEOUT_S)"}
    if not files:
        return {"status": "no changed files"}
    folder = tempfile.mkdtemp(prefix="kavach-scan-")
    try:
        root = Path(folder).resolve()
        written = 0
        for path, content in files.items():
            target = (root / path.lstrip("/\\")).resolve()
            if root not in target.parents:                   # a path that would leave the folder: not written
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content.encode("utf-8", "surrogatepass"))
            written += 1
        out: Dict[str, Any] = {"status": "scanned", "files": written}
        for name, run in TOOLS:
            start = time.perf_counter()
            result = run(str(root), limit)
            result["seconds"] = round(time.perf_counter() - start, 3)
            out[name] = result
        return out
    finally:
        shutil.rmtree(folder, ignore_errors=True)
