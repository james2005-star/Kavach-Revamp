"""The accepted strict reader of the Mapper, loaded as it is. No copy of it lives in this branch.

Source: `evaluation/lineage/` at tag `mapper-exits-accepted` (commit 72b1f858655ae40909dbe47db6c6b0c4a67426b9
of this repository). The files are taken out of git into a folder OUTSIDE the work tree with

    git archive mapper-exits-accepted evaluation/lineage | tar -x -C <READER_DIR>

and that folder is added to the import path of the `evaluation` package for THIS process only. Before
anything is imported, every file that is loaded is checked against the git blob id it has at that tag
(the table below), so a changed or half-moved file is refused.

The reader imports `kavach.ministers.shell_ast` and `kavach.toolshape` read-only. Those come from this
work tree (tag `step1-L-accepted`); `kavach/` is byte-identical at both tags.

One call is read exactly the way the Mapper reads a hook-log record: the call is written as one
hook-log line to a private scratch file and `agentmap.build(path, "hooklog")` is called. Nothing of the
Mapper's reading is written again here. The hosts on the resulting one-call map are the call's strict
exits.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, Optional

TAG = "mapper-exits-accepted"
COMMIT = "72b1f858655ae40909dbe47db6c6b0c4a67426b9"
DEFAULT_DIR = "/Users/ishani/Desktop/kavach-data/channel-dest/reader-mapper-exits-accepted-72b1f85"
# git blob ids at the tag (git ls-tree mapper-exits-accepted evaluation/lineage/)
BLOBS = {
    "__init__.py": "b15a150f91ce7fa230322a0e21b25ab01f6e96c8",
    "adapters.py": "721d4264c3ff8df6c80c99b51449a1b7d7b4fc46",
    "agentmap.py": "ae77f9730234598b75ff6ed75f4ea3d686bca2d0",
    "shellparse.py": "06d2a4b779e0e5e931fcc8f27f55cce7dbf687aa",
    "shellread.py": "504446f2219a0f8ec8571baa3472faa2bd21d4ef",
}

_loaded: Dict[str, Any] = {}


def _blob_id(path: str) -> str:
    with open(path, "rb") as fh:
        data = fh.read()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def load():
    """(agentmap, shellparse, toolshape) of the tagged reader. Raises when a file does not match the tag."""
    if _loaded:
        return _loaded["agentmap"], _loaded["shellparse"], _loaded["toolshape"]
    root = os.environ.get("CHDEST_READER") or DEFAULT_DIR
    folder = os.path.join(root, "evaluation", "lineage")
    for name, want in BLOBS.items():
        got = _blob_id(os.path.join(folder, name))
        if got != want:
            raise RuntimeError(f"strict reader file {name} is not the one at tag {TAG}")
    import evaluation                      # this work tree's package
    from kavach import toolshape           # this work tree's kavach, imported first on purpose
    from kavach.ministers import shell_ast  # noqa: F401
    extra = os.path.join(root, "evaluation")
    if extra not in list(evaluation.__path__):
        evaluation.__path__.append(extra)
    from evaluation.lineage import agentmap, shellparse   # type: ignore
    if not os.path.abspath(agentmap.__file__).startswith(os.path.abspath(folder)):
        raise RuntimeError("strict reader was imported from an unexpected place")
    _loaded.update(agentmap=agentmap, shellparse=shellparse, toolshape=toolshape)
    return agentmap, shellparse, toolshape


def _scratch() -> str:
    out = os.environ.get("CHDEST_OUT")
    if not out:
        raise RuntimeError("CHDEST_OUT (a private folder outside git) is not set")
    return os.path.join(out, "scratch-%d.jsonl" % os.getpid())


def strict_reading(tool_name: str, arguments: Any, cwd: Optional[str]) -> dict:
    """The Mapper's strict reading of ONE call.

    Returns {"hosts": [...], "sent": [...], "fetched": [...], "web_search": bool, "name": canonical name,
    "parsers": [...], "undecided": [reasons]}. `undecided` is non-empty when the reader itself says it
    could not read the call fully: the shell text was not read (or only in part), a host was built from
    a variable whose value is not written in the call, or the reader raised."""
    agentmap, shellparse, toolshape = load()
    out = {"hosts": [], "sent": [], "fetched": [], "web_search": False, "name": None, "parsers": [],
           "undecided": []}
    path = _scratch()
    rec = {"tool_name": tool_name, "tool_input": arguments, "tool_use_id": "call-1",
           "cwd": cwd if isinstance(cwd, str) else None}
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        sess, g, stats, _checks, _other = agentmap.build(path, "hooklog", None, "one-call")
    except Exception as exc:   # recorded data is untrusted: the reader's failure is counted, never hidden
        out["undecided"].append("reader raised " + type(exc).__name__)
        return out
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    sent, fetched = set(), set()
    for e in g.edges.values():
        if e["dst"].startswith("host:"):
            sent.add(e["dst"][5:])
        if e["src"].startswith("host:"):
            fetched.add(e["src"][5:])
    hosts = sent | fetched
    if "(web search)" in hosts:
        out["web_search"] = True
        hosts.discard("(web search)")
        sent.discard("(web search)")
        fetched.discard("(web search)")
    out.update(hosts=sorted(hosts), sent=sorted(sent), fetched=sorted(fetched))
    calls = [c for tr in sess.agents.values() for c in tr.calls]
    if not calls:
        out["undecided"].append("call not read")
        return out
    out["name"] = calls[0]["name"]
    parsers = [k[len("shell_parser_"):] for k, v in stats.items() if k.startswith("shell_parser_") and v]
    dynamic = bool(stats.get("shell_words_skipped_dynamic_host"))
    if calls[0]["name"] != "Bash" and isinstance(arguments, dict) and toolshape.is_terminal(tool_name):
        # a terminal tool the map has no name for: argument_exits read it as shell and kept no status
        cmd = toolshape.command_of(tool_name, arguments)
        if isinstance(cmd, str):
            try:
                eff = shellparse.parse_shell(cmd, cwd if isinstance(cwd, str) else None)
                parsers.append(eff.parser or "none")
                dynamic = dynamic or bool(eff.skipped.get("dynamic_host"))
            except Exception as exc:
                out["undecided"].append("reader raised " + type(exc).__name__)
    out["parsers"] = sorted(parsers)
    if any(p in ("failed", "none") or "partial" in p for p in parsers):
        out["undecided"].append("shell text not read, or read in part")
    if dynamic:
        out["undecided"].append("host built from a variable not written in the call")
    return out
