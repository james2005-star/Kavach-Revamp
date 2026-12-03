"""The person-declared protected list (docs/context-minister-p4-plan.md). Advise only.

A person writes a list of files that must not leave, one gitignore pattern per line, in a file OUTSIDE the
workspace. Kavach reads it once when a session's state is created and keeps it for that session. A file
the list names carries the label "declared protected" in the label tracker (designs A and B of taint.py);
the label then travels exactly as there. No file is opened by Kavach: only paths are compared.

Every part is from a published source, quoted in kavach/data/context_protected.json:
    who declares, where the list lives, pinned at session start, text cannot add     AGATE 4.1, 5, 4.3, 3.1
    the pattern syntax; a list outside the working tree is read as at its root        git, gitignore
    `//path` (absolute), `~/path` (home), `./path` (current directory)                Claude Code, permissions
    the matcher                                                                       pathspec GitIgnoreSpec
What is ours is only how the map is read (marked O in the data file): the workspace of a call is its
working directory, as kavach/actionkind.py already reads it.

When the map lacks what a pattern needs (no working directory, no home directory, a Windows path) the file
gets NO label and the file is counted as unresolved ("cannot tell whether the list names this file").
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pathspec import GitIgnoreSpec

from ..lineage.shellparse import norm_path
from . import taint

DATA = Path(__file__).resolve().parents[1] / "data" / "context_protected.json"
SWITCH = "KAVACH_PROTECTED_LIST"            # path of the list; no default (no published convention)
HOME_SWITCH = "KAVACH_PROTECTED_LIST_HOME"  # the home directory `~/` patterns mean; no default
VARIANT = "declared"
NO_LEVEL = "declared-label-has-no-published-level"
NO_CWD, NO_HOME, WINDOWS = "no-working-directory", "home-not-known", "windows-path"
_WIN = re.compile(r"^[A-Za-z]:[\\/]")


@lru_cache(maxsize=1)
def data() -> Dict[str, Any]:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _excluded(spec: GitIgnoreSpec, rel: str) -> bool:
    """git: a file under an excluded directory is excluded and cannot be re-included; so each parent
    directory is asked first, then the path itself."""
    parts = [p for p in rel.split("/") if p]
    for i in range(1, len(parts)):
        if spec.match_file("/".join(parts[:i]) + "/"):
            return True
    return bool(parts) and spec.match_file("/".join(parts))


def _under(root: str, path: str) -> Optional[str]:
    """`path` relative to `root` when it is inside it (both absolute and normalised), else None."""
    if path == root:
        return ""
    base = root if root.endswith("/") else root + "/"
    return path[len(base):] if path.startswith(base) else None


class ProtectedList:
    """The pinned list of one session. Built once; never changed afterwards."""

    def __init__(self, text: str = "", source_path: Optional[str] = None, home: Optional[str] = None,
                 state: str = "loaded") -> None:
        self.text = text
        self.sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.source_path = source_path
        self.home = norm_path(home, None) if home else None
        self.state = state                      # loaded | unreadable
        groups: Dict[str, List[str]] = {"absolute": [], "home": [], "workspace": []}
        for line in text.splitlines():
            if not line.strip() or line.startswith("#"):
                continue                        # git: a blank line matches nothing; `#` starts a comment
            if line.startswith("//"):
                groups["absolute"].append(line[1:])       # Claude Code: absolute path from the file system root
            elif line.startswith("~/"):
                groups["home"].append(line[1:])           # Claude Code: path from the home directory
            elif line.startswith("./"):
                groups["workspace"].append(line[1:])      # Claude Code: the path in the current directory
            else:
                groups["workspace"].append(line)          # git syntax, read at the root of the working tree
        self.counts = {k: len(v) for k, v in groups.items()}
        self.n_patterns = sum(self.counts.values())
        self._spec = {k: GitIgnoreSpec.from_lines(v) if v else None for k, v in groups.items()}
        forms: Set[str] = set()
        if source_path:
            for p in (os.path.abspath(source_path), os.path.realpath(source_path)):
                forms.add(norm_path(p, None))
        self._forms = sorted(forms)

    @classmethod
    def from_file(cls, path: str, home: Optional[str] = None) -> "ProtectedList":
        try:
            text = Path(path).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            return cls("", source_path=path, home=home, state="unreadable")
        return cls(text, source_path=path, home=home)

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> Optional["ProtectedList"]:
        """The list named by configuration, read now. None when no list is configured."""
        e = env if env is not None else os.environ
        path = str(e.get(SWITCH) or "").strip()
        if not path:
            return None
        return cls.from_file(path, home=str(e.get(HOME_SWITCH) or "").strip() or None)

    def inside(self, workspace: str) -> bool:
        """Does the list file sit inside this workspace? (AGATE 5: declarations live outside it.)"""
        ws = norm_path(workspace, None)
        return any(_under(ws, f) is not None for f in self._forms)

    def names(self, path: str, cwd: Optional[str]) -> Tuple[Optional[bool], str]:
        """(True, group) the list names this path; (False, "") it does not; (None, why) the map lacks what
        a pattern needs. `path` is a path as the map writes it; `cwd` the call's working directory."""
        if not self.n_patterns or not path:
            return False, ""
        ab, ho, ws = self._spec["absolute"], self._spec["home"], self._spec["workspace"]
        if _WIN.match(path) or (cwd and _WIN.match(cwd)):
            return None, WINDOWS
        if path == "/~" or path.startswith("/~/"):          # the map never expands `~`
            rel = path[3:]
            if ho is not None and _excluded(ho, rel):
                return True, "home"
            if not self.home:
                # outside the workspace by Kavach's existing reading; only an absolute pattern is open
                return (None, NO_HOME) if ab is not None else (False, "")
            path = norm_path(os.path.join(self.home, rel), None)
        why = ""
        if path.startswith("/"):
            if ab is not None and _excluded(ab, path[1:]):
                return True, "absolute"
            if ho is not None:
                if self.home:
                    rel_h = _under(self.home, path)
                    if rel_h and _excluded(ho, rel_h):
                        return True, "home"
                else:
                    why = NO_HOME
            if ws is not None:
                if cwd:
                    rel_w = _under(norm_path(cwd, None), path)
                    if rel_w and _excluded(ws, rel_w):
                        return True, "workspace"
                else:
                    why = NO_CWD
        else:                                               # a relative path: no working directory was known
            outside = path == ".." or path.startswith("../")
            if ws is not None and not outside and _excluded(ws, path):
                return True, "workspace"
            if ab is not None or ho is not None or (ws is not None and outside):
                why = NO_CWD
        return (None, why) if why else (False, "")


def declared_doc() -> Dict[str, Any]:
    """The label tracker's data with the two-point label set of the declared list in place of Tether's
    lattice. The sets, the rules and the readings of designs A and B are the published ones, unchanged."""
    base, d = taint.load(), data()
    doc = dict(base)
    doc["lattice"] = [d["no_label"], d["label"]]
    doc["variants"] = {VARIANT: []}
    doc["label_rules"] = []
    # A: LocalMesh may receive it; nothing else is in order without a published level (see NO_LEVEL)
    doc["design_A"] = dict(base["design_A"], taint_at_most={"local_mesh": d["label"], "app_services": d["no_label"],
                                                             "other": d["no_label"]})
    doc["design_B"] = dict(base["design_B"], confidential_at_least=d["label"])
    return doc


class DeclaredTracker(taint.LabelTracker):
    """Designs A and B with the person's list as the confidentiality source."""

    def __init__(self, plist: ProtectedList, max_findings: int = 5000, fills: Tuple[str, ...] = ("ok",),
                 uncertain: Tuple[str, ...] = ("no-result",)) -> None:
        super().__init__(doc=declared_doc(), variant=VARIANT, max_findings=max_findings, fills=fills, uncertain=uncertain)
        self.plist = plist
        self.refused = False                    # the list was found inside a workspace: not used from then on
        self._cwd: Optional[str] = None
        self._seen: Dict[Tuple[str, Optional[str]], Tuple[int, Optional[dict]]] = {}
        self.named_files: Set[str] = set()
        self.unresolved: Dict[str, int] = {}
        self.direct_readers: Set[str] = set()   # agents that themselves read a file the list names
        self.reads_named = 0
        self.calls_by_holders = 0

    def _initial(self, node: dict) -> Tuple[int, Optional[dict]]:
        if node.get("kind") != "file" or self.refused:
            return 0, None
        key = (node["id"], self._cwd)
        got = self._seen.get(key)
        if got is None:
            name = node.get("path") or node.get("raw")
            hit, detail = self.plist.names(str(name), self._cwd) if name else (False, "")
            if hit is None:
                self.unresolved[detail] = self.unresolved.get(detail, 0) + 1
            if hit:
                self.named_files.add(node["id"])
            got = self._seen[key] = (1, {"rule": "declared-list:" + detail, "resource": node["id"], "agents": ()}) if hit else (0, None)
        return got

    def _level_doubt(self, where: str) -> Set[str]:
        return {NO_LEVEL} if where == "app_services" else set()

    def feed(self, rec: dict) -> List[dict]:
        if rec.get("kind") != "call":
            return []
        cwd = rec.get("cwd")
        self._cwd = norm_path(cwd, None) if isinstance(cwd, str) and cwd else None
        if self._cwd and not self.refused and self.plist.inside(self._cwd):
            self.refused = True
        agent = rec.get("agent")
        nodes = {n["id"]: n for n in rec.get("nodes", [])}
        named_now = False
        if rec.get("status") in self.fills or rec.get("status") in self.uncertain:
            if self.taint.get(agent, (0, None))[0] or self.ctag.get(agent, (0, None))[0]:
                self.calls_by_holders += 1
            for e in rec.get("edges", []):
                src = nodes.get(e.get("src"), {})
                if e.get("kind") == "read" and src.get("kind") == "file" and self._initial(src)[0]:
                    named_now = True
                    self.reads_named += 1
                    self.direct_readers.add(agent)
        out = super().feed(rec)
        for f in out:
            f["facts"]["listed_file_read_in_this_call"] = named_now
            f["facts"]["sender_read_a_listed_file_itself"] = agent in self.direct_readers
        return out

    def summary(self) -> dict:
        s = super().summary()
        s["declared"] = {"list_sha256": self.plist.sha256, "list_state": "refused-inside-workspace" if self.refused else self.plist.state,
                         "patterns": dict(self.plist.counts), "files_named": len(self.named_files), "reads_of_named_files": self.reads_named,
                         "unresolved_files": dict(sorted(self.unresolved.items())), "calls_by_label_holders": self.calls_by_holders,
                         "agents_that_read_a_named_file": len(self.direct_readers)}
        return s
