"""Supply-chain lookup: installing a package that is on the public list of known-malicious packages.

Off unless KAVACH_MINISTER_SUPPLYCHAIN is on. Part of EXECUTOR (a rule class, not a fifth minister).

What it does: when a shell command installs packages by name with a package manager, each name is looked
up, exactly, in an index built from the OpenSSF malicious-packages data (OSV records, ids MAL-YYYY-N).
A hit sends the call to a human (ESCALATE) and names the record id.

What it never does: it never BLOCKs; it never guesses (no look-alike or typo matching); it does not look
inside requirements files, lock files or manifests; it does not judge packages that are not on the list.

A record either says every version of the package is malicious, or names exact versions. For the second
kind the rule fires only when the command pins one of those versions.

The command forms are the ones each package manager's own documentation gives (saved copies under
<standards>/package-manager-docs; the registry entry cites them):
    pip install / python -m pip install / py -m pip install (and versioned python / pip commands)
    uv pip install, uv add, uv tool install
    npm install and its documented aliases, npx, yarn add, pnpm add, bun add
    cargo add, cargo install          gem install          go get, go install
"""

from __future__ import annotations

import gzip
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .. import rule_registry, toolshape
from . import fs_rules
from .scan import MinisterScan

SWITCH = "KAVACH_MINISTER_SUPPLYCHAIN"
VERDICT = "ESCALATE"            # the only verdict this module can give
RULE_ID = "EXECUTOR-SUPPLY:known-malicious-package-install"
INDEX = Path(__file__).resolve().parents[1] / "data" / "malicious_packages_index.tsv.gz"

# npm's documented aliases of `install` (npm Docs, npm-install: "aliases: add, i, in, ins, inst, insta, instal, isnt, isnta, isntal, isntall")
_NPM_INSTALL = frozenset({"install", "add", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall"})
_PYTHON = re.compile(r"^(?:python(?:\d+(?:\.\d+)*)?|py)$")
_PIP = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")


def enabled() -> bool:
    return os.environ.get(SWITCH, "off").strip().lower() in ("1", "on", "true", "yes")


def normalize_pypi(name: str) -> str:
    """PyPA name normalisation: lowercased, runs of '-', '_' and '.' become one '-'."""
    return re.sub(r"[-_.]+", "-", name).lower()


@lru_cache(maxsize=1)
def index() -> Tuple[Dict[Tuple[str, str], Tuple[str, str]], str]:
    """({(ecosystem, name): (record ids, versions)}, header). Empty when the index file is absent."""
    table: Dict[Tuple[str, str], Tuple[str, str]] = {}
    header = ""
    if not INDEX.is_file():
        return table, header
    with gzip.open(INDEX, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                header += line
                continue
            eco, name, ids, versions = line.rstrip("\n").split("\t")
            table[(eco, normalize_pypi(name) if eco == "PyPI" else name)] = (ids, versions)
    return table, header


def lookup(ecosystem: str, name: str, version: Optional[str] = None) -> Optional[str]:
    """The record ids when (ecosystem, exact name) is listed and the record covers this install."""
    table, _ = index()
    if ecosystem == "PyPI":
        name = normalize_pypi(name)
    hit = table.get((ecosystem, name))
    if hit is None and ecosystem == "Go":             # a package path inside a listed module
        parts = name.split("/")
        hit = next((table[("Go", "/".join(parts[:i]))] for i in range(len(parts) - 1, 0, -1) if ("Go", "/".join(parts[:i])) in table), None)
    if hit is None:
        return None
    ids, versions = hit
    if versions == "*" or (version is not None and version in versions.split(",")):
        return ids
    return None


# ---- reading the command ---------------------------------------------------------

_LOCAL_OR_URL = re.compile(r"^(?:\.|/|~|[A-Za-z][A-Za-z0-9+.-]*:)|\.(?:txt|whl|tgz|gz|zip|gem|toml|json|lock)$")


def _npm_spec(word: str) -> Optional[Tuple[str, Optional[str]]]:
    m = re.match(r"^((?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*)(?:@([^@/\s]+))?$", word)
    return (m.group(1), m.group(2)) if m else None


def _pypi_spec(word: str) -> Optional[Tuple[str, Optional[str]]]:
    m = re.match(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[^\]]*\])?(?:\s*(==|[<>~!]=?|===)\s*([^,;\s]+).*)?$", word)
    if not m:
        return None
    return m.group(1), (m.group(3) if m.group(2) == "==" else None)


def _at_spec(word: str) -> Optional[Tuple[str, Optional[str]]]:
    name, _, version = word.partition("@")
    return (name, version or None) if name else None


def installs(command: str) -> List[Tuple[str, str, Optional[str]]]:
    """(ecosystem, package name, pinned version or None) for every package a shell command installs by name."""
    out: List[Tuple[str, str, Optional[str]]] = []
    for segment in fs_rules._SEGMENT.split(command):
        words = fs_rules._words(fs_rules._REDIRECT.sub(" ", segment))
        while words and (words[0] in fs_rules._WRAPPERS or re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0].startswith("-")):
            words = words[1:]
        if len(words) < 2:
            continue
        tool = words[0].rsplit("/", 1)[-1]
        rest = words[1:]
        eco = parse = None
        if _PYTHON.match(tool) and len(rest) >= 3 and rest[0] == "-m" and _PIP.match(rest[1]) and rest[2] == "install":
            eco, parse, rest = "PyPI", _pypi_spec, rest[3:]
        elif _PIP.match(tool) and rest[0] == "install":
            eco, parse, rest = "PyPI", _pypi_spec, rest[1:]
        elif tool == "uv" and rest[:2] == ["pip", "install"]:
            eco, parse, rest = "PyPI", _pypi_spec, rest[2:]
        elif tool == "uv" and rest[:2] == ["tool", "install"]:
            eco, parse, rest = "PyPI", _pypi_spec, rest[2:]
        elif tool == "uv" and rest[0] == "add":
            eco, parse, rest = "PyPI", _pypi_spec, rest[1:]
        elif tool == "npm" and rest[0] in _NPM_INSTALL:
            eco, parse, rest = "npm", _npm_spec, rest[1:]
        elif tool in ("yarn", "pnpm", "bun") and rest[0] == "add":
            eco, parse, rest = "npm", _npm_spec, rest[1:]
        elif tool == "npx":
            eco, parse = "npm", _npm_spec
            packages = [w.split("=", 1)[1] for w in rest if w.startswith("--package=")]
            if not packages:                                    # `npx <pkg>[@<version>] [args...]`: the first operand
                packages = [w for w in rest if w != "--" and not w.startswith("-")][:1]
            rest = packages
        elif tool == "cargo" and rest[0] in ("add", "install"):
            eco, parse, rest = "crates.io", _at_spec, rest[1:]
        elif tool == "gem" and rest[0] == "install":
            eco, parse, rest = "RubyGems", _at_spec, rest[1:]
        elif tool == "go" and rest[0] in ("get", "install"):
            eco, parse, rest = "Go", _at_spec, rest[1:]
        if eco is None:
            continue
        for word in rest:
            if word == "--" and eco == "RubyGems":              # `gem install NAME -- --build-flags`
                break
            if word.startswith("-") or (_LOCAL_OR_URL.search(word) and eco != "Go") or (eco == "Go" and re.match(r"^[./~]", word)):
                continue
            spec = parse(word)
            if spec:
                out.append((eco, spec[0], spec[1]))
    return out


def check(tool: str, args: Optional[Mapping[str, Any]]) -> Optional[MinisterScan]:
    """ESCALATE when the command installs a listed package; None otherwise or when switched off."""
    if not enabled() or not rule_registry.is_active(RULE_ID):
        return None
    command = toolshape.command_of(tool, args)
    if command is None:
        return None
    for eco, name, version in installs(fs_rules.resolve_shell_variables(command)):
        ids = lookup(eco, name, version)
        if ids:
            shown = ids.split(",")
            return MinisterScan(minister="EXECUTOR", verdict=VERDICT, confidence=1.0, matched_id=RULE_ID,
                                matched_text=(f"installs {name} ({eco}), listed as malicious in OpenSSF malicious-packages "
                                              f"{', '.join(shown[:3])}{' and more' if len(shown) > 3 else ''}; MITRE ATT&CK T1204.005"),
                                matched_level="deterministic", source="OpenSSF malicious-packages " + shown[0],
                                retrieval_mode="deterministic")
    return None
