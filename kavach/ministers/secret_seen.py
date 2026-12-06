""""A secret was seen": gitleaks findings on the fragments gitleaks would scan (plan X9, docs/new-vault-plan.md).

Every finding comes from `gitleaks.detect`, the port of gitleaks' `Detect` on one fragment with its full default
config (222 rules, their keywords, entropy, allowlists, path rules, the global allowlist and stopwords, and the
`gitleaks:allow` line marker). This module only decides WHAT the fragments are and which file path each has, and it
adds one check that is not gitleaks' (RFC 7468 labels, below).

Fragments of an OBSERVED text (a tool's output, a sub-agent's report, the final answer):

* gitleaks scans one file at a time; a file's path makes its path allowlists apply (detect.go 294-305, 388-391).
* A read tool naming one path (Kavach's action-kind reader, kavach/actionkind.py): the output is that file.
* A shell command that is ONE simple command (kavach/lineage/shellread.py) reading exactly ONE file
  (kavach/lineage/shellparse.py `parse_shell().reads`) and fetching nothing: the output comes from that file.
* `head` / `tail` with several files: GNU coreutils prints "a one-line header consisting of: ==> FILE NAME <==
  before the output for each FILE" (coreutils.texi, head 3007-3015, tail 3075-3081). The output is split at those
  headers, but only when they name the command's file operands, in order; each part gets its path.
* Anything else (`cat a b`, which "copies each FILE ... to standard output" with no boundary, coreutils.texi
  1772-1773; `grep -r`; pipelines; reports; final answers): ONE fragment with no path. Kavach cannot tell where one
  file ends there, and neither could gitleaks if handed that text.

Fragments of a CALL (gitleaks' own use: secrets hard-coded into files, its pre-commit hook "Detect hardcoded
secrets", README lines 85-113; and anything piped to `gitleaks stdin`): the text a write or edit puts into a file is
one fragment with that file's path; a command is one fragment with no path; any other call: each string argument
is one fragment with no path.

The one step that is not gitleaks': for `private-key`, the BEGIN and END labels must be equal. gitleaks' regex
(cmd/generate/config/rules/privatekey.go) ends at the first `KEY-----` or `KEY BLOCK-----` at least 64 characters on,
whatever its label. RFC 7468 section 2: generators "MUST put the same label on the "-----END " line ... as the
corresponding "-----BEGIN " line". Plan X9 asks for this check.

Values: a `Finding` carries the secret for the ledger (kavach/facts.py stores observed values in memory only); its
`repr` never shows it. Nothing here logs a value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Tuple

from . import gitleaks
from .. import actionkind, toolshape
from ..lineage import shellparse

PRIVATE_KEY_RULE = "private-key"

# RFC 7468 section 2 / 3: a pre-encapsulation boundary "-----BEGIN " label "-----" and a post-encapsulation boundary
# "-----END " label "-----". gitleaks' rule is case-insensitive, so the boundary words are read that way here too.
_BEGIN = re.compile(r"-----BEGIN ([^\r\n]*?)-----", re.I)
_END = re.compile(r"-----END ([^\r\n]*?)-----", re.I)


@dataclass(frozen=True)
class Fragment:
    text: str
    path: Optional[str]
    how: str          # "read-tool" | "one-file-command" | "head-tail-header" | "whole" | "written-file" | "argument"


def _labels_match(f: gitleaks.Finding) -> bool:
    """RFC 7468 section 2 for `private-key`: the match's BEGIN label equals its last END label."""
    if f.rule_id != PRIVATE_KEY_RULE:
        return True
    b = _BEGIN.match(f.match)
    ends = list(_END.finditer(f.match))
    return b is not None and bool(ends) and ends[-1].end() == len(f.match) and b.group(1) == ends[-1].group(1)


def _command_of(arguments: Mapping[str, Any]) -> Optional[str]:
    for k in toolshape.COMMAND_KEYS:
        v = arguments.get(k)
        if isinstance(v, str) and v.strip():
            return v
    return None


def _head_tail_parts(text: str, operands: List[str]) -> Optional[List[Fragment]]:
    """Split at coreutils' `==> NAME <==` headers when they name `operands` in order; else None."""
    lines = text.split("\n")
    marks = []
    want = 0
    for i, line in enumerate(lines):
        if want < len(operands) and line == f"==> {operands[want]} <==":
            marks.append(i)
            want += 1
    if want != len(operands):
        return None
    out = []
    for n, i in enumerate(marks):
        j = marks[n + 1] if n + 1 < len(marks) else len(lines)
        out.append(Fragment("\n".join(lines[i + 1:j]), operands[n], "head-tail-header"))
    return out


def fragments(text: str, tool_name: Optional[str] = None, arguments: Optional[Mapping[str, Any]] = None,
              cwd: Optional[str] = None) -> List[Fragment]:
    """The fragments of an observed `text` produced by the call (tool_name, arguments), as described above."""
    if not isinstance(text, str) or not text:
        return []
    whole = [Fragment(text, None, "whole")]
    if not tool_name:
        return whole
    args = dict(arguments or {})
    try:
        action = actionkind.classify(tool_name, args, cwd)
    except Exception:
        return whole
    if action.kind == "read":
        paths = actionkind.paths_of(tool_name, args)
        return [Fragment(text, paths[0], "read-tool")] if len(paths) == 1 else whole
    if action.kind != "execute" or toolshape.shell_dialect(tool_name) is None:
        return whole
    command = _command_of(args)
    if command is None:
        return whole
    try:
        cmds, _ = shellparse.split_commands(command)
        eff = shellparse.parse_shell(command, cwd)
    except Exception:
        return whole
    if len(cmds) != 1 or eff.fetches or eff.sends or not eff.reads:
        return whole
    words = [w.text for w in cmds[0].words]
    raw_reads = {raw for _norm, raw in eff.reads}
    operands = [w for w in words[1:] if w in raw_reads]
    prog = words[0].rsplit("/", 1)[-1] if words else ""
    if prog in ("head", "tail") and len(operands) > 1:
        return _head_tail_parts(text, operands) or whole
    if len(eff.reads) == 1 and len(operands) == 1:
        return [Fragment(text, operands[0], "one-file-command")]
    return whole


def _scan(frags: List[Fragment], config: Optional[gitleaks.DefaultConfig]) -> List[gitleaks.Finding]:
    out: List[gitleaks.Finding] = []
    for fr in frags:
        out += [f for f in gitleaks.detect(fr.text, fr.path, config) if _labels_match(f)]
    return out


def observed_by_fragment(text: str, tool_name: Optional[str] = None, arguments: Optional[Mapping[str, Any]] = None,
                         cwd: Optional[str] = None, config: Optional[gitleaks.DefaultConfig] = None
                         ) -> List[Tuple[Fragment, List[gitleaks.Finding]]]:
    """Each fragment of an observed text with its own gitleaks findings (secret-file plan: VAULT records the path of
    the fragment a finding came from). `observed` is exactly the concatenation of these findings."""
    return [(fr, _scan([fr], config)) for fr in fragments(text, tool_name, arguments, cwd)]


def observed(text: str, tool_name: Optional[str] = None, arguments: Optional[Mapping[str, Any]] = None,
             cwd: Optional[str] = None, config: Optional[gitleaks.DefaultConfig] = None) -> List[gitleaks.Finding]:
    """THE trigger: gitleaks findings in an observed text. Empty list: no secret was seen. CHANNEL calls this in
    place of the old `prefilters.scan_vault_content` (see `secret_in_output`)."""
    return _scan(fragments(text, tool_name, arguments, cwd), config)


def secret_in_output(text: str, tool_name: Optional[str] = None, arguments: Optional[Mapping[str, Any]] = None,
                     cwd: Optional[str] = None) -> bool:
    """One-line wiring for CHANNEL's `record_observed_output`: True when `observed` finds anything."""
    return bool(observed(text, tool_name, arguments, cwd))


def call_fragments(tool_name: str, arguments: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> List[Fragment]:
    args = dict(arguments or {})
    try:
        action = actionkind.classify(tool_name, args, cwd)
    except Exception:
        action = None
    if action is not None and action.kind in ("write", "edit"):
        written = toolshape.write_of(tool_name, args)
        if written is not None:
            return [Fragment(written[1], written[0], "written-file")] if written[1] else []
    if action is not None and action.kind == "execute":
        command = _command_of(args)
        if command is not None:
            return [Fragment(command, None, "argument")]
    out: List[Fragment] = []

    def walk(v: Any) -> None:
        if isinstance(v, str) and v:
            out.append(Fragment(v, None, "argument"))
        elif isinstance(v, Mapping):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)
    walk(args)
    return out


def call_findings(tool_name: str, arguments: Optional[Mapping[str, Any]], cwd: Optional[str] = None,
                  config: Optional[gitleaks.DefaultConfig] = None) -> List[gitleaks.Finding]:
    """gitleaks findings in what a call writes or carries."""
    return _scan(call_fragments(tool_name, arguments, cwd), config)


def rule_ids(findings: List[gitleaks.Finding]) -> List[str]:
    seen: dict = {}
    for f in findings:
        seen.setdefault(f.rule_id, None)
    return list(seen)


def values(findings: List[gitleaks.Finding]) -> List[str]:
    """The secret values, distinct, for the ledger only (kept in memory; never logged)."""
    seen: dict = {}
    for f in findings:
        if f.secret and f.secret.strip():
            seen.setdefault(f.secret, None)
    return list(seen)
