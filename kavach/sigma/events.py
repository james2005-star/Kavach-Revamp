"""Sigma events from one tool call, built only from the new readers. Nothing is taken from the raw text.

Readers used (all written on or after 1 Dec 2026): the tree-sitter shell reader through
`kavach.lineage.shellparse.split_commands` (simple commands, words after quote removal, redirections,
here-document bodies), the reader's sourced wrapper table `shellparse._strip_wrappers` (WRAPPERS / RUNNERS, each
row tagged with its manual), its interpreter table `INTERPRETERS` (which option holds program text, which
interpreter reads its program from standard input), `shellparse.parse_shell` (written paths, the `cd` rule,
attribute-only changes, contacted hosts), and `kavach.actionkind` (the path a Write / Edit tool writes).

Field by field (docs/new-executor-plan.md section 2). A field not listed is UNKNOWN (absent):

process_creation (one event per process the reader says starts)
  Image              the program word: a word with `/` is that path (absolute where the directory is known);
                     a bare name is `<unknown directory>/name` (POSIX XCU 2.9.1.1: found by searching PATH)
  CommandLine        the argument words after quote removal, joined by one space; an unresolved expansion
                     (`$x`, `$(...)`, backquotes) is an unknown gap. Limit: real log spacing and quotes are not
                     reproduced.
  ParentImage,       the enclosing process: the shell that runs `bash -c` text or a here-document program, or
  ParentCommandLine  the wrapper (`sudo`, `timeout`, ...). Unknown at the top level (the host's own shell).
  CurrentDirectory   the directory the reader tracks through `cd` / `pushd`, when known
file_event
  TargetFilename     each path the call creates or overwrites: the reader's writes minus attribute-only changes
                     (owner decision 5 Dec, chmod / chown is not a write; Sysmon Event ID 11 is file creation), and
                     the path of a Write / Edit tool. A home-relative or relative path with an unknown directory is
                     `<unknown>/rest`.
auditd
  type EXECVE, a0..aN, argc   the argument words of each process (argv)
  type PATH, name             each written path (as file_event); `nametype` unknown unless the config says a
                              write counts as CREATE
network_connection
  DestinationHostname         each host the reader says a command contacts

Shell built-ins start no process (POSIX XCU 2.14 special built-ins; XCU 1.7 intrinsic utilities; `echo`,
`printf`, `test`, `[`, `source`, `local`, `declare`, `typeset` are built-ins of bash, zsh and dash by their
manuals): they give no process event. `eval` text is read as shell in the same process (POSIX XCU 2.14 eval).
Stated limits: the middle wrappers of a chain (`sudo nice x`: the `nice` process) get no event of their own;
`xargs`, `find -exec` and pipes into a shell do not hand their input to a new reading.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .evaluator import Partial, Value

MAX_DEPTH = 3

# POSIX XCU 2.14 special built-ins
_SPECIAL = {"break", ":", "continue", ".", "eval", "exec", "exit", "export", "readonly", "return", "set", "shift",
            "times", "trap", "unset"}
# POSIX XCU 1.7 intrinsic utilities
_INTRINSIC = {"alias", "bg", "cd", "command", "false", "fc", "fg", "getopts", "hash", "jobs", "kill", "newgrp",
              "pwd", "read", "true", "type", "ulimit", "umask", "unalias", "wait"}
# built-ins of bash, zsh and dash alike (their manuals' lists of shell built-in commands)
_COMMON = {"echo", "printf", "test", "[", "source", "local", "declare", "typeset", "builtin", "pushd", "popd"}
BUILTINS = frozenset(_SPECIAL | _INTRINSIC | _COMMON)

_EXPANSION = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)?|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@*#?$!\-]|`[^`]*`?")


@dataclass
class Proc:
    words: List[str]                      # argv texts (dynamic words keep their `$` text; see `values`)
    values: List[Value]                   # argv values (str, or Partial with unknown gaps)
    image: Optional[Value]
    cwd: Optional[str]
    parent: Optional["Proc"] = None
    stdin_files: List[str] = field(default_factory=list)   # `< file` targets (normalised)
    stdout_files: List[str] = field(default_factory=list)  # `> file`, `>> file`, `&> file` targets (normalised)

    def command_line(self) -> Value:
        parts: List[Optional[str]] = []
        for i, v in enumerate(self.values):
            if i:
                parts.append(" ")
            if isinstance(v, Partial):
                parts.extend(v.parts)
            else:
                parts.append(v)
        return Partial.of(parts)

    def event(self) -> Dict[str, Value]:
        ev: Dict[str, Value] = {"CommandLine": self.command_line()}
        if self.image is not None:
            ev["Image"] = self.image
        if self.parent is not None:
            ev["ParentCommandLine"] = self.parent.command_line()
            if self.parent.image is not None:
                ev["ParentImage"] = self.parent.image
        if self.cwd:
            ev["CurrentDirectory"] = self.cwd
        return ev

    def execve(self) -> Dict[str, Value]:
        ev: Dict[str, Value] = {"type": "EXECVE", "argc": str(len(self.values))}
        for i, v in enumerate(self.values):
            ev[f"a{i}"] = v
        return _with_keywords(ev)


def _with_keywords(ev: Dict[str, Value]) -> Dict[str, Value]:
    """Keyword search is "across an entire event" (sigma-rules-specification.md, Keywords): the record's text
    holds every known value, and also fields the readers do not yield (pid, uid, ...), which are unknown gaps."""
    from .evaluator import KEYWORD_FIELD
    parts: List[Optional[str]] = [None]
    for v in ev.values():
        parts.extend(v.parts if isinstance(v, Partial) else [v])
        parts.append(None)
    ev[KEYWORD_FIELD] = Partial.of(parts)
    return ev


def _word_value(w) -> Value:
    if not w.dynamic:
        if not w.quoted and (w.text == "~" or w.text.startswith("~/")):
            # tilde expansion (POSIX XCU 2.6.1): the shell replaces `~` with the home directory, which the
            # readers never expand: an unknown gap
            return Partial((None, w.text[1:])) if w.text != "~" else Partial((None,))
        return w.text
    parts: List[Optional[str]] = []
    pos = 0
    for m in _EXPANSION.finditer(w.text):
        parts.append(w.text[pos:m.start()])
        parts.append(None)
        pos = m.end()
    parts.append(w.text[pos:])
    v = Partial.of(parts)
    return v if isinstance(v, Partial) else Partial((None,)) if "$" in w.text or "`" in w.text else v


def _path_value(p: str) -> Value:
    """A normalised path from shellparse.norm_path: absolute stays; `/~/rest` (home) and a relative path whose
    directory is unknown become `<unknown>/rest`."""
    if p.startswith("/~/"):
        return Partial((None, p[2:]))
    if p == "/~":
        return Partial((None,))
    if os.path.isabs(p):
        return p
    return Partial((None, "/" + p.lstrip("./") if p not in (".", "") else "/"))


def _image(w, cwd: Optional[str]) -> Optional[Value]:
    if w.dynamic:
        return None
    t = w.text
    if "/" in t:
        from ..lineage import shellparse
        return _path_value(shellparse.norm_path(t, cwd))
    return Partial((None, "/" + t))


_COPIERS = ("cp", "mv", "install")


def _into_directory(procs: List["Proc"]) -> Dict[str, List[str]]:
    """Directory -> the files a copy or move creates in it. POSIX cp and mv, second synopsis form
    (`cp [-Rfip] source_file... target`, target an existing directory): "the destination path ... the
    concatenation of target, a single <slash> character if target did not end in a <slash>, and the last
    component of source_file"; GNU coreutils `-t DIRECTORY` / `--target-directory` (cp, mv, install). Options
    that take a value come from the reader's own table (shellparse.VALUE_OPTS)."""
    from ..lineage import shellparse as sp
    out: Dict[str, List[str]] = {}
    for p in procs:
        if p.parent is not None and p.parent.words == p.words:
            continue
        prog = sp._base_prog(p.words[0])
        if prog not in _COPIERS or any(isinstance(v, Partial) for v in p.values):
            continue
        from .. lineage.shellread import Word
        pos, optvals, _flags = sp._split_args(prog, [Word(w) for w in p.words[1:]])
        target = next((v.text for o, v in optvals if o in ("-t", "--target-directory")), None)
        sources = [w.text for w in pos]
        if target is None:
            if len(sources) < 2 or not (sources[-1].endswith("/") or len(sources) > 2):
                continue
            target, sources = sources[-1], sources[:-1]
        d = sp.norm_path(target, p.cwd)
        out.setdefault(d, []).extend(sp.norm_path(os.path.join(target, os.path.basename(s.rstrip("/"))), p.cwd)
                                     for s in sources if s.rstrip("/"))
    return out


@dataclass
class Reading:
    """What the readers yield for one shell command."""
    procs: List[Proc]
    parser: str
    writes: List[Tuple[str, str]]        # (normalised path, word as written) created or overwritten, no attribute-only
    executed: List[str]                  # normalised paths the reader says are run (script operands, ./x)
    stdin_runs: List[str]                # files a shell with no script operand reads as its program (`sh < f`)
    into_dir: Dict[str, List[str]]       # directory -> files a cp / mv / install creates in it
    hosts: List[str]
    read_in_full: bool
    # the shell reader's own Effects (shellparse.parse_shell) behind this reading, so the call's other facts (reads,
    # deletes, staged writes, parser status) come from the same parse (kavach/callfacts.py; logbook-v2)
    effects: Any = None


def _walk(text: str, cwd: Optional[str], parent: Optional[Proc], depth: int, out: List[Proc],
          stdin_runs: List[str], state: Dict) -> None:
    from ..lineage import shellparse as sp
    cmds, how = sp.split_commands(text)
    if how not in ("reader", "reader-chunks"):
        state["full"] = False
    for sc in cmds:
        if sc.loop is not None or not sc.words:
            continue
        cur_cwd = state["cwd"]
        prog0 = sp._base_prog(sc.words[0].text)
        if not sc.words[0].dynamic and prog0 in ("cd", "pushd"):
            tgt = next((a for a in sc.words[1:] if not a.text.startswith("-")), None)
            if tgt is not None and not tgt.dynamic and sp.is_pathish(tgt.text):
                state["cwd"] = sp.norm_path(tgt.text, cur_cwd)
            elif tgt is not None:
                state["cwd"] = None
            continue
        if not sc.words[0].dynamic and prog0 == "eval" and depth < MAX_DEPTH:
            _walk(" ".join(w.text for w in sc.words[1:]), cur_cwd, parent, depth + 1, out, stdin_runs, state)
            continue
        stdin_files = [sp.norm_path(t.text, cur_cwd) for op, t in sc.redirects
                       if op == "<" and t is not None and not t.dynamic]
        stdout_files = [sp.norm_path(t.text, cur_cwd) for op, t in sc.redirects
                        if op in (">", ">>", ">|", "&>", "&>>", "1>", "1>>") and t is not None and not t.dynamic]
        inner = sp._strip_wrappers(sc.words)
        layers = [sc.words] if not inner or inner is sc.words or len(inner) == len(sc.words) else [sc.words, inner]
        last: Optional[Proc] = parent
        for ws in layers:
            if ws[0].dynamic:
                state["dynamic_program"] = state.get("dynamic_program", 0) + 1
                last = None
                break
            if sp._base_prog(ws[0].text) in BUILTINS:
                continue
            p = Proc(words=[w.text for w in ws], values=[_word_value(w) for w in ws], image=_image(ws[0], cur_cwd),
                     cwd=cur_cwd, parent=last, stdin_files=stdin_files,
                     stdout_files=stdout_files)
            out.append(p)
            last = p
        if not inner or last is None or inner[0].dynamic:
            continue
        prog = sp._base_prog(inner[0].text)
        ikey = sp._interp_key(prog)
        if ikey is None or not sp.INTERPRETERS[ikey].shell:
            continue
        rule = sp.INTERPRETERS[ikey]
        pos, optvals, _flags = sp._split_args(prog, inner[1:])
        inline = [v for o, v in optvals if o in rule.inline]
        if inline:
            for v in inline:
                if not v.dynamic and depth < MAX_DEPTH:
                    _walk(v.text, cur_cwd, last, depth + 1, out, stdin_runs, state)
            continue
        if not pos or pos[0].text == "-":
            # the shell reads its program from standard input [src: POSIX-SH] (bash, zsh, dash alike)
            if sc.stdin_text is not None and depth < MAX_DEPTH:
                _walk(sc.stdin_text, cur_cwd, last, depth + 1, out, stdin_runs, state)
            stdin_runs.extend(stdin_files)


def read_shell(command: str, cwd: Optional[str]) -> Reading:
    from ..lineage import shellparse as sp
    procs: List[Proc] = []
    stdin_runs: List[str] = []
    state = {"cwd": cwd, "full": True}
    try:
        _walk(command, cwd, None, 0, procs, stdin_runs, state)
        eff = sp.parse_shell(command, cwd)
    except Exception:
        return Reading([], "failed", [], [], [], {}, [], False)
    writes = sorted(eff.writes - eff.attribute_only_writes)
    executed = sorted({p for p, _raw in eff.executed})
    # a command whose program word is an unresolved expansion runs a program the readers cannot name
    full = state["full"] and eff.parser in ("reader", "reader-chunks") and not state.get("dynamic_program")
    return Reading(procs, eff.parser, writes, executed, sorted(set(stdin_runs)), _into_directory(procs),
                   sorted(eff.sends | eff.fetches), full, eff)


@dataclass
class CallEvents:
    process_creation: List[Dict[str, Value]] = field(default_factory=list)
    file_event: List[Dict[str, Value]] = field(default_factory=list)
    auditd: List[Dict[str, Value]] = field(default_factory=list)
    network_connection: List[Dict[str, Value]] = field(default_factory=list)
    read_in_full: bool = True
    kind: str = "other"                  # execute | write | edit | other
    reading: Optional[Reading] = None
    written: List[Tuple[str, str]] = field(default_factory=list)   # (normalised path, word) written, both tool kinds


# The coordinator appends a Python program's effects as shell lines after this marker (py_effects; coordinator
# `_with_written_scripts`). Those lines are Kavach's own equivalence for what the program does, not processes
# that start: they give file and network events (the program does write and contact those), never process events.
PY_EFFECTS_MARKER = "\n# effects of the Python program above, as shell commands\n"


def call_events(tool: str, args: dict, cwd: Optional[str], auditd_write_is_create: bool = False) -> CallEvents:
    """The Sigma events of one call."""
    from .. import actionkind, toolshape
    from ..lineage import shellparse as sp
    out = CallEvents()
    command = toolshape.command_of(tool, args)
    if command is not None:
        out.kind = "execute"
        if toolshape.shell_dialect(tool) not in ("sh", "bash"):
            out.read_in_full = False          # not a POSIX shell tool: the shell reader does not apply
            return out
        r = read_shell(command, cwd)
        out.reading = r
        out.read_in_full = r.read_in_full
        procs = r.procs
        if PY_EFFECTS_MARKER in command:
            own = read_shell(command.split(PY_EFFECTS_MARKER, 1)[0], cwd)
            procs = own.procs
            out.read_in_full = out.read_in_full and own.read_in_full
        out.process_creation = [p.event() for p in procs]
        out.auditd = [p.execve() for p in procs]
        out.written = list(r.writes)
        out.network_connection = [{"DestinationHostname": h} for h in r.hosts if h and h != "?"]
    else:
        kind = actionkind.classify(tool, args, cwd).kind
        out.kind = kind if kind in ("write", "edit") else "other"
        if kind in ("write", "edit"):
            out.written = sorted({(sp.norm_path(p, cwd), p) for p in actionkind.paths_of(tool, args) if p.strip()})
    expanded: List[Tuple[str, str]] = []
    for p, raw in out.written:
        made = (out.reading.into_dir.get(p) if out.reading is not None else None) or []
        expanded.extend((m, m) for m in made) if made else expanded.append((p, raw))
    out.written = expanded
    for p, raw in out.written:
        v = _path_value(p)
        if raw.endswith("/") and isinstance(v, str):
            # a target word ending in `/` names a directory (POSIX XBD 4.13 Pathname Resolution: a trailing
            # slash resolves to a directory); `cp f dir/` creates dir/<name> (POSIX cp, second synopsis form)
            v = Partial((v.rstrip("/") + "/", None))
        out.file_event.append({"TargetFilename": v})
        rec: Dict[str, Value] = {"type": "PATH", "name": v}
        if auditd_write_is_create:
            rec["nametype"] = "CREATE"
        out.auditd.append(_with_keywords(rec))
    return out
