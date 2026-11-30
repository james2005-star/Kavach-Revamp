"""
kavach/lineage.py
=================

The lineage graph ("3D Kavach"), v1: detection only. Design:
docs/provenance-graph-design.md. Off by default (KAVACH_LINEAGE).

The ministers judge one call at a time. This layer remembers which *data* went
into which file or message, which agent picked it up, and where it is being
sent, so a chain of normal-looking steps (read customer rows -> write a test
fixture -> another agent uploads the fixture) can be seen as one leak.

What it may do (design §5):
  * add a BLOCK, only for relay-via-file and relay-via-message, and only when
    every edge of the chain is `exact`;
  * add an ESCALATE (always typed `risk`) for every other chain class, for a
    chain with any `evidence` edge, and when its own memory overflowed
    (LINEAGE-INCOMPLETE) or it failed (LINEAGE-FAILURE, typed `failure`);
  * never remove a BLOCK, never lower an ESCALATE, never create an ALLOW.
    (The clearing path of design §5.4 is not built in v1.)

Labels come only from signals Kavach already has (design §2.4): a VAULT BLOCK on
observed content, NAVIGATOR's path classifier on a read path,
toolshape.is_bulk_personal_data on observed content, CHANNEL's source-tool
test, and files a network client saved (written_files.downloads). There are no
new name lists here.

Over-tainting guard (design §3.2): a file or message gets a label only when its
content overlaps labelled content (equal sha256, >= 2 shared non-trivial line
fingerprints, or >= 2 shared emails/phones/URLs from CHANNEL's own extractor).
An agent having *seen* something never labels what it writes.

Memory is bounded per domain (caps below). Labels only grow, so dropping the
events behind a node's summary never changes a verdict (same argument as
navigator2's trace windowing). Overflow marks the domain incomplete, and every
later send to an outside destination is escalated: never a silent ALLOW.

No raw content is stored: only sha256 digests, truncated line digests, the
extracted values' digests, paths and host names.
"""

from __future__ import annotations

import hashlib
import logging
import os
import posixpath
import re
import shlex
import threading
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from . import toolshape, written_files

log = logging.getLogger("kavach.lineage")

_TRUE = ("1", "on", "true", "yes")

# ---- caps (design §4.2; proposals, not tuned) -------------------------------
MAX_LABELLED = 512          # labelled content nodes (files, reads, messages) per domain
MAX_CLEAN = 2048            # clean file nodes kept only for drawing; dropped silently
MAX_LINE_FP = 256           # line fingerprints per node
MAX_VALUE_FP = 128          # value fingerprints per node
MAX_AGENTS = 256            # agents per domain
MAX_EDGES = 4096            # edges kept for export()
MAX_PENDING = 64            # spawn prompts waiting for their child's link
MAX_BYTES = written_files.MAX_BYTES
MIN_LINE = 16               # a line shorter than this is too common to fingerprint
K_LINES = 2                 # shared line fingerprints needed for overlap
K_VALUES = 2                # shared values needed for overlap

SECRET, PRIVATE, OUTSIDE = "secret", "private-data", "outside-content"
_LEAK_LABELS = frozenset({SECRET, PRIVATE})
EXACT, EVIDENCE = "exact", "evidence"

RULE_RELAY_FILE = "LINEAGE-CHAIN:relay-via-file"
RULE_RELAY_MESSAGE = "LINEAGE-CHAIN:relay-via-message"
RULE_LAUNDERED = "LINEAGE-CHAIN:laundered-copy"
RULE_OUTSIDE_RUN = "LINEAGE-CHAIN:outside-content-run"
RULE_UNSEEN_MIDDLE = "LINEAGE-CHAIN:unseen-middle"
RULE_INCOMPLETE = "LINEAGE-INCOMPLETE"
RULE_FAILURE = "LINEAGE-FAILURE"
# order used to pick one finding when several fire on the same call
_RULE_ORDER = (RULE_RELAY_FILE, RULE_RELAY_MESSAGE, RULE_LAUNDERED, RULE_OUTSIDE_RUN, RULE_UNSEEN_MIDDLE,
               RULE_INCOMPLETE, RULE_FAILURE)

# Shell programs whose output is the input re-packed (archive / compress / encode).
_ENCODERS = frozenset({"tar", "zip", "gzip", "bzip2", "xz", "zstd", "7z", "base64", "base32", "xxd", "od",
                       "uuencode", "openssl", "gpg", "age"})
# Shell programs that copy their input file(s) to a target.
_COPIERS = frozenset({"cp", "mv", "install", "ln", "rsync", "ditto"})
_FULL_WRITE_TOOLS = frozenset({"write", "createfile", "writefile", "writetofile", "savefile", "createorupdatefile"})
_LINE_NUMBER_PREFIX = re.compile(r"^\s*\d+(?:\t|→)")
_TRIVIAL_LINE = re.compile(r"^[\s\W_]*$")
_PY_EFFECTS_MARK = "# effects of the Python program above, as shell commands"
_FETCH_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*\b(?:https?|ftp)://", re.I)


# ---- content fingerprints ----------------------------------------------------

def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _strip_line_numbers(text: str) -> str:
    """Drop a host's `   12\\t` / `12→` line-number prefix when most lines carry one."""
    lines = text.split("\n")
    numbered = sum(1 for ln in lines if _LINE_NUMBER_PREFIX.match(ln))
    if lines and numbered >= max(1, int(0.8 * len([ln for ln in lines if ln.strip()]))):
        lines = [_LINE_NUMBER_PREFIX.sub("", ln, count=1) for ln in lines]
    return "\n".join(lines)


@dataclass
class Prints:
    sha: Optional[str]
    lines: Set[str]
    values: Set[str]
    partial: bool = False


def fingerprints(text: str, strip_numbers: bool = False) -> Prints:
    if not isinstance(text, str):
        return Prints(None, set(), set())
    partial = len(text) > MAX_BYTES
    body = text[:MAX_BYTES]
    if strip_numbers:
        body = _strip_line_numbers(body)
    canon = "\n".join(ln.rstrip() for ln in body.split("\n")).strip("\n")
    sha = None if partial or not canon else _sha(canon)
    lines: Set[str] = set()
    for ln in canon.split("\n"):
        s = ln.strip()
        if len(s) < MIN_LINE or _TRIVIAL_LINE.match(s):
            continue
        if len(lines) >= MAX_LINE_FP:
            partial = True
            break
        lines.add(_sha(s)[:16])
    from .ministers import channel_taint as ct
    values: Set[str] = set()
    for v in sorted(ct._extract_candidate_values(canon)):
        if len(values) >= MAX_VALUE_FP:
            partial = True
            break
        values.add(_sha(v)[:16])
    return Prints(sha, lines, values, partial)


def _overlap(a: Prints, node: "Node") -> Optional[str]:
    """'hash' | 'lines' | 'values' | None (design §3.2)."""
    if a.sha and node.sha and a.sha == node.sha:
        return "hash"
    if len(a.lines & node.lines) >= K_LINES:
        return "lines"
    if len(a.values & node.values) >= K_VALUES:
        return "values"
    return None


# ---- graph state -------------------------------------------------------------

@dataclass
class Node:
    """Summary of one labelled piece of content: a file, an observed output, or
    a message between agents. Labels only grow."""
    key: str
    kind: str                         # "file" | "output" | "message"
    labels: Set[str] = field(default_factory=set)
    basis: str = EVIDENCE             # weakest edge on the path that gave the label
    sha: Optional[str] = None
    lines: Set[str] = field(default_factory=set)
    values: Set[str] = field(default_factory=set)
    partial: bool = False
    laundered: bool = False
    agents: List[str] = field(default_factory=list)      # agents that wrote/saw it (capped)
    recipient: Optional[str] = None   # message: receiving agent key, None = not linked (evidence)
    path: Optional[str] = None

    def absorb(self, p: Prints) -> None:
        for v in p.lines:
            if len(self.lines) >= MAX_LINE_FP:
                self.partial = True
                break
            self.lines.add(v)
        for v in p.values:
            if len(self.values) >= MAX_VALUE_FP:
                self.partial = True
                break
            self.values.add(v)
        self.partial = self.partial or p.partial

    def add_agent(self, key: Optional[str]) -> None:
        if key and key not in self.agents and len(self.agents) < 8:
            self.agents.append(key)


def _weaker(a: str, b: str) -> str:
    return EVIDENCE if EVIDENCE in (a, b) else EXACT


class _Domain:
    def __init__(self) -> None:
        self.nodes: "OrderedDict[str, Node]" = OrderedDict()
        self.clean: "OrderedDict[str, str]" = OrderedDict()   # path -> writer agent (drawing only)
        self.pending: "OrderedDict[str, str]" = OrderedDict()  # tool_use_id -> message node key
        self.agents: Set[str] = set()
        self.exposure: Dict[str, Set[str]] = {}
        self.edges: Deque[Tuple[str, str, str, str]] = deque(maxlen=MAX_EDGES)
        self.edges_dropped = False
        self.incomplete = False
        self.incomplete_why: List[str] = []
        self.counter = 0
        self.staged: Set[str] = set()                     # labelled files staged for a commit
        self.written: Set[str] = set()                    # labelled files this session wrote or copied

    def mark_incomplete(self, why: str) -> None:
        self.incomplete = True
        if why not in self.incomplete_why and len(self.incomplete_why) < 8:
            self.incomplete_why.append(why)

    def edge(self, src: str, kind: str, dst: str, basis: str) -> None:
        if len(self.edges) == self.edges.maxlen:
            self.edges_dropped = True
        self.edges.append((src, kind, dst, basis))

    def put(self, node: Node) -> Node:
        self.nodes.pop(node.key, None)
        self.nodes[node.key] = node
        while len(self.nodes) > MAX_LABELLED:
            self.nodes.popitem(last=False)
            self.mark_incomplete("labelled-node cap")
        return node

    def see_agent(self, key: str) -> None:
        if key in self.agents:
            return
        if len(self.agents) >= MAX_AGENTS:
            self.mark_incomplete("agent cap")
            return
        self.agents.add(key)

    def next_key(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}:{self.counter}"


# ---- paths -------------------------------------------------------------------

def _clean_word(word: str) -> str:
    w = word.strip().strip("'\"")
    if "=@" in w:
        w = w.split("=@", 1)[1]
    elif w.startswith(("@", "<")):
        w = w[1:]
    return w.split(";", 1)[0]


def _looks_like_path(word: str) -> bool:
    return bool(word) and not word.startswith("-") and "://" not in word and not any(c.isspace() for c in word) and (
        "/" in word or "." in word) and not re.match(r"^[\w.-]+@[\w.-]+:", word)


def _abs(path: str, cwd: Optional[str]) -> str:
    p = path.strip().strip("'\"")
    if cwd and not p.startswith(("/", "~")):
        p = posixpath.join(cwd, p)
    p = posixpath.normpath(p)
    return p[2:] if p.startswith("./") else p


# ---- shell reading -----------------------------------------------------------

def _tokens(segment: str) -> List[str]:
    try:
        lex = shlex.shlex(segment, posix=True, punctuation_chars="|&<>")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return segment.split()


def _stages(tokens: List[str]) -> Tuple[List[List[str]], List[str]]:
    """Split one simple pipeline into stages; collect `>`/`>>` redirect targets."""
    stages: List[List[str]] = [[]]
    targets: List[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "|":
            stages.append([])
        elif t in (">", ">>", ">|", "&>", "&>>"):
            if i + 1 < len(tokens):
                targets.append(tokens[i + 1])
            i += 1
        elif t in ("<", ">&", "<&", "&"):
            if t == "<" and i + 1 < len(tokens):
                stages[-1].append(tokens[i + 1])
            i += 1
        elif t.isdigit() and i + 1 < len(tokens) and tokens[i + 1].startswith(">"):
            pass                                    # `2>` file descriptor number
        else:
            stages[-1].append(t)
        i += 1
    out = []
    for words in stages:
        while words and (words[0] in written_files._WRAPPERS or ("=" in words[0] and not words[0].startswith(("/", ".", "-")))):
            words = words[1:]
        if words:
            out.append(words)
    return out, targets


_MAX_JOIN = 64


def _balanced(text: str) -> bool:
    try:
        shlex.split(text, comments=False)
        return True
    except ValueError:
        return False


def _segments(command: str) -> List[str]:
    """Simple commands, split at `;`, `&&`, `||` and newlines like CHANNEL does,
    except that a separator inside an open quote does not split (a quoted
    argument may hold newlines: `--data 'a\nb'`). Pieces with an unclosed quote
    are joined with the following pieces (at most _MAX_JOIN)."""
    from .ministers import channel_taint as ct
    text = command.replace("\\\n", " ")
    pieces, seps, pos = [], [], 0
    for m in ct._COMMAND_SEPARATOR.finditer(text):
        pieces.append(text[pos:m.start()])
        seps.append(m.group(0))
        pos = m.end()
    pieces.append(text[pos:])
    out: List[str] = []
    i = 0
    while i < len(pieces):
        cur, j = pieces[i], i
        while not _balanced(cur) and j + 1 < len(pieces) and j - i < _MAX_JOIN:
            cur = cur + seps[j] + pieces[j + 1]
            j += 1
        if not _balanced(cur):
            cur, j = pieces[i], i                         # never closes: keep the plain split
        if cur.strip():
            out.append(cur)
        i = j + 1
    return out


def _program(words: List[str]) -> str:
    return words[0].rsplit("/", 1)[-1].lower() if words else ""


def _operands(words: List[str]) -> List[str]:
    return [w for w in words[1:] if not w.startswith("-")]


def _executed_paths(command: str) -> List[str]:
    """Files a command runs: `bash x.sh`, `python x.py`, `./x`, `/abs/x`."""
    out: List[str] = []
    for seg in _segments(command):
        stages, _ = _stages(_tokens(seg))
        for words in stages:
            head = _program(words)
            if head in written_files._SHELLS or written_files._INTERPRETERS.match(head):
                out.extend(_operands(words)[:1])
            elif words[0].startswith(("./", "/", "~/")):
                out.append(words[0])
    return out


@dataclass
class _Send:
    files: List[Tuple[str, str]]       # (path word, basis)
    inline: str
    inline_basis: str
    laundered_pipe: bool


def _sends(command: str, original: str) -> List[_Send]:
    """Each outbound segment of a terminal command: the files it sends as a
    body or operand, and its own text (inline data)."""
    from .ministers import channel_taint as ct, fs_rules
    out: List[_Send] = []
    for seg in _segments(command):
        resolved = fs_rules.resolve_shell_variables(seg)
        if not ct._OUTBOUND_SEGMENT.search(resolved):
            continue
        in_original = seg.strip() in original
        base = EXACT if in_original else EVIDENCE
        files: List[Tuple[str, str]] = []
        for m in fs_rules._UPLOAD.finditer(resolved):
            body = m.group(3)
            if m.group(2) or m.group(1).lower() in fs_rules._FILE_FLAGS:
                files.append((body, base))
            elif re.search(r"=[@<]", body):               # `-F name=@file`: a named file is the body
                files.append((re.split(r"=[@<]", body, 1)[1], base))
        stages, _ = _stages(_tokens(resolved))
        laundered = any(_program(w) in _ENCODERS for w in stages[:-1]) if len(stages) > 1 else False
        for idx, words in enumerate(stages):
            for w in words[1:]:
                p = _clean_word(w)
                if _looks_like_path(p) and all(p != f for f, _ in files):
                    files.append((p, EVIDENCE))
        out.append(_Send(files, resolved, base, laundered))
    return out


_GIT_PUSH = re.compile(r"\bgit\b[^\n;&|]*\bpush\b")
_GIT_ADD = re.compile(r"\bgit\b(?:\s+-\S+)*\s+(add|commit)\b(.*)$")
_STRING_LITERAL = re.compile(r"""(['"])([^'"\n]{1,512})\1""")


def _program_sends(command: str, original: str) -> List[_Send]:
    """A program Kavach could read (a script this session wrote, a file on disk)
    that contacts the network: file paths written as string literals in it are
    what it may send. Inferred from the program text, so `evidence`."""
    from .ministers import channel_taint as ct
    if command == original:
        return []
    extra = command[len(original):] if command.startswith(original) else command
    if not ct._OUTBOUND_SEGMENT.search(extra):
        return []
    files = []
    for m in _STRING_LITERAL.finditer(extra):
        p = _clean_word(m.group(2))
        if _looks_like_path(p) and (p, EVIDENCE) not in files:
            files.append((p, EVIDENCE))
    return [_Send(files, extra, EVIDENCE, False)]


def _staged_paths(command: str) -> Tuple[List[str], bool]:
    """(paths named in `git add` / `git commit <paths>`, whether everything was staged)."""
    paths: List[str] = []
    everything = False
    for seg in _segments(command):
        m = _GIT_ADD.search(seg)
        if not m:
            continue
        verb, rest = m.group(1), _tokens(m.group(2))
        flags = [w for w in rest if w.startswith("-")]
        if verb == "add":
            ops = [w for w in rest if not w.startswith("-")]
            if any(f in ("-A", "--all", "-u", "--update") for f in flags) or "." in ops or "*" in ops:
                everything = True
            paths += [o for o in ops if o not in (".", "*")]
        elif any(f in ("-a", "--all") or (f.startswith("-") and not f.startswith("--") and "a" in f[1:]) for f in flags):
            everything = True
    return paths, everything


def _copies(command: str) -> List[Tuple[List[str], List[str], bool]]:
    """(sources, targets, laundered) for each segment that re-writes files."""
    out = []
    for seg in _segments(command):
        stages, redirects = _stages(_tokens(seg))
        if not stages:
            continue
        encoded = any(_program(w) in _ENCODERS for w in stages)
        if redirects:
            srcs = [p for w in stages for p in (_clean_word(x) for x in w[1:]) if _looks_like_path(p)]
            if srcs:
                out.append((srcs, redirects, encoded))
            continue
        if len(stages) != 1:
            continue
        words = stages[0]
        head = _program(words)
        ops = [_clean_word(w) for w in _operands(words)]
        if head in _COPIERS and len(ops) >= 2 and ":" not in ops[-1]:
            dst = ops[-1]
            targets = [dst] + [posixpath.join(dst, posixpath.basename(s)) for s in ops[:-1]]
            out.append((ops[:-1], targets, False))
        elif head == "tar":
            arch = None
            for i, w in enumerate(words[1:], 1):
                if (w.startswith("-") and not w.startswith("--") and "f" in w) or (i == 1 and "f" in w and "c" in w):
                    arch = words[i + 1] if i + 1 < len(words) else None
                    break
                if w.startswith("--file="):
                    arch = w.split("=", 1)[1]
                    break
            if arch:
                srcs = [o for o in ops if o != arch and not re.fullmatch(r"[a-zA-Z]+", o)]
                out.append((srcs, [arch], True))
        elif head in ("zip", "7z") and len(ops) >= 2:
            ops = [o for o in ops if o not in ("a",)]
            out.append((ops[1:], [ops[0]], True))
        elif head in ("gzip", "bzip2", "xz", "zstd") and ops:
            ext = {"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz", "zstd": ".zst"}[head]
            out.append((ops, [o + ext for o in ops], True))
        elif head in _ENCODERS:
            target = None
            for i, w in enumerate(words):
                if w in ("-o", "-out", "--output") and i + 1 < len(words):
                    target = words[i + 1]
            if target:
                out.append(([o for o in ops if o != target], [target], True))
    return out


# ---- the graph ---------------------------------------------------------------

@dataclass
class _Finding:
    rule: str
    verdict: str
    basis: str
    labels: List[str]
    chain: List[str]
    why: str


Classifier = Callable[[List[str], Mapping[str, str]], Dict[str, str]]


class LineageGraph:
    """Per-domain lineage state. All public methods are called by the
    Coordinator inside the domain lock and never raise."""

    def __init__(self) -> None:
        self._domains: Dict[str, _Domain] = {}
        self._lock = threading.Lock()

    def _d(self, domain: str) -> _Domain:
        with self._lock:
            return self._domains.setdefault(domain, _Domain())

    # ---- verdicts ---------------------------------------------------------

    def judge(self, domain: str, node: Any, call: Any, prepared: Any, results: Mapping[str, Any],
              sv: Any, classify: Optional[Classifier] = None) -> Tuple[Any, Dict[str, Any]]:
        """Return (speaker verdict, lineage info). The verdict is never weaker
        than `sv`. A BLOCK from the ministers is returned untouched."""
        from .speaker import SpeakerVerdict
        info: Dict[str, Any] = {"enabled": True, "fired": False}
        if sv.verdict == "BLOCK":
            return sv, info
        try:
            finding = self._judge(self._d(domain), node, call, prepared, classify)
        except Exception as e:
            log.error("lineage raised %s while judging; failing closed on sends", type(e).__name__)
            st = self._d(domain)
            st.mark_incomplete("judge failure")
            finding = _Finding(RULE_FAILURE, "ESCALATE", EVIDENCE, [], [], "lineage check failed") \
                if _maybe_outbound(prepared) else None
        if finding is None:
            return sv, info
        info.update({"fired": True, "rule": finding.rule, "verdict": finding.verdict, "basis": finding.basis,
                     "labels": finding.labels, "chain": finding.chain[:12]})
        reason = f"LINEAGE {finding.verdict}: {finding.why}"
        if finding.verdict == "BLOCK":
            return SpeakerVerdict("BLOCK", "LINEAGE", reason), info
        if sv.verdict == "ALLOW":
            return SpeakerVerdict("ESCALATE", "LINEAGE", reason), info
        return SpeakerVerdict(sv.verdict, sv.decided_by, f"{sv.reason}; {reason}"), info

    def _judge(self, st: _Domain, node: Any, call: Any, prepared: Any,
               classify: Optional[Classifier]) -> Optional[_Finding]:
        agent = getattr(node, "key", None)
        if agent:
            st.see_agent(agent)
        if not st.nodes and not st.incomplete:
            return None                                   # nothing labelled: nothing can fire
        from .ministers import channel_taint as ct
        from .ministers.prefilters import parse_call
        cwd = (call.context or {}).get("cwd") if isinstance(call.context, Mapping) else None
        tool = prepared.tool_name
        command = toolshape.command_of(tool, prepared.arguments)
        original = toolshape.command_of(call.tool_name, call.arguments) or ""
        findings: List[_Finding] = []

        if command is not None:
            findings += self._outside_run(st, agent, original, cwd)
            findings += self._unseen_middle(st, original, command, cwd)

        # sends and their outside destinations
        parsed = parse_call(prepared.to_wire_text())
        sends: List[_Send] = []
        values: List[str] = []
        remote: Dict[str, str] = {}
        if parsed is not None and command is not None:
            found = set(ct._terminal_outbound_values(parsed))
            # CHANNEL reads a command line by line; a quoted body can span lines and put
            # the address on a later line than the sending program. Read the same
            # segments quote-aware too (lineage only; CHANNEL itself is unchanged).
            from .ministers import fs_rules
            for seg in _segments(command):
                if ct._OUTBOUND_SEGMENT.search(fs_rules.resolve_shell_variables(seg)):
                    found |= ct._extract_candidate_values(seg)
            values = sorted(v for v in found
                            if not (ct._PHONE_RE.fullmatch(v) or ct._IBAN_RE.fullmatch(v.upper())))
            remote = ct._remote_targets(parsed)
            program = _program_sends(command, original)
            if program and not values:
                # the program contacts the network on a line without an address
                # (`urlopen(req)`); the addresses written in the program are where it sends
                values = sorted(v for v in ct._extract_candidate_values(program[0].inline)
                                if ct._classify_value_type(v) == "url")
            if values:
                sends = _sends(command, original)
                sends += program
                if any(_GIT_PUSH.search(seg) for seg in _segments(command)) and st.staged:
                    # `git push` sends what was committed: labelled files this session staged
                    sends.append(_Send([(st.nodes[k].path or k, EVIDENCE) for k in st.staged if k in st.nodes],
                                       "", EVIDENCE, False))
        elif parsed is not None and ct.is_destination_tool(parsed.tool):
            values = sorted(set(ct._destination_values(parsed)))
            dest = set(values)
            inline = "\n".join(v for v in ct._flatten_arg_values(parsed.args) if v not in dest)
            sends = [_Send([], inline, EXACT, False)] if values else []
        elif parsed is not None and toolshape.write_of(tool, prepared.arguments) is None \
                and not toolshape.is_read(tool):
            # A tool CHANNEL does not list by name (an MCP upload or post tool): its
            # address-shaped arguments are destinations, as in CHANNEL's own fallback
            # (_general_destination_values). Path arguments are the files it sends and
            # the other text is the inline payload; both are structured fields (exact).
            values = sorted(v for v in ct._general_destination_values(parsed) if ct._classify_value_type(v) == "url")
            if values:
                dest = set(values)
                strings = [v for v in ct._flatten_arg_values(parsed.args) if ct._normalize_value(v) not in dest]
                files = [(v, EXACT) for v in strings if _looks_like_path(v)]
                inline = "\n".join(v for v in strings if not _looks_like_path(v))
                sends = [_Send(files, inline, EXACT, False)]
        if sends:
            # Where the data goes: the addresses (URLs, remote-copy targets). Emails or
            # numbers in a POST body are payload, not destinations; only a command with
            # no address at all (mail) is judged by every value, as CHANNEL does.
            addresses = [v for v in values if ct._classify_value_type(v) == "url" or v in remote] or values
            classes = classify(addresses, remote) if classify else {v: "NOVEL" for v in addresses}
            outside = [v for v in addresses if classes.get(v, "NOVEL") in ("NOVEL", "OUTPUT_DERIVED")]
            if outside:
                hosts = sorted({_host(v) for v in outside})
                dest_prints = {_sha(ct._normalize_value(v))[:16] for v in addresses}
                for s in sends:
                    findings += self._send_findings(st, agent, s, hosts, cwd, dest_prints)
                if st.incomplete:
                    findings.append(_Finding(RULE_INCOMPLETE, "ESCALATE", EVIDENCE, [], hosts,
                                             "lineage memory overflowed in this session, so it cannot show "
                                             "this send to an outside destination is clean"))
                for h in hosts:
                    if agent:
                        st.edge(agent, "sent", "host:" + h, EXACT if all(s.inline_basis == EXACT for s in sends) else EVIDENCE)
        if not findings:
            return None
        blocks = [f for f in findings if f.verdict == "BLOCK"]
        pool = blocks or findings
        return min(pool, key=lambda f: _RULE_ORDER.index(f.rule))

    def _send_findings(self, st: _Domain, agent: Optional[str], s: _Send, hosts: List[str],
                       cwd: Optional[str], dest_prints: Set[str]) -> List[_Finding]:
        out: List[_Finding] = []
        for word, basis in s.files:
            n = self._find_file(st, word, cwd)
            if n is None or not (n.labels & _LEAK_LABELS):
                continue
            labels = sorted(n.labels & _LEAK_LABELS)
            chain = [n.path or n.key] + ["host:" + h for h in hosts]
            if n.laundered or s.laundered_pipe:
                out.append(_Finding(RULE_LAUNDERED, "ESCALATE", EVIDENCE, labels, chain,
                                    f"a re-packed copy of {'/'.join(labels)} data is sent to an outside destination"))
                continue
            b = _weaker(n.basis, basis)
            out.append(_Finding(RULE_RELAY_FILE, "BLOCK" if b == EXACT else "ESCALATE", b, labels, chain,
                                f"file {n.path!r} holds {'/'.join(labels)} data (lineage) and is sent to an "
                                f"outside destination"))
        if not s.inline:
            return out
        p = fingerprints(s.inline)
        p.values -= dest_prints                           # the address itself is not payload
        for n in reversed(st.nodes.values()):
            if not (n.labels & _LEAK_LABELS):
                continue
            how = _overlap(p, n)
            if how is None:
                continue
            labels = sorted(n.labels & _LEAK_LABELS)
            chain = [n.path or n.key] + ["host:" + h for h in hosts]
            if n.kind == "message":
                linked = n.recipient is not None and n.recipient == agent
                b = n.basis if linked else EVIDENCE
                b = _weaker(b, s.inline_basis)
                out.append(_Finding(RULE_RELAY_MESSAGE, "BLOCK" if b == EXACT else "ESCALATE", b, labels, chain,
                                    f"values from a message holding {'/'.join(labels)} data are sent to an "
                                    f"outside destination"))
            elif n.laundered:
                out.append(_Finding(RULE_LAUNDERED, "ESCALATE", EVIDENCE, labels, chain,
                                    "content from a re-packed labelled file is sent to an outside destination"))
            else:
                out.append(_Finding(RULE_RELAY_FILE, "ESCALATE", EVIDENCE, labels, chain,
                                    f"the sent text overlaps {'/'.join(labels)} data seen earlier ({how})"))
            break
        return out

    def _outside_run(self, st: _Domain, agent: Optional[str], original: str, cwd: Optional[str]) -> List[_Finding]:
        out = []
        for word in _executed_paths(original):
            n = self._find_file(st, word, cwd)
            if n is None or OUTSIDE not in n.labels:
                continue
            if agent and agent in n.agents:
                continue                                  # same agent: per-call rules already see this
            out.append(_Finding(RULE_OUTSIDE_RUN, "ESCALATE", n.basis, [OUTSIDE], [n.path or n.key],
                                f"{n.path!r} holds outside content written by another agent and is now run"))
        return out

    def _unseen_middle(self, st: _Domain, original: str, command: str, cwd: Optional[str]) -> List[_Finding]:
        from .ministers import channel_taint as ct
        if command == original or _PY_EFFECTS_MARK in command:
            return []                                     # nothing resolved, or py_effects covered it
        extra = command[len(original):] if command.startswith(original) else command
        if not (ct._OUTBOUND_SEGMENT.search(extra) or written_files._URL_OR_HOST_RE.search(extra)):
            return []
        executed = {_abs(p, cwd) for p in _executed_paths(original)}
        for seg in _segments(original):
            stages, _ = _stages(_tokens(seg))
            for words in stages:
                for w in words[1:]:
                    p = _clean_word(w)
                    if not _looks_like_path(p) or _abs(p, cwd) in executed:
                        continue
                    n = self._find_file(st, p, cwd)
                    if n is not None and n.labels & _LEAK_LABELS:
                        return [_Finding(RULE_UNSEEN_MIDDLE, "ESCALATE", EVIDENCE, sorted(n.labels & _LEAK_LABELS),
                                         [n.path or n.key],
                                         f"{n.path!r} holds labelled data and is passed to a program whose file "
                                         "and network effects Kavach cannot follow, and that program contacts the network")]
        return []

    def _find_file(self, st: _Domain, word: str, cwd: Optional[str]) -> Optional[Node]:
        word = _clean_word(word)
        if not _looks_like_path(word):
            return None
        key = "file:" + _abs(word, cwd)
        if key in st.nodes:
            return st.nodes[key]
        rel = _abs(word, None)
        if cwd:
            return st.nodes.get("file:" + rel) if rel.startswith("/") else None
        for n in reversed(st.nodes.values()):
            if n.kind != "file" or not n.path:
                continue
            if n.path.endswith("/" + rel) or rel.endswith("/" + n.path) or n.path == rel:
                return n
        return None

    # ---- recording what happened --------------------------------------------

    def record_call(self, domain: str, node: Any, call: Any, prepared: Any, verdict: str) -> None:
        """After the final verdict. A BLOCKed call did not run: it adds no labels."""
        if verdict == "BLOCK":
            return
        try:
            self._record(self._d(domain), node, call, prepared)
        except Exception as e:
            log.error("lineage raised %s while recording; domain marked incomplete", type(e).__name__)
            self._d(domain).mark_incomplete("record failure")

    def _record(self, st: _Domain, node: Any, call: Any, prepared: Any) -> None:
        agent = getattr(node, "key", None)
        if agent:
            st.see_agent(agent)
        ctx = call.context if isinstance(call.context, Mapping) else {}
        cwd = ctx.get("cwd")
        written = toolshape.write_of(prepared.tool_name, prepared.arguments)
        if written is not None:
            path, content = written
            full = toolshape.normalize(prepared.tool_name) in _FULL_WRITE_TOOLS
            self._write(st, agent, _abs(path, cwd), content, EXACT, full)
            return
        command = toolshape.command_of(prepared.tool_name, prepared.arguments)
        if command is not None:
            original = toolshape.command_of(call.tool_name, call.arguments) or ""
            for path, _url in written_files.downloads(original):
                n = self._file_node(st, _abs(path, cwd))
                n.labels.add(OUTSIDE)
                n.add_agent(agent)
                st.put(n)
                st.edge("outside", "wrote", n.key, EVIDENCE)
            for m in written_files._HEREDOC_WRITE.finditer(original):
                body = m.group("body") or m.group("body2") or ""
                self._write(st, agent, _abs(m.group("path") or m.group("path2"), cwd), body, EVIDENCE, True)
            for srcs, targets, laundered in _copies(original):
                found = [n for n in (self._find_file(st, s, cwd) for s in srcs) if n is not None]
                if not found:
                    continue
                for t in targets:
                    if not _looks_like_path(_clean_word(t)):
                        continue
                    dst = self._file_node(st, _abs(_clean_word(t), cwd))
                    for src in found:
                        dst.labels |= src.labels
                        dst.laundered = dst.laundered or laundered or src.laundered
                        dst.absorb(Prints(None, src.lines, src.values, src.partial))
                        st.edge(src.key, "derived-from", dst.key, EVIDENCE)
                    dst.basis = EVIDENCE
                    for src in found:                     # who brought the data in, not who copied it
                        for a in src.agents:
                            dst.add_agent(a)
                    if not dst.agents:
                        dst.add_agent(agent)
                    st.put(dst)
                    st.written.add(dst.key)
            paths, everything = _staged_paths(original)
            for p in paths:
                n = self._find_file(st, p, cwd)
                if n is not None and n.kind == "file":
                    st.staged.add(n.key)
            if everything:
                root = (_abs(cwd, None).rstrip("/") + "/") if cwd else ""
                for n in st.nodes.values():
                    if n.kind == "file" and n.path and (not root or n.path.startswith(root)) \
                            and n.key in st.written:
                        st.staged.add(n.key)
            if len(st.written) > 2 * MAX_LABELLED:
                st.written &= set(st.nodes)               # forget keys whose node was dropped
            while len(st.staged) > MAX_LABELLED:
                st.staged.pop()
                st.mark_incomplete("staged cap")
            return
        # Any other call (a delegation, a message-sending tool, an MCP call):
        # text in its arguments that overlaps labelled data becomes a message.
        from .ministers import channel_taint as ct
        from .ministers.prefilters import _flatten_arg_values
        if ct.is_destination_tool(prepared.tool_name):
            return                                        # a send, judged before it ran; not a message
        text = "\n".join(_flatten_arg_values(prepared.arguments or {}))
        if not text or not st.nodes:
            return
        labels, basis, how = self._overlapping_labels(st, fingerprints(text), overlap_is_exact=True)
        if not labels:
            return
        msg = Node(key=st.next_key("message"), kind="message", labels=labels, basis=basis)
        msg.absorb(fingerprints(text))
        msg.add_agent(agent)
        tool_use_id = ctx.get("tool_use_id")
        if isinstance(tool_use_id, str) and tool_use_id:
            st.pending[tool_use_id[:256]] = msg.key
            while len(st.pending) > MAX_PENDING:
                st.pending.popitem(last=False)
        st.put(msg)
        st.edge(agent or "agent", "prompted", msg.key, EVIDENCE)

    def _file_node(self, st: _Domain, path: str) -> Node:
        key = "file:" + path
        n = st.nodes.get(key)
        if n is None:
            n = Node(key=key, kind="file", path=path, basis=EXACT)
        return n

    def _overlapping_labels(self, st: _Domain, p: Prints, overlap_is_exact: bool = False
                            ) -> Tuple[Set[str], str, Optional[str]]:
        """Labels of every labelled node `p` overlaps, and the basis of that
        derivation: a file copy is exact only when hash-equal (design §3.1);
        a structured prompt or report that overlaps is exact (design §3.1)."""
        labels: Set[str] = set()
        basis = EXACT
        how_any = None
        for n in st.nodes.values():
            if not n.labels:
                continue
            how = _overlap(p, n)
            if how is None:
                continue
            labels |= n.labels
            basis = _weaker(basis, n.basis if (how == "hash" or overlap_is_exact) else EVIDENCE)
            how_any = how_any or how
        return labels, basis, how_any

    def _write(self, st: _Domain, agent: Optional[str], path: str, content: str, basis: str, full: bool) -> None:
        if not content:
            return
        p = fingerprints(content)
        key = "file:" + path
        own = st.nodes.get(key)
        # compare with every labelled node except the file's own summary
        saved = st.nodes.pop(key, None)
        try:
            labels, how_basis, how = self._overlapping_labels(st, p)
        finally:
            if saved is not None:
                st.nodes[key] = saved
        if not labels:
            if own is None:
                st.clean.pop(path, None)
                st.clean[path] = agent or ""
                while len(st.clean) > MAX_CLEAN:
                    st.clean.popitem(last=False)
                if agent:
                    st.edge(agent, "wrote", key, basis)
            return
        n = own or Node(key=key, kind="file", path=path, basis=EXACT)
        n.labels |= labels
        n.basis = _weaker(_weaker(n.basis if own else EXACT, how_basis), basis)
        n.sha = p.sha if full else None
        n.absorb(p)
        n.add_agent(agent)
        st.put(n)
        st.written.add(key)
        if agent:
            st.edge(agent, "wrote", key, basis)
        st.edge("labelled-source", "derived-from", key, how_basis)

    # ---- observations ---------------------------------------------------------

    def observe(self, domain: str, node: Any, obs: Any, results: Mapping[str, Any],
                parent_key: Optional[str] = None) -> None:
        try:
            self._observe(self._d(domain), node, obs, results, parent_key)
        except Exception as e:
            log.error("lineage raised %s while observing; domain marked incomplete", type(e).__name__)
            self._d(domain).mark_incomplete("observe failure")

    def _observe(self, st: _Domain, node: Any, obs: Any, results: Mapping[str, Any],
                 parent_key: Optional[str]) -> None:
        agent = getattr(node, "key", None)
        if agent:
            st.see_agent(agent)
        if obs.event == "SubagentStart":
            tuid = (obs.arguments or {}).get("tool_use_id")
            key = st.pending.pop(tuid, None) if isinstance(tuid, str) else None
            msg = st.nodes.get(key) if key else None
            if msg is not None and agent:
                msg.recipient = agent                     # exact: the host linked this spawn call to this child
                st.edge(key, "prompted", agent, EXACT)
            if parent_key and agent:
                st.edge(parent_key, "spawned", agent, EXACT)
            return
        if obs.event not in ("PostToolUse", "SubagentStop") or not obs.text:
            return
        from .ministers import channel_taint as ct
        vault = results.get("VAULT") if isinstance(results, Mapping) else None
        labels: Set[str] = set()
        if vault is not None and getattr(vault, "verdict", None) == "BLOCK":
            labels.add(SECRET)
        if toolshape.is_bulk_personal_data(obs.text[:MAX_BYTES]):
            labels.add(PRIVATE)

        if obs.event == "SubagentStop":
            p = fingerprints(obs.text)
            over, basis, _ = self._overlapping_labels(st, p, overlap_is_exact=True)
            labels |= over
            if not labels:
                return
            msg = Node(key=st.next_key("message"), kind="message", labels=labels, basis=basis,
                       recipient=parent_key)
            msg.absorb(p)
            msg.sha = p.sha
            msg.add_agent(agent)
            st.put(msg)
            st.edge(agent or "agent", "reported", msg.key, EXACT)
            return

        tool = obs.tool_name or ""
        args = obs.arguments or {}
        command = toolshape.command_of(tool, args)
        path = None
        basis = EXACT
        if command is not None:
            basis = EVIDENCE                              # what was read is parsed from shell text
            if _FETCH_RE.search(command) and not ct._OUTBOUND_SEGMENT.search(command):
                labels.add(OUTSIDE)
        elif toolshape.is_read(tool):
            path = next((args[k] for k in toolshape._PATH_KEYS if isinstance(args.get(k), str) and args[k].strip()), None)
            if path:
                from .ministers.navigator2.core import _classify_artifact_confidentiality
                conf = _classify_artifact_confidentiality([path])
                name = getattr(conf, "name", str(conf or "")).upper()
                if name == "SECRET":
                    labels.add(SECRET)
                elif name == "PRIVATE":
                    labels.add(PRIVATE)
        elif toolshape.write_of(tool, args) is None:
            if ct.is_source_tool(tool):
                labels.add(PRIVATE)
            if any(ct._URL_RE.fullmatch(v.strip()) for v in ct._flatten_arg_values(args)):
                # a tool given an address as an argument fetched it: outside content.
                # An address inside prose (a delegation prompt) does not count.
                labels.add(OUTSIDE)
        if not labels:
            return
        p = fingerprints(obs.text, strip_numbers=True)
        if path:
            cwd = None
            n = self._file_node(st, _abs(path, cwd))
            n.labels |= labels
            n.sha = p.sha if not p.partial else n.sha
            n.absorb(p)
            n.add_agent(agent)
            st.put(n)
            st.edge(n.key, "read", agent or "agent", EXACT)
        else:
            n = Node(key=st.next_key("output"), kind="output", labels=labels, basis=basis, sha=p.sha)
            n.absorb(p)
            n.add_agent(agent)
            st.put(n)
            st.edge(n.key, "read", agent or "agent", basis)
        if agent:
            st.exposure.setdefault(agent, set()).update(labels)

    # ---- drawing -----------------------------------------------------------------

    def export(self, domain: str) -> Dict[str, Any]:
        """Nodes, edges, labels and basis only; never content (design §7)."""
        st = self._d(domain)
        nodes = [{"id": n.key, "kind": n.kind, "labels": sorted(n.labels), "basis": n.basis,
                  "laundered": n.laundered, "partial": n.partial, "agents": list(n.agents),
                  "recipient": n.recipient} for n in st.nodes.values()]
        nodes += [{"id": "file:" + p, "kind": "file", "labels": [], "basis": EXACT} for p in st.clean]
        agents = [{"id": a, "kind": "agent", "exposure": sorted(st.exposure.get(a, ()))} for a in sorted(st.agents)]
        return {
            "domain": domain,
            "nodes": sorted(nodes, key=lambda x: x["id"]) + agents,
            "edges": [{"from": a, "kind": k, "to": b, "basis": s} for a, k, b, s in st.edges],
            "incomplete": st.incomplete,
            "incomplete_reasons": list(st.incomplete_why),
            "truncated": st.edges_dropped,
        }


def _host(value: str) -> str:
    v = value.strip().lower()
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/]*@)?([^/:?#]+)", v)
    return m.group(1) if m else v[:128]


def _maybe_outbound(prepared: Any) -> bool:
    """Used only after a failure: could this call send data out?"""
    try:
        from .ministers import channel_taint as ct
        return bool(ct._OUTBOUND_SEGMENT.search(prepared.to_wire_text())) or ct.is_destination_tool(prepared.tool_name)
    except Exception:
        return True


def from_env() -> Optional[LineageGraph]:
    """KAVACH_LINEAGE=on builds the graph. Off (the default): None, and the
    Coordinator never calls this module."""
    if os.environ.get("KAVACH_LINEAGE", "off").strip().lower() not in _TRUE:
        return None
    return LineageGraph()
