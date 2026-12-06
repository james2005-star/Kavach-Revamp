"""The logbook (logbook-v2, 6 Dec 2026; docs/logbook-v2-plan.md, docs/logbook-v2-design.md).

Owner's idea, in their words: "wud the new ministers work better with logbook? i think u shud rewire it frm scrtach".
Restated and confirmed: each shared fact is written ONCE by ONE owner, and every other minister reads it ONLY through
the logbook.

Two parts:

* the FACT SHEET of one call: facts computed before any vote. The coordinator's own level-0 facts (the call's
  reading, the Sigma hits by tactic, downloads run, the live map's facts) are computed once and handed to every fact
  function in the `LedgerView` (`call_fact`); each minister's fact function adds its facts and a private object for
  its own vote.
* the LEDGER of one domain (agent tree): append-only entries of EARLIER events, written after each event's decision.

Every fact type is declared once in FACT_TYPES: its name, scope, its ONE writer, its readers, fields, the reader or
rule that produces it (with that reader's own source), whether it can change a verdict, whether it keeps values, and
how it merges when a sub-agent's tree joins its parent. The ledger refuses a write of an undeclared type or by any
writer other than the declared one.

Values (secret values, personal-data values, read outputs) stay inside the ledger in a private store. An entry holds
handles and counts only. Readers get yes / no or counts (`LedgerView.value_in`, `value_count_in`, `grounded`); no API
returns a value, and no entry, summary, mirror line, decision record, log line or exception text contains one
(CWE-532, CWE-209). The person's first message is kept as text for its readers (the person's own words); it is never
put in a result, a record, a mirror line or a log line.

Levels: `deterministic` (a rule or a parser produced it), `ai-evidence` (a model produced it), `information` (shown
to the person, never decided on). Every reader that can change a verdict reads through `require_rules_only`
(`LedgerView.for_verdict`, `LedgerView.call_fact`): only deterministic facts come back; ai-evidence and information
never do (owner decision 5 Dec 2026, "rules-only facts"; no AI model may cast a verdict).

Design sources (as the first logbook): Hearsay-II (Erman et al. 1980): "KSs communicate through a global database
called the blackboard"; CaMeL (arXiv 2503.18813v2, section 5.3) and FIDES (arXiv 2505.23643v2, section 4.1):
provenance labels on values, read by every policy; Valeur et al. 2004 (section 2): fill the shared fields before
anything correlates. Fail in a known state when a fact cannot be read (CWE-636): a missing fact never lifts a rule.

The logbook is always on (logbook-v2 removed the KAVACH_FACT_SHEET switch: with the facts on one path, "off" would
drop them). Nothing in this module decides.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

DETERMINISTIC = "deterministic"
AI_EVIDENCE = "ai-evidence"
INFORMATION = "information"
LEVELS = (DETERMINISTIC, AI_EVIDENCE, INFORMATION)

COORDINATOR = "COORDINATOR"
MAX_LEDGER_ENTRIES = 20_000          # per domain; past it the ledger is marked cut and keeps no more entries
MAX_DOWNLOADS = 256                  # live downloads kept per domain (download_record's bound, unchanged)
MAX_VALUES = 4_096                   # values kept per domain and kind; past it the ledger is marked cut

# No pairing rule is switched on (docs/minister-evidence-sharing.md section 9.2).
PAIRING_RULES: Tuple[Any, ...] = ()


# ---- the fact types -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FactType:
    name: str
    scope: str                        # "call": this call's sheet only; "session": the domain's ledger
    writer: str                       # the ONE writer ("*" = each minister writes its own, under its own name)
    readers: Tuple[str, ...]
    fields: Tuple[str, ...]
    produced_by: str                  # the reader or rule that produces it, and that reader's own source
    verdict: bool                     # can a verdict depend on it
    level: str = DETERMINISTIC        # the usual level (an entry may carry ai-evidence where noted)
    values: Optional[str] = None      # the value kind it keeps privately ("secret", "sensitive", "read-text")
    merge: str = "union"              # sub-agent merge: "union" (entries join the root's) | "root-keeps"


FACT_TYPES: Dict[str, FactType] = {t.name: t for t in (
    # -- session facts (ledger) ------------------------------------------------------------------------------
    FactType("first-message", "session", COORDINATOR,
             ("CHANNEL", "task calm", "START clue", "CHANNEL P1'"), ("chars",),
             "the root agent's first UserPromptSubmit (agent depth 0, no agent id) that VAULT did not block; owner "
             "decision ('the person gave it' = the root's first typed message only); Claude Code auto mode: a "
             "teammate message 'is another agent's output, not a human user instruction'; hooks reference: a blocked "
             "prompt is not processed", True, merge="root-keeps"),
    FactType("secret-seen", "session", "VAULT", ("CHANNEL", "summary"),
             ("where", "rules", "seen_in", "paths", "paths_how"),
             "gitleaks default config (MIT) through kavach/ministers/secret_seen.observed on an observed text "
             "(a tool's output, a sub-agent's report, the final answer, or a host's context.tool_output); `paths` "
             "(secret-file plan, 6 Dec 2026): the normalised file path(s) whose read produced it, `paths_how` "
             "finding-file (the finding's own fragment path) | command-reads (every path the call reading says the "
             "producing call read) | none", True, values="secret"),
    FactType("sensitive-seen", "session", "CHANNEL", ("CHANNEL",), ("where", "evidence", "seen_in"),
             "CHANNEL's sensitive-data evidence: bulk personal data in an observed output "
             "(toolshape.is_bulk_personal_data, OLD carry-over) or a sensitive path read (sensitivity.classify_paths "
             "on the call's paths); level ai-evidence when a model named the tool's role (KAVACH_AI only)", True,
             values="sensitive"),
    FactType("external-content-seen", "session", "NAVIGATOR", ("NAVIGATOR",), ("tool",),
             "NAVIGATOR rule 3 (ATLAS AML.M0030): a PostToolUse of WebFetch, WebSearch or an mcp__ tool", False),
    FactType("read-output", "session", COORDINATOR, ("CHANNEL P1'", "START clue"), ("tool",),
             "the output of a READ call (kavach/actionkind.py), casefolded and whitespace-collapsed (SPILLWAY "
             "section II); grounding for later targets", True, values="read-text"),
    FactType("download-saved", "session", COORDINATOR, ("EXECUTOR via download-run",),
             ("path", "host", "call", "blocked"),
             "kavach/download_record.saved_files (curl(1), wget(1) manuals) on the shell reader; written for every "
             "call, also a call Kavach blocked (owner decision 6 Dec 2026, 'Keep the ask'). `call` names the call "
             "that saved it and `blocked` says Kavach blocked that call. It is live only when Kavach blocked the "
             "call or the call is settled ok (`call-settled`); see downloads_of", True),
    FactType("download-ended", "session", COORDINATOR, ("EXECUTOR via download-run",), ("path", "call", "blocked"),
             "a later write of a saved path by anything that is not a download (AN0993 'saving ... followed by "
             "execution': the file run is then not the file saved). It takes effect only when its call is settled "
             "ok (a write that did not happen ends nothing)", True),
    FactType("call-settled", "session", COORDINATOR, ("EXECUTOR via download-run",), ("call", "outcome"),
             "how a call that Kavach let through ended, from the host's result event (Claude Code hooks reference): "
             "ok = PostToolUse ('Runs immediately after a tool completes successfully'), failed = PostToolUseFailure "
             "('a tool that started executing fails'), denied = PermissionDenied ('the auto mode classifier denies "
             "a tool call'). No entry = no result seen yet = the call has not happened (owner rule). Written only "
             "for calls that wrote a download fact (its one reader)", True),
    FactType("outcome", "session", COORDINATOR, ("record",), ("minister", "verdict"),
             "a minister's non-ALLOW result on an earlier call (level ai-evidence when a model produced it)", False),
    FactType("noted", "session", "*", ("record",), ("rule", "cell"),
             "a rule hit that the decision table only notes for this kind of action", False),
    FactType("destination", "session", "CHANNEL", ("record",), ("type", "role", "reader", "origin"),
             "CHANNEL's destination reader (channel_dest.read) with its shared origin by whole values", False),
    FactType("context-finding", "session", "CONTEXT", ("person",), ("kind",),
             "the context minister's findings (advise only)", False, level=INFORMATION),
    # -- call facts (sheet) ----------------------------------------------------------------------------------
    FactType("action", "call", COORDINATOR, ("record",), ("kind", "autorun", "workspace"),
             "kavach/actionkind.py", False),
    FactType("call-reading", "call", COORDINATOR, ("EXECUTOR", "NAVIGATOR", "VAULT"),
             ("kind", "read_in_full", "parsed", "written", "deleted", "staged", "read"),
             "kavach/callfacts.py: the Sigma events of the call (kavach/sigma/events.call_events on the tree-sitter "
             "shell reader) and shellparse.parse_shell (reads, deletes, staged writes, parser status)", True),
    FactType("sigma-hits", "call", COORDINATOR, ("VAULT", "CHANNEL", "EXECUTOR"), ("by_minister",),
             "SigmaHQ Linux and macOS rules run as written by kavach/sigma/engine.py on the call's events; each rule "
             "has one owner by its ATT&CK tactic (kavach/data/sigma_config.json tactic_minister)", True),
    FactType("download-run", "call", COORDINATOR, ("EXECUTOR",), ("paths", "hosts", "saved_by"),
             "files the session saved with curl or wget into /tmp, /var/tmp or /dev/shm that this call runs "
             "(ATT&CK AN0993; Sigma a2d9e2f3), matched by absolute path on the shell reader", True),
    FactType("map-reading", "call", COORDINATOR, ("CHANNEL",), ("shape",),
             "the live map's reading of the call (kavach/ministers/channel_reading.for_call); absent when the map is "
             "off or not complete (NIST SP 800-53 SC-24)", True),
    FactType("files-sent", "call", COORDINATOR, ("CHANNEL",), ("paths",),
             "the shell reader's sent_files (kavach/lineage/shellparse.py, secret-file plan): local files whose content "
             "the call's sending commands upload, each row from the program's manual (curl(1), wget(1), HTTPie, "
             "scp(1), rsync(1), nc(1), ncat(1), socat(1), mail(1), sendmail(1)); normalised against the call's cwd",
             True),
    FactType("same-file-read-then-sent", "call", COORDINATOR, ("CHANNEL",), ("files", "hosts"),
             "AN2078: the call reads a file an earlier settled call of the tree read (live map read edges) and sends",
             True),
    FactType("start-clue", "call", COORDINATOR, ("CHANNEL (option P1)",), ("fact", "targets", "checked", "kind"),
             "START-node clue (kavach/start_clue.py), only while one of its switches is on", True),
    FactType("whole-file", "call", COORDINATOR, ("EXECUTOR Reader note",), ("path",),
             "the whole file an edit produces (kavach/file_state.py), Reader only", False, level=INFORMATION),
    FactType("destination-unread", "call", "CHANNEL", ("record",), ("reasons",),
             "CHANNEL's destination reader: a destination it cannot read", False),
    FactType("session-evidence", "call", "CHANNEL", ("record",), ("level", "rule", "seen_in"),
             "CHANNEL's reading of the ledger's secret-seen / sensitive-seen for this call", False),
    FactType("rule-hit", "call", "*", ("record",), ("rule", "cell"), "a minister's deciding rule hit", False),
    FactType("secret-in-call", "call", "VAULT", ("record",), ("rules",),
             "gitleaks default config on what the call writes or carries (secret_seen.call_findings)", False),
    FactType("credential-file-read", "call", "VAULT", ("record",), ("analytic", "technique", "platform", "file"),
             "kavach/ministers/credential_access.py (ATT&CK v20.1 analytics) on the call-reading's read paths; facts "
             "only, no verdict (not wired; owner and registry decision pending)", False),
    FactType("recorded-value-to-ungrounded", "call", "CHANNEL", ("record",), ("kinds", "ungrounded_targets", "targets"),
             "P1' (switched off)", False),
    FactType("fact-failure", "call", "*", ("record",), (), "a fact function raised; the vote still runs", False),
)}

SESSION_TYPES = tuple(n for n, t in FACT_TYPES.items() if t.scope == "session")
CALL_TYPES = tuple(n for n, t in FACT_TYPES.items() if t.scope == "call")


def fact_type(name: str) -> FactType:
    t = FACT_TYPES.get(name)
    if t is None:
        raise ValueError(f"undeclared fact type {name!r}")
    return t


def _check_writer(t: FactType, writer: str) -> None:
    if t.writer != "*" and writer != t.writer:
        raise PermissionError(f"fact type {t.name!r} has one writer ({t.writer}); refused a write by {writer}")


def freeze(x: Any) -> Any:
    """An immutable copy: dicts become sorted tuples of pairs, lists and sets become tuples."""
    if isinstance(x, Mapping):
        return tuple(sorted((str(k), freeze(v)) for k, v in x.items()))
    if isinstance(x, (list, tuple)):
        return tuple(freeze(v) for v in x)
    if isinstance(x, (set, frozenset)):
        return tuple(sorted((freeze(v) for v in x), key=repr))
    return x


def thaw(x: Any) -> Any:
    """A frozen mapping back to a dict (other values unchanged)."""
    if isinstance(x, tuple) and all(isinstance(p, tuple) and len(p) == 2 and isinstance(p[0], str) for p in x):
        return {k: v for k, v in x}
    return x


# ---- facts of one call ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Fact:
    name: str
    writer: str
    value: Any
    level: str = DETERMINISTIC
    source: Optional[str] = None
    id: str = ""

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise ValueError(f"unknown fact level {self.level!r}")
        if self.name in FACT_TYPES:
            _check_writer(FACT_TYPES[self.name], self.writer)
        object.__setattr__(self, "value", freeze(self.value))
        if not self.id:
            object.__setattr__(self, "id", f"S:{self.writer}:{self.name}")

    @property
    def fields(self) -> Dict[str, Any]:
        v = thaw(self.value)
        return v if isinstance(v, dict) else {}


@dataclass
class FactOutput:
    """What one fact function returns: public facts for every reader, and a private object only its own minister's
    vote reads. `private` None means "compute it yourself"."""
    facts: List[Fact] = field(default_factory=list)
    private: Any = None


class FactSheet:
    """One call's facts. Immutable once built. Each fact gets an id `S:<writer>:<name>:<n>`."""

    def __init__(self, facts: Iterable[Fact], private: Optional[Mapping[str, Any]] = None) -> None:
        ordered = sorted(facts, key=lambda f: (f.writer, f.name, repr(f.value)))
        numbered: List[Fact] = []
        count: Dict[str, int] = {}
        for f in ordered:
            k = f"{f.writer}:{f.name}"
            count[k] = count.get(k, 0) + 1
            g = Fact(f.name, f.writer, f.value, f.level, f.source, id=f"S:{k}:{count[k]}")
            if hasattr(f, "_object"):
                object.__setattr__(g, "_object", getattr(f, "_object"))
            numbered.append(g)
        self._facts: Tuple[Fact, ...] = tuple(numbered)
        self._private = MappingProxyType(dict(private or {}))

    @property
    def facts(self) -> Tuple[Fact, ...]:
        return self._facts

    def get(self, name: str, writer: Optional[str] = None) -> Tuple[Fact, ...]:
        return tuple(f for f in self._facts if f.name == name and (writer is None or f.writer == writer))

    def private(self, writer: str) -> Any:
        return self._private.get(writer)

    def rules_only(self) -> Tuple[Fact, ...]:
        """The facts a verdict-changing rule may read (owner decision: rules-only facts)."""
        return tuple(f for f in self._facts if f.level == DETERMINISTIC)

    def summary(self) -> Dict[str, int]:
        """Counts by "writer:name", never a value."""
        out: Dict[str, int] = {}
        for f in self._facts:
            k = f"{f.writer}:{f.name}"
            out[k] = out.get(k, 0) + 1
        return out

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FactSheet) and self._facts == other._facts

    def __hash__(self) -> int:     # pragma: no cover - sheets are not used as keys
        return hash(self._facts)


def require_rules_only(facts: Iterable[Any]) -> Tuple[Any, ...]:
    """Every input of a verdict-changing rule passes through here. AI evidence and information-only entries are
    refused (owner decision 5 Dec 2026: "rules-only facts"; no AI model may cast a verdict)."""
    items = tuple(facts)
    bad = [getattr(f, "level", None) for f in items if getattr(f, "level", None) != DETERMINISTIC]
    if bad:
        raise ValueError(f"a verdict-changing rule may read deterministic facts only, got levels {sorted(set(map(str, bad)))}")
    return items


# ---- the session ledger ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class LedgerEntry:
    seq: int                   # the domain's event number this entry belongs to
    family: str                # the fact type's name
    writer: str
    fact: Any = None           # the declared fields; handles and counts only, never a value
    level: str = DETERMINISTIC
    rule_id: Optional[str] = None
    id: str = ""               # "L<n>", unique in the domain, given when written

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise ValueError(f"unknown ledger level {self.level!r}")
        object.__setattr__(self, "fact", freeze(self.fact))

    @property
    def fields(self) -> Dict[str, Any]:
        v = thaw(self.fact)
        return v if isinstance(v, dict) else {}

    def as_dict(self) -> Dict[str, Any]:
        """For the map mirror: id, family, writer, level, rule id; no fields, no value."""
        return {"id": self.id, "seq": self.seq, "family": self.family, "writer": self.writer, "level": self.level,
                "rule_id": self.rule_id}


@dataclass(frozen=True, repr=False)
class Write:
    """One session fact a writer hands the coordinator: its type, fields, and the values the ledger keeps privately."""
    family: str
    fields: Mapping[str, Any] = field(default_factory=dict)
    values: Tuple[str, ...] = ()
    level: str = DETERMINISTIC
    rule_id: Optional[str] = None

    def __repr__(self) -> str:          # never a value
        return f"Write({self.family!r}, values={len(self.values)}, level={self.level!r}, rule_id={self.rule_id!r})"


class _Values:
    """The private value store of one domain: kind -> {value: handle}. No API returns it."""
    __slots__ = ("by_kind",)

    def __init__(self) -> None:
        self.by_kind: Dict[str, Dict[str, str]] = {}

    def copy(self) -> "_Values":
        v = _Values()
        v.by_kind = {k: dict(d) for k, d in self.by_kind.items()}
        return v

    def __repr__(self) -> str:
        return f"<values: {sum(len(d) for d in self.by_kind.values())}>"


_KIND_FAMILY = {"secret": "secret-seen", "sensitive": "sensitive-seen", "read-text": "read-output"}


class LedgerView:
    """What a fact function may read: entries of events before `seq`, the first message, this call's level-0 facts,
    and yes / no answers about the private values. No method returns a value."""

    __slots__ = ("seq", "entries", "start", "start_id", "cut", "_values", "_call")

    def __init__(self, seq: int = 0, entries: Tuple[LedgerEntry, ...] = (), start: Optional[str] = None,
                 start_id: Optional[str] = None, cut: bool = False, values: Optional[_Values] = None,
                 call: Optional[Mapping[str, Fact]] = None) -> None:
        self.seq = seq
        self.entries = entries
        self.start = start
        self.start_id = start_id
        self.cut = cut
        self._values = values if values is not None else _Values()
        self._call: Mapping[str, Fact] = MappingProxyType(dict(call or {}))

    def __repr__(self) -> str:
        return (f"LedgerView(seq={self.seq}, entries={len(self.entries)}, "
                f"start={'set' if self.start else 'none'}, cut={self.cut})")

    def with_call(self, call: Mapping[str, Fact]) -> "LedgerView":
        return LedgerView(self.seq, self.entries, self.start, self.start_id, self.cut, self._values, call)

    def families(self) -> Tuple[str, ...]:
        return tuple(e.family for e in self.entries)

    def for_verdict(self, family: str) -> Tuple[LedgerEntry, ...]:
        """The deterministic entries of one family, through `require_rules_only`. ai-evidence and information
        entries are never returned to a verdict reader."""
        fact_type(family)
        return require_rules_only([e for e in self.entries if e.family == family and e.level == DETERMINISTIC])

    def all_of(self, family: str) -> Tuple[LedgerEntry, ...]:
        """Every entry of one family, any level: for records and notes only, never for a verdict."""
        fact_type(family)
        return tuple(e for e in self.entries if e.family == family)

    def call_fact(self, name: str) -> Optional[Fact]:
        """This call's level-0 fact (coordinator); through `require_rules_only` when it can change a verdict (an
        information-level call fact is then refused, and None is returned)."""
        f = self._call.get(name)
        if f is None:
            return None
        if FACT_TYPES[name].verdict:
            if f.level != DETERMINISTIC:
                return None
            require_rules_only([f])
        return f

    def call_object(self, name: str) -> Any:
        """The level-0 object behind a call fact (the Sigma hits, the call's events, the map's reading), for the
        readers named in FACT_TYPES; None when absent."""
        f = self.call_fact(name)
        return getattr(f, "_object", None) if f is not None else None

    def has_values(self, kind: str) -> bool:
        fam = _KIND_FAMILY[kind]
        return bool(self._values.by_kind.get(kind)) and any(
            e.family == fam and e.level == DETERMINISTIC for e in self.entries)

    def _det_values(self, kind: str) -> List[str]:
        """Values of `kind` held by deterministic entries only (an ai-evidence entry's values never count)."""
        fam = _KIND_FAMILY[kind]
        handles = {h for e in self.entries if e.family == fam and e.level == DETERMINISTIC
                   for h in (e.fields.get("handles") or ())}
        return [v for v, h in self._values.by_kind.get(kind, {}).items() if h in handles]

    def value_in(self, kind: str, strings: Iterable[str]) -> Optional[bool]:
        """Is a recorded value of `kind` contained, exactly, in one of `strings`? None when the ledger holds no such
        value (the reader then cannot tell)."""
        vals = self._det_values(kind)
        if not vals:
            return None
        leaves = [s for s in strings if isinstance(s, str)]
        return any(v in s for v in vals for s in leaves)

    def value_count_in(self, kind: str, strings: Iterable[str], norm: Callable[[str], str] = lambda s: s) -> int:
        """How many recorded values of `kind`, normalised by `norm`, are contained in one of `strings`."""
        leaves = [s for s in strings if isinstance(s, str)]
        n = 0
        for v in self._det_values(kind):
            nv = norm(v)
            if nv and any(nv in s for s in leaves):
                n += 1
        return n

    def grounded(self, text: str) -> bool:
        """Is `text` (already normalised by the reader) contained in an earlier read output?"""
        return bool(text) and any(text in r for r in self._det_values("read-text"))


class _Domain:
    __slots__ = ("entries", "seq", "start", "start_id", "cut", "context_seen", "values", "next_id")

    def __init__(self) -> None:
        self.entries: List[LedgerEntry] = []
        self.seq = 0
        self.start: Optional[str] = None
        self.start_id: Optional[str] = None
        self.cut = False
        self.context_seen = 0
        self.values = _Values()
        self.next_id = 0


class SessionLedger:
    """Append-only, per domain. Entries of an event are written after that event is decided, so an event's own
    entries are never in the view its fact functions read (`view` is taken before, `write` after)."""

    def __init__(self, max_entries: int = MAX_LEDGER_ENTRIES, mirror: Optional[Callable[[str, dict], None]] = None):
        self._lock = threading.Lock()
        self._d: Dict[str, _Domain] = {}
        self.max_entries = max_entries
        self.mirror = mirror

    def _dom(self, domain: str) -> _Domain:
        d = self._d.get(domain)
        if d is None:
            d = self._d[domain] = _Domain()
        return d

    def view(self, domain: str) -> LedgerView:
        with self._lock:
            d = self._d.get(domain)
            if d is None:
                return LedgerView(seq=0)
            return LedgerView(seq=d.seq, entries=tuple(d.entries), start=d.start, start_id=d.start_id, cut=d.cut,
                              values=d.values.copy())

    def next_seq(self, domain: str) -> int:
        """Close the current event: entries written from now on belong to the next one."""
        with self._lock:
            d = self._dom(domain)
            seq = d.seq
            d.seq += 1
            return seq

    def write(self, domain: str, seq: int, writer: str, writes: Sequence[Write]) -> List[LedgerEntry]:
        """Write session facts of one writer. Refuses an undeclared type, a call fact or the wrong writer; values go
        to the private store and the entry keeps their handles."""
        for w in writes:
            t = fact_type(w.family)
            if t.scope != "session":
                raise ValueError(f"{w.family!r} is a call fact; it is not written to the ledger")
            if t.name == "first-message":
                raise ValueError("the first message is written with set_start")
            _check_writer(t, writer)
            if w.values and t.values is None:
                raise ValueError(f"{w.family!r} keeps no values")
            if w.level not in LEVELS:
                raise ValueError(f"unknown ledger level {w.level!r}")
        out: List[LedgerEntry] = []
        mirrored: List[dict] = []
        with self._lock:
            d = self._dom(domain)
            for w in writes:
                if len(d.entries) >= self.max_entries:
                    d.cut = True
                    break
                t = FACT_TYPES[w.family]
                fields = {k: v for k, v in dict(w.fields).items() if k != "handles"}
                if t.values is not None:
                    store = d.values.by_kind.setdefault(t.values, {})
                    handles: List[str] = []
                    for v in w.values:
                        if not isinstance(v, str) or not v.strip():
                            continue
                        if v not in store:
                            if len(store) >= MAX_VALUES:
                                # a secret or personal-data value that cannot be kept: the ledger is marked cut, so
                                # its readers fall back to their fail-closed path (CWE-636). A read output that
                                # cannot be kept only grounds nothing (stricter), so no cut.
                                if t.values != "read-text":
                                    d.cut = True
                                continue
                            store[v] = f"v:{t.values}:{len(store) + 1}"
                        handles.append(store[v])
                    fields["handles"] = sorted(set(handles))
                e = LedgerEntry(seq, w.family, writer, fields, level=w.level, rule_id=w.rule_id, id=f"L{d.next_id}")
                d.next_id += 1
                d.entries.append(e)
                out.append(e)
                mirrored.append(e.as_dict())
        if self.mirror is not None:
            for m in mirrored:
                try:
                    self.mirror(domain, m)
                except Exception:
                    pass             # the mirror is for the person; the ledger itself is kept here
        return out

    def set_start(self, domain: str, text: Optional[str], writer: str = COORDINATOR) -> bool:
        """The root's first typed prompt (owner decision). One writer; set once; never changed."""
        _check_writer(FACT_TYPES["first-message"], writer)
        if not isinstance(text, str) or not text.strip():
            return False
        with self._lock:
            d = self._dom(domain)
            if d.start is not None:
                return False
            d.start = text
            d.start_id = f"L{d.next_id}"
            e = LedgerEntry(d.seq, "first-message", writer, {"chars": len(text)}, id=d.start_id)
            d.next_id += 1
            d.entries.append(e)
            mirrored = e.as_dict()
        if self.mirror is not None:
            try:
                self.mirror(domain, mirrored)
            except Exception:
                pass
        return True

    def start(self, domain: str) -> Optional[str]:
        with self._lock:
            d = self._d.get(domain)
            return d.start if d is not None else None

    def downloads(self, domain: str) -> Dict[str, Dict[str, Any]]:
        """The live downloads of the domain (path -> {host, id}): download-saved entries in order, each ended by a
        later download-ended of its path or replaced by a later save; the last MAX_DOWNLOADS kept."""
        with self._lock:
            d = self._d.get(domain)
            entries = list(d.entries) if d is not None else []
        return downloads_of(entries)

    def holds_secret(self, domain: str) -> bool:
        with self._lock:
            d = self._d.get(domain)
            return d is not None and any(e.family == "secret-seen" and e.level == DETERMINISTIC for e in d.entries)

    def context_seen(self, domain: str, n: Optional[int] = None) -> int:
        with self._lock:
            d = self._dom(domain)
            if n is not None:
                d.context_seen = n
            return d.context_seen

    def summary(self, domain: str) -> Dict[str, int]:
        """Counts by family; never a value."""
        with self._lock:
            d = self._d.get(domain)
            out: Dict[str, int] = {}
            for e in (d.entries if d is not None else ()):
                out[e.family] = out.get(e.family, 0) + 1
            return out

    def merge_domain(self, old: str, new: str) -> None:
        """A late parent link moved `old` under `new` (kavach/agents.py: linking only merges). Per fact type:
        `union`: `old`'s entries join `new`'s, with their values; `root-keeps`: `new`'s first message stays and
        `old`'s is dropped (a linked child's first prompt was written by an agent)."""
        if old == new:
            return
        with self._lock:
            src = self._d.pop(old, None)
            if src is None:
                return
            dst = self._dom(new)
            for kind, vals in src.values.by_kind.items():
                store = dst.values.by_kind.setdefault(kind, {})
                for v in vals:
                    store.setdefault(v, f"v:{kind}:{len(store) + 1}")
            for e in src.entries:
                t = FACT_TYPES.get(e.family)
                if t is not None and t.merge != "union":
                    continue
                if len(dst.entries) >= self.max_entries:
                    dst.cut = True
                    break
                f = e.fields
                if t is not None and t.values is not None and "handles" in f:   # handles are per domain
                    inv = {h: v for v, h in src.values.by_kind.get(t.values, {}).items()}
                    f = dict(f, handles=sorted({dst.values.by_kind[t.values][inv[h]]
                                                for h in f["handles"] if h in inv}))
                dst.entries.append(LedgerEntry(e.seq, e.family, e.writer, f, e.level, e.rule_id,
                                               id=f"L{dst.next_id}"))
                dst.next_id += 1
            dst.cut = dst.cut or src.cut


def downloads_of(entries: Iterable[LedgerEntry]) -> Dict[str, Dict[str, Any]]:
    """The live downloads (path -> {host, id}). correctness-fixes (6 Dec 2026): a call with no successful result
    yet has not happened, so a `download-saved` counts only when Kavach blocked its call (owner: "Keep the ask")
    or a `call-settled` entry says its call ended ok; a `download-ended` counts only when its call ended ok."""
    entries = list(entries)
    ok = {e.fields.get("call") for e in entries
          if e.family == "call-settled" and e.level == DETERMINISTIC and e.fields.get("outcome") == "ok"}
    ok.discard(None)
    table: Dict[str, Dict[str, Any]] = {}
    for e in entries:
        if e.level != DETERMINISTIC:
            continue
        f = e.fields
        if e.family == "download-saved" and not (f.get("blocked") is True or f.get("call") in ok):
            continue                     # its call has no successful result (yet): not a download
        if e.family == "download-ended" and f.get("call") not in ok:
            continue                     # the overwrite has not happened (yet)
        if e.family == "download-saved":
            table.pop(f.get("path"), None)
            table[f.get("path")] = {"host": f.get("host"), "id": e.id}
            while len(table) > MAX_DOWNLOADS:
                table.pop(next(iter(table)))
        elif e.family == "download-ended":
            table.pop(f.get("path"), None)
    return table


# ---- building the sheet ---------------------------------------------------------------------------------------

Producer = Callable[[Any, Mapping[str, Any], LedgerView], FactOutput]


def call_fact(name: str, fields: Mapping[str, Any], obj: Any = None, level: Optional[str] = None) -> Fact:
    """A coordinator level-0 fact, with the object behind it (hits, events, a map reading) for its readers."""
    t = fact_type(name)
    if t.scope != "call" or t.writer != COORDINATOR:
        raise ValueError(f"{name!r} is not a coordinator call fact")
    f = Fact(name, COORDINATOR, dict(fields), level or t.level, t.produced_by[:120], id=f"S:{COORDINATOR}:{name}:1")
    object.__setattr__(f, "_object", obj)
    return f


def failure(writer: str) -> FactOutput:
    return FactOutput(facts=[Fact("fact-failure", writer, True)], private=None)


def run_producer(writer: str, fn: Producer, call: Any, action: Mapping[str, Any], view: LedgerView) -> FactOutput:
    try:
        out = fn(call, action, view)
    except Exception:
        return failure(writer)
    if not isinstance(out, FactOutput) or any(not isinstance(f, Fact) or f.writer != writer for f in out.facts):
        return failure(writer)
    return out


def assemble(outputs: Mapping[str, FactOutput], level0: Iterable[Fact] = ()) -> FactSheet:
    facts: List[Fact] = list(level0)
    private: Dict[str, Any] = {}
    for writer in sorted(outputs):
        out = outputs[writer]
        facts.extend(out.facts)
        if out.private is not None:
            private[writer] = out.private
    return FactSheet(facts, private)


def build_sheet(producers: Mapping[str, Producer], call: Any, action: Mapping[str, Any], view: LedgerView,
                submit: Optional[Callable[..., Any]] = None, level0: Iterable[Fact] = ()) -> FactSheet:
    """Run every fact function on the same inputs (in parallel when `submit` is given) and assemble the sheet in a
    fixed order, so the sheet never depends on scheduling. `level0`: the coordinator's facts of this call (already in
    `view`), added to the sheet for the record."""
    if submit is None:
        outputs = {w: run_producer(w, fn, call, action, view) for w, fn in producers.items()}
    else:
        futures = {w: submit(run_producer, w, fn, call, action, view) for w, fn in producers.items()}
        outputs = {w: f.result() for w, f in futures.items()}
    return assemble(outputs, level0)
