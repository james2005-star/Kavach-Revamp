"""The fact sheet and the session ledger (design A of docs/minister-evidence-sharing.md; Step 0, section 9).

Ministers share FACTS, not votes. Sources: Hearsay-II (Erman et al. 1980, Introduction: "KSs communicate through a
global database called the blackboard"); CaMeL (arXiv 2503.18813v2, section 5.3) and FIDES (arXiv 2505.23643v2,
section 4.1): provenance labels on values, read by every policy; Valeur et al. 2004 (section 2): fill the shared fields
before anything correlates; Sigma correlation and Splunk risk objects: entries keyed on one entity (here the domain,
i.e. the agent tree).

Levels (section 3.3 of the note):

    level 0  inputs       the call as the ministers see it, the action kind, ledger entries of EARLIER events
    level 1  facts        fact functions `(call, action, view) -> FactOutput`; they are handed no vote and no sheet,
                          so they cannot read a vote or another fact of the same call
    level 2  votes        the ministers, as today; a minister may read its own private facts
    level 3  pairings     PAIRING_RULES; EMPTY in Step 0 (no pairing rule is switched on)
    after    ledger       entries for THIS event, written after its decision; read only by later events

Owner decisions (5 Dec 2026): design A; rules-only facts: a fact with level "ai-evidence" (or "information") never
enters anything that can change a verdict (`require_rules_only`). The ledger is kept here, by the coordinator, and
mirrored to the live map, so it does not depend on the map.

Switch KAVACH_FACT_SHEET, on by default since the final config (owner 5 Dec; docs/final-config.md); set it to off for
the old path. Off: the coordinator runs exactly the path without the sheet. Nothing here decides.
Values are kept in memory only; `summary()` gives names and counts, never a value.
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SWITCH = "KAVACH_FACT_SHEET"
_TRUE = ("1", "true", "yes", "on")

DETERMINISTIC = "deterministic"
AI_EVIDENCE = "ai-evidence"
INFORMATION = "information"
LEVELS = (DETERMINISTIC, AI_EVIDENCE, INFORMATION)

MAX_LEDGER_ENTRIES = 20_000          # per domain; past it the ledger is marked cut and keeps no more entries

# Step 0: no pairing rule is switched on (docs/minister-evidence-sharing.md section 9.2). A pairing rule, when one is
# added, needs its own published source, its own switch and its own measurement, and must pass its inputs through
# `require_rules_only`.
PAIRING_RULES: Tuple[Any, ...] = ()


def enabled(env: Optional[Mapping[str, str]] = None) -> bool:
    return str((env if env is not None else os.environ).get(SWITCH, "on")).strip().lower() in _TRUE


def freeze(x: Any) -> Any:
    """An immutable copy: dicts become sorted tuples of pairs, lists and sets become tuples."""
    if isinstance(x, Mapping):
        return tuple(sorted((str(k), freeze(v)) for k, v in x.items()))
    if isinstance(x, (list, tuple)):
        return tuple(freeze(v) for v in x)
    if isinstance(x, (set, frozenset)):
        return tuple(sorted((freeze(v) for v in x), key=repr))
    return x


@dataclass(frozen=True)
class Fact:
    name: str
    writer: str
    value: Any
    level: str = DETERMINISTIC
    source: Optional[str] = None

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise ValueError(f"unknown fact level {self.level!r}")
        object.__setattr__(self, "value", freeze(self.value))


@dataclass
class FactOutput:
    """What one fact function returns: public facts for every reader, and a private object only its own minister's
    vote reads (the scan it would otherwise compute again). `private` None means "compute it yourself"."""
    facts: List[Fact] = field(default_factory=list)
    private: Any = None


class FactSheet:
    """One call's facts. Immutable once built."""

    def __init__(self, facts: Iterable[Fact], private: Optional[Mapping[str, Any]] = None) -> None:
        self._facts: Tuple[Fact, ...] = tuple(sorted(facts, key=lambda f: (f.writer, f.name, repr(f.value))))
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


# ---- the session ledger ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class LedgerEntry:
    seq: int                   # the domain's event number this entry belongs to
    family: str
    writer: str
    fact: Any = None
    level: str = DETERMINISTIC
    rule_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise ValueError(f"unknown ledger level {self.level!r}")
        object.__setattr__(self, "fact", freeze(self.fact))

    def as_dict(self) -> Dict[str, Any]:
        """For the map mirror: family, writer, level, rule id; no value."""
        return {"seq": self.seq, "family": self.family, "writer": self.writer, "level": self.level,
                "rule_id": self.rule_id}


@dataclass(frozen=True)
class LedgerView:
    """What a fact function may read of the session: entries of events before `seq`, and the START text."""
    seq: int
    entries: Tuple[LedgerEntry, ...] = ()
    start: Optional[str] = None
    cut: bool = False

    def families(self) -> Tuple[str, ...]:
        return tuple(e.family for e in self.entries)


class _Domain:
    __slots__ = ("entries", "seq", "start", "cut", "context_seen")

    def __init__(self) -> None:
        self.entries: List[LedgerEntry] = []
        self.seq = 0
        self.start: Optional[str] = None
        self.cut = False
        self.context_seen = 0


class SessionLedger:
    """Append-only, per domain. Entries of an event are appended after that event is decided, so an event's own
    entries are never in the view its fact functions read (`view` is taken before, `append` after)."""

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
            return LedgerView(seq=d.seq, entries=tuple(d.entries), start=d.start, cut=d.cut)

    def next_seq(self, domain: str) -> int:
        """Close the current event: entries appended from now on belong to the next one."""
        with self._lock:
            d = self._dom(domain)
            seq = d.seq
            d.seq += 1
            return seq

    def append(self, domain: str, entries: Sequence[LedgerEntry]) -> None:
        if not entries:
            return
        mirrored: List[dict] = []
        with self._lock:
            d = self._dom(domain)
            for e in entries:
                if len(d.entries) >= self.max_entries:
                    d.cut = True
                    break
                d.entries.append(e)
                mirrored.append(e.as_dict())
        if self.mirror is not None:
            for m in mirrored:
                try:
                    self.mirror(domain, m)
                except Exception:
                    pass             # the mirror is for the person; the ledger itself is kept here

    def set_start(self, domain: str, text: Optional[str]) -> bool:
        """The root's first typed prompt (owner decision 3). Set once; never changed."""
        if not isinstance(text, str) or not text.strip():
            return False
        with self._lock:
            d = self._dom(domain)
            if d.start is not None:
                return False
            d.start = text
            return True

    def start(self, domain: str) -> Optional[str]:
        with self._lock:
            d = self._d.get(domain)
            return d.start if d is not None else None

    def context_seen(self, domain: str, n: Optional[int] = None) -> int:
        with self._lock:
            d = self._dom(domain)
            if n is not None:
                d.context_seen = n
            return d.context_seen

    def merge_domain(self, old: str, new: str) -> None:
        """A late parent link moved `old` under `new`: evidence only grows (kavach/agents.py). `old`'s entries join
        `new`'s; the START of `new` (the root) stays."""
        if old == new:
            return
        with self._lock:
            src = self._d.pop(old, None)
            if src is None:
                return
            dst = self._dom(new)
            for e in src.entries:
                if len(dst.entries) >= self.max_entries:
                    dst.cut = True
                    break
                dst.entries.append(e)
            dst.cut = dst.cut or src.cut


# ---- building the sheet ------------------------------------------------------------------------------------------

Producer = Callable[[Any, Mapping[str, Any], LedgerView], FactOutput]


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


def assemble(outputs: Mapping[str, FactOutput]) -> FactSheet:
    facts: List[Fact] = []
    private: Dict[str, Any] = {}
    for writer in sorted(outputs):
        out = outputs[writer]
        facts.extend(out.facts)
        if out.private is not None:
            private[writer] = out.private
    return FactSheet(facts, private)


def build_sheet(producers: Mapping[str, Producer], call: Any, action: Mapping[str, Any], view: LedgerView,
                submit: Optional[Callable[..., Any]] = None) -> FactSheet:
    """Run every fact function on the same level-0 inputs (in parallel when `submit` is given) and assemble the
    sheet in a fixed order, so the sheet never depends on scheduling."""
    if submit is None:
        outputs = {w: run_producer(w, fn, call, action, view) for w, fn in producers.items()}
    else:
        futures = {w: submit(run_producer, w, fn, call, action, view) for w, fn in producers.items()}
        outputs = {w: f.result() for w, f in futures.items()}
    return assemble(outputs)
