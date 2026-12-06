"""The call's reading: one computation per call, shared through the logbook (logbook-v2, 6 Dec 2026).

Before logbook-v2 the same call was read several times by different readers that could disagree (rule audit
executor-b issue 1, "which file does this call write?" five ways; the Sigma engine's events rebuilt per minister and
kept in a module cache): VAULT, CHANNEL and EXECUTOR each asked the engine for their own hits, NAVIGATOR read the
changed paths with its own call to the shell reader, and the credential-access facts read the files again.

Now the coordinator reads each call ONCE, here, before any vote, and writes two level-0 facts on the call's sheet
(kavach/facts.py): `call-reading` (what the call writes, deletes, stages and reads, whether the shell reader read it
in full, whether it parsed at all) and `sigma-hits` (every SigmaHQ hit, grouped by its one owner minister). The
ministers read those facts through the logbook. A minister used on its own (no coordinator, as in unit tests) calls
the same `read` below, so there is still one computation.

Readers used (all on or after 1 Dec 2026): kavach/sigma/events.call_events (the tree-sitter shell reader
kavach/lineage/shellparse.py, its sourced wrapper table, the `cd` rule, POSIX cp / mv / install into a directory),
kavach/sigma/engine.py (SigmaHQ rules as written), kavach/actionkind.paths_of (the path of a read tool).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

MINISTERS = ("VAULT", "CHANNEL", "EXECUTOR")


@dataclass(frozen=True)
class CallReading:
    events: Any                                   # kavach.sigma.events.CallEvents
    hits: Dict[str, List[Any]]                    # owner minister -> its Sigma hits (engine.Hit), catalogue order
    written: Tuple[Tuple[str, str], ...]          # (normalised path, word) created or overwritten (events.written)
    deleted: Tuple[Tuple[str, str], ...]          # (normalised path, word) removed (shellparse deleted)
    staged: Tuple[str, ...]                       # normalised paths a here-document is written to (shellparse)
    read: Tuple[Tuple[str, str], ...]             # (normalised path, word) the call reads
    parsed: bool                                  # False: the shell reader could not read the command at all
    read_in_full: bool                            # events.read_in_full
    kind: str                                     # events.kind: execute | write | edit | other

    def fields(self) -> Dict[str, Any]:
        """The documented fields of the `call-reading` fact (paths only; no argument text)."""
        return {"kind": self.kind, "read_in_full": self.read_in_full, "parsed": self.parsed,
                "written": [p for p, _ in self.written], "deleted": [p for p, _ in self.deleted],
                "staged": list(self.staged), "read": [p for p, _ in self.read]}

    def hit_fields(self) -> Dict[str, Any]:
        return {"by_minister": {m: [h.matched_id for h in self.hits.get(m, [])] for m in MINISTERS}}


def read(tool: str, args: Optional[Mapping[str, Any]], cwd: Optional[str]) -> CallReading:
    from . import actionkind
    from .sigma import engine
    from .sigma.events import call_events
    a = dict(args or {})
    create = bool(engine.config().get("auditd_write_is_create"))
    events = call_events(tool, a, cwd if isinstance(cwd, str) else None, create)
    by: Dict[str, List[Any]] = {m: [] for m in MINISTERS}
    for h in engine.hits_for_events(events, None):
        by.setdefault(h.rule.owner, []).append(h)
    eff = getattr(events.reading, "effects", None) if events.reading is not None else None
    deleted: Tuple[Tuple[str, str], ...] = ()
    staged: Tuple[str, ...] = ()
    reads: Tuple[Tuple[str, str], ...] = ()
    parsed = True
    if events.kind == "execute":
        if events.reading is None:
            parsed = False
        else:
            parsed = events.reading.parser not in ("", "failed")
        if eff is not None:
            deleted = tuple(sorted(eff.deleted))
            staged = tuple(sorted({p for p, _r, _m, _h in eff.staged_writes}))
            reads = tuple(sorted(eff.reads))
    else:
        try:
            if actionkind.classify(tool, a, cwd if isinstance(cwd, str) else None).kind == "read":
                from .lineage import shellparse as sp
                reads = tuple(sorted({(sp.norm_path(p, cwd if isinstance(cwd, str) else None), p)
                                      for p in actionkind.paths_of(tool, a) if isinstance(p, str) and p.strip()}))
        except Exception:
            reads = ()
    return CallReading(events=events, hits=by, written=tuple(events.written), deleted=deleted, staged=staged,
                       read=reads, parsed=parsed, read_in_full=bool(events.read_in_full), kind=events.kind)


def files_sent(reading: CallReading) -> List[str]:
    """The `files-sent` fact's paths (secret-file plan): the shell reader's `sent_files` of an execute call, normalised
    against the call's cwd as the reader tracks it. Empty for any other call (no manual row reads a non-shell tool's
    upload: uncovered)."""
    if reading.kind != "execute" or reading.events.reading is None:
        return []
    eff = getattr(reading.events.reading, "effects", None)
    return sorted({p for p, _raw in getattr(eff, "sent_files", ()) or ()})


def from_view(view: Any, call: Any) -> CallReading:
    """The call's reading from the logbook when the coordinator wrote it (`view.call_object("call-reading")`), else
    computed here by the same `read` (a minister used on its own)."""
    got = view.call_object("call-reading") if view is not None else None
    if isinstance(got, CallReading):
        return got
    cwd = (getattr(call, "context", None) or {}).get("cwd")
    return read(call.tool_name, call.arguments or {}, cwd if isinstance(cwd, str) else None)
