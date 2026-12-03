"""The context minister, service side (phase 1: advise only).

One `SessionMatcher` per session tree, fed from the live Mapper's event feed. The coordinator calls
`after_event(domain)` AFTER the decision is made and after the live map was told (a proposed call, an
observation). So nothing here can change or delay what a verdict is; like the live Mapper, every method
swallows its own errors. Findings are information for the person: they are kept here and counted in
the log (ids and counts only, never session content). No minister reads them.

Switch: KAVACH_CONTEXT_MINISTER, off by default. It needs the live map (its input), so turning it on
also creates the live Mapper when KAVACH_LIVE_MAP is off.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from itertools import islice
from typing import Any, Dict, List, Optional

from . import content as _content
from . import patterns as _patterns
from . import protected as _protected
from . import taint as _taint
from .matcher import SessionMatcher

log = logging.getLogger("kavach.context")

SWITCH = "KAVACH_CONTEXT_MINISTER"
_TRUE = ("1", "true", "yes", "on")


def enabled(env: Optional[dict] = None) -> bool:
    return str((env if env is not None else os.environ).get(SWITCH, "off")).strip().lower() in _TRUE


class _State:
    def __init__(self, live_map: Any, doc: Dict[str, Any]) -> None:
        self.live_map = live_map
        self.matcher = SessionMatcher(doc)
        # the label tracker (designs A and B), one per label set
        st = doc["statuses"]
        self.trackers = {v: _taint.LabelTracker(variant=v, max_findings=int(doc["bounds"]["max_findings_per_session"]),
                                                fills=tuple(st["fills"]), uncertain=tuple(st["uncertain"]))
                         for v in sorted(_taint.load()["variants"])}
        # the person-declared protected list: read ONCE, here, when the session's state is created, and kept
        # for the session (AGATE 4.3). Not configured: no third tracker, and nothing differs from step 3.
        self.protected = _protected.ProtectedList.from_env()
        if self.protected is not None:
            # step 5: the declared tracker also reads each finding against content fingerprints (content.py)
            self.trackers[_protected.VARIANT] = _content.ContentTracker(
                self.protected, max_findings=int(doc["bounds"]["max_findings_per_session"]),
                fills=tuple(st["fills"]), uncertain=tuple(st["uncertain"]))
        self.next_n = 0
        self.closed = False


class ContextMinister:
    def __init__(self, mapper: Any, doc: Optional[Dict[str, Any]] = None, keep_times: bool = False) -> None:
        self._mapper = mapper
        self._doc = doc if doc is not None else _patterns.load()
        self._sessions: "OrderedDict[str, _State]" = OrderedDict()
        self._lock = threading.Lock()
        self.max_sessions = int(self._doc["bounds"]["max_sessions"])
        self.errors = 0
        self.times: Optional[List[float]] = [] if keep_times else None   # seconds per event (measurement only)

    def _state(self, domain: str, live_map: Any) -> _State:
        st = self._sessions.get(domain)
        if st is None or st.live_map is not live_map:       # a new map under this name: start again
            st = self._sessions[domain] = _State(live_map, self._doc)
            self._sessions.move_to_end(domain)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        return st

    def _pull(self, domain: str, close: bool = False) -> None:
        with self._lock:
            with self._mapper._lock:
                m = self._mapper._maps.get(domain)
                if m is None:
                    return
                st = self._state(domain, m)
                k = m.feed_n - st.next_n
                recs: List[dict] = []
                if k > 0:
                    if k > len(m.feed):                     # records were dropped before they were read
                        st.matcher.mark_incomplete("feed-gap")
                        for t in st.trackers.values():
                            t.mark_incomplete("feed-gap")
                        k = len(m.feed)
                    recs = list(islice(reversed(m.feed), k))
                    recs.reverse()
                    st.next_n = m.feed_n
                if m.frozen:
                    st.matcher.mark_incomplete("map-frozen")
                    for t in st.trackers.values():
                        t.mark_incomplete("map-frozen")
                if close and not st.closed:
                    # calls still waiting for a result: read as they stand ("no-result"), in start order
                    st.closed = True
                    recs.extend(pending_records(m))
            new = 0
            for rec in recs:
                new += len(st.matcher.feed(rec))
                for t in st.trackers.values():
                    t.feed(rec)
            if new:
                log.info("context minister: %d new finding(s) in one session (advice only)", new)

    def after_event(self, domain: str) -> None:
        """Read what the live map has added to this session's feed since the last time."""
        t0 = time.perf_counter() if self.times is not None else 0.0
        try:
            self._pull(domain)
        except Exception:
            self.errors += 1
        if self.times is not None:
            self.times.append(time.perf_counter() - t0)

    def close(self, domain: str) -> None:
        """End of a session: also read the calls whose result never came. Done once per session map."""
        try:
            self._pull(domain, close=True)
        except Exception:
            self.errors += 1

    def findings(self, domain: str) -> List[dict]:
        with self._lock:
            st = self._sessions.get(domain)
            return list(st.matcher.findings) if st is not None else []

    def summary(self, domain: str) -> Optional[dict]:
        with self._lock:
            st = self._sessions.get(domain)
            return st.matcher.summary() if st is not None else None

    def label_findings(self, domain: str) -> Dict[str, List[dict]]:
        """Findings of the label tracker (designs A and B), by label set."""
        with self._lock:
            st = self._sessions.get(domain)
            return {v: list(t.findings) for v, t in st.trackers.items()} if st is not None else {}

    def label_summary(self, domain: str) -> Dict[str, dict]:
        with self._lock:
            st = self._sessions.get(domain)
            return {v: t.summary() for v, t in st.trackers.items()} if st is not None else {}

    def forget(self, domain: str) -> None:
        with self._lock:
            self._sessions.pop(domain, None)


def pending_records(live_map: Any) -> List[dict]:
    """Feed-shaped records ("no-result") for the calls of one live map that still wait for a result, in
    start order. The map itself is not changed. The caller holds the Mapper's lock."""
    out = []
    for j, (akey, call, scratch, sst) in enumerate(list(live_map.pending.values())):
        rec = live_map._call_record(akey, call, scratch, sst)
        rec["n"] = live_map.feed_n + j
        rec["event"] = live_map.events
        out.append(rec)
    return out
