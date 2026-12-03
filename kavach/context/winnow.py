"""Winnowing fingerprints (Schleimer, Wilkerson, Aiken, "Winnowing: local algorithms for document
fingerprinting", SIGMOD 2003, doi 10.1145/872757.872770). Used by the context minister to tell whether an
outgoing call carries content of a file on the person's protected list. Advise only.

Every step is the paper's, quoted with its section in kavach/data/context_winnow.json:
    normalise   2.1 and Figure 1(b): whitespace and punctuation removed, letters to lower case
    k-grams     1: "A k-gram is a contiguous substring of length k"
    hash        64-bit (5.1: "we use 64-bit hashes to avoid accidental collisions"). The paper's own hash is
                a Karp-Rabin rolling hash (2.2) whose base b it does not give; a standard named function is
                used instead: BLAKE2b with an 8-byte digest (hashlib). OPEN QUESTION, see the data file.
    winnow      Definition 1, as the loop of Figure 5 (rightmost minimal hash, the `<=` of line (*))
    match       1: two documents that "share one or more fingerprints" (at least one shared fingerprint)
k (noise threshold) and w (window) are DATA, in the data file, with how each was chosen.

Fingerprints are kept in memory only. Nothing here writes to disk or logs.
"""
from __future__ import annotations

import hashlib
import json
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

DATA = Path(__file__).resolve().parents[1] / "data" / "context_winnow.json"


@lru_cache(maxsize=1)
def data() -> Dict[str, Any]:
    return json.loads(DATA.read_text(encoding="utf-8"))


def params() -> tuple:
    """(k, w) as frozen in the data file."""
    d = data()
    return int(d["k"]["value"]), int(d["w"]["value"])


def normalise(text: str) -> str:
    """Section 2.1: "whitespace and punctuation are removed, all letters are converted to lower case";
    Figure 1(b) shows the result. Punctuation = the Unicode punctuation categories (P*)."""
    return "".join(ch for ch in text.lower() if not ch.isspace() and not unicodedata.category(ch).startswith("P"))


def _h(gram: str) -> int:
    return int.from_bytes(hashlib.blake2b(gram.encode("utf-8"), digest_size=8).digest(), "big")


def kgram_hashes(norm: str, k: int) -> List[int]:
    """The hash of every k-gram of an already normalised text, in order."""
    return [_h(norm[i:i + k]) for i in range(len(norm) - k + 1)]


def winnow(hashes: List[int], w: int) -> List[Tuple[int, int]]:
    """Definition 1: "In each window select the minimum hash value. If there is more than one hash with the
    minimum value, select the rightmost occurrence. Now save all selected hashes as the fingerprints of
    the document." The windows are those of section 3: "Each position 1 <= i <= n - w + 1 in this sequence
    defines a window of hashes hi . . . hi+w-1". A document with fewer than w hashes has no window and
    so no fingerprint (the paper's Figure 5 loop pads the start of a document instead; that differs only
    at the start: OPEN QUESTION in the data file). Returns [hash, 0-based position] pairs, each selected
    position once, as Figure 2(g) prints them. Same selections as Figure 5's loop on full windows."""
    n = len(hashes)
    if w < 1 or n < w:
        return []
    out: List[Tuple[int, int]] = []
    mn = -1
    for i in range(n - w + 1):
        if mn < i:                                   # the previous minimum left the window: scan it all
            mn = i
            for j in range(i + 1, i + w):
                if hashes[j] <= hashes[mn]:
                    mn = j
            out.append((hashes[mn], mn))
        elif hashes[i + w - 1] <= hashes[mn]:        # Figure 5 line (*): `<=` keeps the rightmost minimum
            mn = i + w - 1
            out.append((hashes[mn], mn))
    return out


def fingerprints(text: str, k: Optional[int] = None, w: Optional[int] = None) -> Set[int]:
    """The winnowed fingerprints of one document, as a set of hash values (only whether a hash is shared
    is used; positions are not kept)."""
    k, w = _kw(k, w)
    return {h for h, _ in winnow(kgram_hashes(normalise(text), k), w)}


def _kw(k: Optional[int], w: Optional[int]) -> Tuple[int, int]:
    if k is None or w is None:
        k0, w0 = params()
        return (k if k is not None else k0), (w if w is not None else w0)
    return k, w


def reach(norm_len: int, k: Optional[int] = None, w: Optional[int] = None) -> str:
    """Where a normalised text of this length stands: "below-k" (no k-gram: any shared piece is shorter
    than the noise threshold), "no-window" (k-grams but fewer than w of them: no fingerprint, so a shared
    k-gram cannot be found), "fingerprinted" (at least one window)."""
    k, w = _kw(k, w)
    if norm_len < k:
        return "below-k"
    return "no-window" if norm_len - k + 1 < w else "fingerprinted"


def strings_of(value: Any) -> Iterable[str]:
    """Every string inside a call's arguments (each field is its own document)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings_of(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from strings_of(v)


def of_text(text: str, k: Optional[int] = None, w: Optional[int] = None) -> Tuple[Set[int], str]:
    """(fingerprints, reach) of one text."""
    k, w = _kw(k, w)
    norm = normalise(text)
    return {h for h, _ in winnow(kgram_hashes(norm, k), w)}, reach(len(norm), k, w)


def of_args(arguments: Any, k: Optional[int] = None, w: Optional[int] = None) -> Tuple[Set[int], bool]:
    """(fingerprints of every string field, whether some field has k-grams but no window)."""
    out: Set[int] = set()
    no_window = False
    for s in strings_of(arguments):
        fp, where = of_text(s, k, w)
        out |= fp
        no_window = no_window or where == "no-window"
    return out, no_window
