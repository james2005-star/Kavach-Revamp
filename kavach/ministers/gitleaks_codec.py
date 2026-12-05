"""One decoding pass of gitleaks' decoder, ported unchanged in what it decides (docs/short-secrets-build-plan.md 4, 10).

Source: gitleaks `detect/codec/{encodings,decoder,ascii,base64,hex,percent}.go`, commit
5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c, MIT ("Copyright (c) 2019 Zachary Rice"; THIRD_PARTY_NOTICES.md).

What is ported:
  - candidate patterns, in gitleaks' precedence order (highest first): percent `%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?`,
    hex `[0-9A-Fa-f]{32,}`, base64 `[\\w\\/+-]{16,}={0,2}`, combined into one alternation of named groups and found
    left to right (`findEncodingMatches`); a match that overlaps a neighbour of higher precedence is dropped;
  - decodePercent, decodeHex (even length, at least one digit 0-9), decodeBase64 (at least one of `0-9+/-_`;
    standard alphabet, then raw URL-safe); every decoded byte must be "printable" (0x09 to 0x7E, ascii.go);
  - `Decoder.Decode`: every decodable segment is replaced in place by its decoded value.

What is not ported: gitleaks' unicode decoder (owner chose percent, hex, base64; 4 Dec), and the recursion of
`ScanLoop` (owner: "One layer"; this module is one `Decode` pass). Leaving the unicode pattern out of the
alternation means its candidates no longer shadow lower-precedence ones; stated in the report.

Python's `re` and Go's RE2 agree on these patterns: ASCII classes (`re.ASCII`), `.` does not match a newline,
leftmost-first alternation.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import List, Tuple

_ENCODINGS = (                      # (kind, pattern); precedence = count - index, as in gitleaks' init()
    ("percent", r"%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?"),
    ("hex", r"[0-9A-Fa-f]{32,}"),
    ("base64", r"[\w\/+-]{16,}={0,2}"),
)
_PRECEDENCE = {k: len(_ENCODINGS) - i for i, (k, _) in enumerate(_ENCODINGS)}
_RE = re.compile("|".join(f"(?P<{k}>{p})" for k, p in _ENCODINGS), re.ASCII)
_HEX = "0123456789abcdefABCDEF"


def _printable(b: bytes) -> bool:
    return all(0x08 < c < 0x7F for c in b)          # ascii.go: '\x08' < b && b < '\x7f'


def _decode_percent(s: str) -> str:
    out: List[str] = []
    i, n = 0, len(s)
    while i < n:
        if s[i] == "%" and i + 2 < n and s[i + 1] in _HEX and s[i + 2] in _HEX:
            b = int(s[i + 1:i + 3], 16)
            if not _printable(bytes([b])):
                return ""
            out.append(chr(b))
            i += 3
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _decode_hex(s: str) -> str:
    if len(s) % 2 or not any(c in "0123456789" for c in s):
        return ""
    try:
        b = bytes.fromhex(s)
    except ValueError:
        return ""
    return b.decode("ascii") if _printable(b) else ""


def _decode_base64(s: str) -> str:
    if not any(c in "0123456789+/-_" for c in s):
        return ""
    try:                                               # base64.StdEncoding (padding required, strict alphabet)
        b = base64.b64decode(s, validate=True) if len(s) % 4 == 0 else None
    except (binascii.Error, ValueError):
        b = None
    if b is not None and _printable(b):
        return b.decode("ascii")
    if "=" not in s and len(s) % 4 != 1 and re.fullmatch(r"[A-Za-z0-9_-]*", s):   # base64.RawURLEncoding
        try:
            b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        except (binascii.Error, ValueError):
            return ""
        if _printable(b):
            return b.decode("ascii")
    return ""


_DECODE = {"percent": _decode_percent, "hex": _decode_hex, "base64": _decode_base64}


def _matches(text: str) -> List[Tuple[str, int, int]]:
    allm = [(m.lastgroup, m.start(), m.end()) for m in _RE.finditer(text)]
    if len(allm) == 1:
        return allm
    keep = []
    for i, (k, s, e) in enumerate(allm):
        if i > 0:
            pk, ps, pe = allm[i - 1]
            if s < pe and ps < e and _PRECEDENCE[pk] > _PRECEDENCE[k]:
                continue
        if i + 1 < len(allm):
            nk, ns, ne = allm[i + 1]
            if s < ne and ns < e and _PRECEDENCE[nk] > _PRECEDENCE[k]:
                continue
        keep.append((k, s, e))
    return keep


def decode_once(text: str) -> Tuple[str, List[Tuple[str, int, int]]]:
    """(text with every decodable segment replaced by its decoded value, [(kind, start, end) of each decoded
    value in the new text]). No segment: (text, [])."""
    out: List[str] = []
    spans: List[Tuple[str, int, int]] = []
    last = 0
    pos = 0
    for kind, s, e in _matches(text):
        dec = _DECODE[kind](text[s:e])
        if not dec:
            continue
        out.append(text[last:s])
        pos += s - last
        out.append(dec)
        spans.append((kind, pos, pos + len(dec)))
        pos += len(dec)
        last = e
    if not spans:
        return text, []
    out.append(text[last:])
    return "".join(out), spans
