"""Whether a regex match is a finding, decided the way gitleaks decides it. Nothing here is ours.

gitleaks (MIT, https://github.com/gitleaks/gitleaks) finds a secret in three steps after a rule's
regex matched (detect/detect.go and config/allowlist.go of gitleaks, read from a local copy):

  1. the secret is the first non-empty capture group of the match, or the whole match when the
     regex has no group;
  2. when the rule sets `entropy`, the match is dropped if the Shannon entropy of the secret is not
     greater than that value ("if entropy <= r.Entropy");
  3. the match is dropped when an allowlist allows it: first the global allowlist, then the rule's
     own. An allowlist allows a match when one of its `regexes` matches the target (the secret, or
     the whole match / the line when `regexTarget` says so) or the lower-cased secret contains one
     of its `stopwords`; with `condition = "AND"` every listed check must hold. `paths` are matched
     against the file path, when one is known.

Before the regex is tried, a rule with `keywords` is skipped unless the lower-cased text contains
one of them.

The values (each rule's entropy, keywords and allowlists; the global allowlist and stopwords) are
copied unchanged from gitleaks' default config into kavach/data/gitleaks_fields.json by
scripts/build_gitleaks_fields.py. This is how a fake or example key is told from a live one: by
gitleaks' own lists and numbers, not by a list written here.

One spelling differs, the content does not: an allowlist regex that is itself a key-shaped literal (the
published example keys gitleaks lists for `gcp-api-key`) is kept as its length and sha256
(`literal_sha256`), because the repository holds no key-shaped string. Such a regex has no regex syntax,
so gitleaks' `regex.MatchString(target)` is true exactly when the literal is a substring of the target;
`_Allowlist` tests every substring of that length against the digests, which is the same test
(docs/minister-bug-hunt.md A11).

gitleaks is written in Go. Two spellings of its regex syntax (RE2) do not exist in Python's `re`
and are rewritten mechanically by `go_to_python`: a case flag set in the middle of a pattern
(`"(?i)..."`, which in RE2 holds to the end of the enclosing group) and `\\z` (end of text). RE2's
`\\w`, `\\s`, `\\d` and `\\b` are ASCII-only, so patterns taken from gitleaks here are compiled with
`re.ASCII`.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

_PATH = Path(__file__).resolve().parent.parent / "data" / "gitleaks_fields.json"


def go_to_python(rx: str) -> str:
    """A Go (RE2) pattern in Python's spelling. Only two rewrites: `\\z` -> `\\Z`, and a `(?i)` that is
    not at the start becomes `(?i:...)` around the rest of its enclosing group, alternative by
    alternative (in RE2 the flag holds until that group closes)."""
    rx = re.sub(r"(?<!\\)((?:\\\\)*)\\z", r"\1\\Z", rx)
    start = 0
    while True:
        i = rx.find("(?i)", start)
        if i < 0:
            return rx
        if i == 0:
            start = 4
            continue
        body_start = i + 4
        depth, j, in_class, cuts = 0, body_start, False, []
        end = len(rx)
        while j < len(rx):
            c = rx[j]
            if c == "\\":
                j += 2
                continue
            if in_class:
                in_class = c != "]"
            elif c == "[":
                in_class = True
            elif c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    end = j
                    break
                depth -= 1
            elif c == "|" and depth == 0:
                cuts.append(j)
            j += 1
        parts, at = [], body_start
        for cut in cuts + [end]:
            parts.append(rx[at:cut])
            at = cut + 1
        rx = rx[:i] + "|".join("(?i:" + p + ")" for p in parts) + rx[end:]
        start = i + 4


def shannon_entropy(s: str) -> float:
    """Bits per character over the string's own characters (gitleaks detect/utils.go `shannonEntropy`)."""
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


class _Allowlist:
    def __init__(self, raw: Dict[str, Any]) -> None:
        self.all = str(raw.get("condition", "OR")).upper() == "AND"
        self.target = raw.get("regexTarget", "secret")
        self.regexes = [re.compile(go_to_python(r), re.ASCII) for r in raw.get("regexes", [])]
        self.stopwords = [w.lower() for w in raw.get("stopwords", [])]
        self.paths = [re.compile(go_to_python(p), re.ASCII) for p in raw.get("paths", [])]
        # literal regexes kept as digests: {length: {sha256, ...}}
        self.literals: Dict[int, set] = {}
        for d in raw.get("literal_sha256", []):
            self.literals.setdefault(int(d["length"]), set()).add(d["sha256"])
        self.has_regexes = bool(raw.get("regexes")) or bool(self.literals)

    def _literal_in(self, target: str) -> bool:
        """A left-out literal regex matches `target`: the literal is a substring of it."""
        for n, digests in self.literals.items():
            for i in range(0, len(target) - n + 1):
                if hashlib.sha256(target[i:i + n].encode()).hexdigest() in digests:
                    return True
        return False

    def allows(self, secret: str, match: str, line: str, path: Optional[str]) -> bool:
        target = {"match": match, "line": line}.get(self.target, secret)
        regex_ok = bool(target) and (any(r.search(target) for r in self.regexes) or self._literal_in(target))
        low = secret.lower()
        stop_ok = bool(secret) and any(w in low for w in self.stopwords)
        path_ok = bool(path) and any(p.search(path) for p in self.paths)
        if self.all:
            checks = []
            if self.paths:
                checks.append(path_ok)
            if self.has_regexes:
                checks.append(regex_ok)
            if self.stopwords:
                checks.append(stop_ok)
            return bool(checks) and all(checks)
        return regex_ok or stop_ok or path_ok


class Rule:
    def __init__(self, rule_id: str, raw: Dict[str, Any], global_allowlist: _Allowlist) -> None:
        self.id = rule_id
        self.entropy = raw.get("entropy")
        self.keywords = [k.lower() for k in raw.get("keywords", [])]
        self.allowlists = [global_allowlist] + [_Allowlist(a) for a in raw.get("allowlists", [])]
        self.regex_sha256 = raw.get("regex_sha256")
        self.pattern = re.compile(go_to_python(raw["regex"]), re.ASCII) if "regex" in raw else None

    def same_regex(self, regex: str) -> bool:
        return hashlib.sha256(regex.encode()).hexdigest() == self.regex_sha256

    def findings(self, text: str, pattern: Optional["re.Pattern[str]"] = None,
                 path: Optional[str] = None) -> Iterator[Tuple[int, int]]:
        """(start, end) of the secret of every match gitleaks would report."""
        pattern = pattern or self.pattern
        if pattern is None or not isinstance(text, str) or not text:
            return
        if self.keywords:
            low = text.lower()
            if not any(k in low for k in self.keywords):
                return
        for m in pattern.finditer(text):
            span = m.span()
            for g in range(1, (m.lastindex or 0) + 1):
                if m.group(g):
                    span = m.span(g)
                    break
            secret = text[span[0]:span[1]]
            if self.entropy and shannon_entropy(secret) <= self.entropy:
                continue
            a = text.rfind("\n", 0, m.start()) + 1
            b = text.find("\n", m.end())
            line = text[a:len(text) if b < 0 else b]
            if any(al.allows(secret, m.group(0), line, path) for al in self.allowlists):
                continue
            yield span


@lru_cache(maxsize=1)
def rules() -> Dict[str, Rule]:
    doc = json.loads(_PATH.read_text(encoding="utf-8"))
    g = _Allowlist(doc["global_allowlist"])
    return {rid: Rule(rid, raw, g) for rid, raw in doc["rules"].items()}


def rule_for(entry: Dict[str, Any]) -> Optional[Rule]:
    """The gitleaks rule a registry entry uses unchanged (same regex), or None."""
    regex = (entry.get("pattern") or {}).get("regex")
    for s in entry.get("sources") or []:
        if s.get("type") == "gitleaks":
            r = rules().get(s.get("id"))
            if r is not None and regex is not None and r.same_regex(regex):
                return r
    return None


def spans(rule_id: str, text: str) -> List[Tuple[int, int]]:
    """Secret spans a gitleaks rule that carries its own regex here reports in `text`."""
    r = rules().get(rule_id)
    return list(r.findings(text)) if r is not None else []
