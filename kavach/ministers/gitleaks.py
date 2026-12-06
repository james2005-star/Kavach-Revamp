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
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

_PATH = Path(__file__).resolve().parent.parent / "data" / "gitleaks_fields.json"


_POSIX_CLASSES = {"alnum": "0-9A-Za-z"}


def go_to_python(rx: str) -> str:
    """A Go (RE2) pattern in Python's spelling. Three rewrites: `\\z` -> `\\Z`, `[:alnum:]` inside a bracket
    expression -> `0-9A-Za-z`, and a `(?i)` that is
    not at the start becomes `(?i:...)` around the rest of its enclosing group, alternative by
    alternative (in RE2 the flag holds until that group closes)."""
    rx = re.sub(r"(?<!\\)((?:\\\\)*)\\z", r"\1\\Z", rx)
    # RE2's ASCII (POSIX) classes inside a bracket expression, by RE2's syntax table ("[[:alnum:]] alphanumeric
    # (== [0-9A-Za-z])", https://github.com/google/re2/wiki/Syntax). Only `alnum` occurs in gitleaks' default config.
    for name, body in _POSIX_CLASSES.items():
        rx = rx.replace(f"[:{name}:]", body)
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


# ---- gitleaks' Detect on ONE fragment, with every rule of the default config ------------------------------------
#
# A faithful port of `Detector.DetectContext` and `detectRule` (detect/detect.go of the gitleaks clone at commit
# 5f6ec56, the version the pinned config ships with), for decoding depth 0. Line numbers below are of that file.
# The data is gitleaks' default config copied unchanged by scripts/build_gitleaks_default.py (all 222 rules).
# Not ported: decoding passes (`--max-decode-depth`; cmd/root.go line 91 sets 5, the README says 0), archives,
# commits and `.gitleaksignore` / baselines (a fragment here has no commit). `Rule.findings` above is left as it was
# for its old callers.

_DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "gitleaks_default.json"
ALLOW_SIGNATURE = "gitleaks:allow"          # detect.go line 28


def _join_or(patterns: List[str]) -> Optional["re.Pattern[str]"]:
    """config/utils.go `joinRegexOr`: every pattern of an allowlist list in ONE group `(?:p1|p2|...)`. A `(?i)` in
    one pattern therefore also holds for the patterns after it (RE2 flag scope), which go_to_python keeps."""
    if not patterns:
        return None
    return re.compile(go_to_python("(?:" + "|".join(patterns) + ")"), re.ASCII)


class _GAllowlist:
    """config/allowlist.go, as `checkCommitOrPathAllowed` and `checkFindingAllowed` read it (detect.go 766-889)."""

    def __init__(self, raw: Dict[str, Any]) -> None:
        self.all = str(raw.get("condition", "OR")).upper() == "AND"
        self.target = raw.get("regexTarget", "")
        self.regex = _join_or(list(raw.get("regexes", [])))
        self.path = _join_or(list(raw.get("paths", [])))
        self.stopwords = sorted({w.lower() for w in raw.get("stopwords", [])})
        self.literals: Dict[int, set] = {}
        for d in raw.get("literal_sha256", []):
            self.literals.setdefault(int(d["length"]), set()).add(d["sha256"])
        self.has_paths = self.path is not None
        self.has_regexes = self.regex is not None or bool(self.literals)

    def path_allowed(self, path: Optional[str]) -> bool:              # allowlist.go 136-146
        return bool(path) and self.path is not None and self.path.search(path) is not None

    def regex_allowed(self, target: str) -> bool:                     # allowlist.go 149-158
        if not target:
            return False
        if self.regex is not None and self.regex.search(target):
            return True
        for n, digests in self.literals.items():                     # literal regexes kept as digests (see top)
            for i in range(0, len(target) - n + 1):
                if hashlib.sha256(target[i:i + n].encode()).hexdigest() in digests:
                    return True
        return False

    def stopword(self, secret: str) -> bool:                          # allowlist.go 161-179
        low = secret.lower()
        return bool(secret) and any(w in low for w in self.stopwords)

    def skips_fragment(self, path: Optional[str]) -> bool:
        """`checkCommitOrPathAllowed` (detect.go 766-815) for a fragment with no commit."""
        if not path:
            return False
        if self.all:
            if self.has_regexes or self.stopwords:
                return False                                          # "These will be checked later."
            checks = [self.path_allowed(path)] if self.has_paths else []
            return all(checks)
        return self.path_allowed(path)

    def allows_finding(self, secret: str, match: str, line: str, path: Optional[str]) -> bool:
        """`checkFindingAllowed` (detect.go 822-889)."""
        target = {"match": match, "line": line}.get(self.target, secret)
        regex_ok = self.regex_allowed(target)
        stop_ok = self.stopword(secret)
        if self.all:
            checks = []
            if self.has_paths:
                checks.append(self.path_allowed(path))
            if self.has_regexes:
                checks.append(regex_ok)
            if self.stopwords:
                checks.append(stop_ok)
            return all(checks)
        return regex_ok or stop_ok


@dataclass(frozen=True)
class Finding:
    """One gitleaks finding. `secret` and `match` are the values; they never appear in `repr`, so a finding can be
    logged by rule id and place only."""
    rule_id: str
    path: Optional[str]
    start: int                    # span of the match in the fragment (detect.go 440-470: after trimming `\n`)
    end: int
    secret: str = field(repr=False, compare=False, default="")
    match: str = field(repr=False, compare=False, default="")
    path_only: bool = False       # a `path` rule with no regex: "file detected" (detect.go 394-411)


class DefaultRule:
    """One rule of gitleaks' default config as `config.Rule` holds it."""

    def __init__(self, rule_id: str, raw: Dict[str, Any]) -> None:
        self.id = rule_id
        self.description = raw.get("description", "")
        self.regex = re.compile(go_to_python(raw["regex"]), re.ASCII) if raw.get("regex") else None
        self.path = re.compile(go_to_python(raw["path"]), re.ASCII) if raw.get("path") else None
        self.secret_group = int(raw.get("secretGroup") or 0)
        self.entropy = float(raw.get("entropy") or 0.0)
        self.keywords = sorted({k.lower() for k in raw.get("keywords", [])})
        self.allowlists = [_GAllowlist(a) for a in raw.get("allowlists", [])]


class DefaultConfig:
    def __init__(self, doc: Dict[str, Any]) -> None:
        self.toml_sha256 = doc.get("toml_sha256")
        self.global_allowlists = [_GAllowlist(doc["global_allowlist"])]
        self.rules: Dict[str, DefaultRule] = {rid: DefaultRule(rid, raw) for rid, raw in doc["rules"].items()}

    def subset(self, rule_ids: Iterable[str]) -> "DefaultConfig":
        """The same config with only these rules (the way gitleaks' own rule tests build a one-rule detector with the
        global allowlist, cmd/generate/config/utils/validate.go `createSingleRuleDetector`)."""
        out = object.__new__(DefaultConfig)
        out.toml_sha256 = self.toml_sha256
        out.global_allowlists = self.global_allowlists
        ids = set(rule_ids)
        out.rules = {k: v for k, v in self.rules.items() if k in ids}
        return out


@lru_cache(maxsize=1)
def default_config() -> DefaultConfig:
    return DefaultConfig(json.loads(_DEFAULT_PATH.read_text(encoding="utf-8")))


def _line_bounds(raw: str, newlines: List[int], start: int, end: int) -> Tuple[int, int]:
    """detect/location.go `location` plus detect.go 476-478: (startLineIndex, endLineIndex) of the finding's `Line`.
    Kept exactly as gitleaks has it, quirks included: the start index is the PREVIOUS newline itself (or 0); a
    fragment with no newline counts one at its end; when no newline follows the match start, the start index stays
    0, so the `Line` then runs from the start of the fragment."""
    nls = newlines or [len(raw)]
    prev, line_set, s_idx, e_idx = 0, False, 0, 0
    for nl in nls:
        if prev <= start < nl:
            line_set, s_idx, e_idx = True, prev, nl
        if prev < end <= nl:
            e_idx = nl
        prev = nl
    if not line_set:
        i = 0
        while end + i < len(raw) and raw[end + i] not in "\n\r":
            i += 1
        e_idx = end + i
    if end > e_idx:
        e_idx = end
    return s_idx, e_idx


def detect(raw: str, path: Optional[str] = None, config: Optional[DefaultConfig] = None,
           ignore_allow_signature: bool = False) -> List[Finding]:
    """Every finding gitleaks reports for one fragment (`Detect(Fragment{Raw: raw, FilePath: path})`)."""
    cfg = config or default_config()
    if not isinstance(raw, str):
        return []
    if not raw and not path:                                          # detect.go 236-239
        return []
    if path and any(a.skips_fragment(path) for a in cfg.global_allowlists):   # detect.go 302-305
        return []
    low = raw.lower()
    out: List[Finding] = []
    for rule in cfg.rules.values():                                   # detect.go 330-347
        if rule.keywords and not any(k in low for k in rule.keywords):
            continue
        out += _detect_rule(raw, path, rule, cfg, ignore_allow_signature)
    return out


def _detect_rule(raw: str, path: Optional[str], r: DefaultRule, cfg: DefaultConfig,
                 ignore_allow_signature: bool) -> List[Finding]:
    if path and any(a.skips_fragment(path) for a in r.allowlists):    # detect.go 388-391
        return []
    if r.path is not None:                                            # detect.go 393-423
        if r.regex is None:
            if path and r.path.search(path):
                return [Finding(r.id, path, 0, 0, path_only=True)]
        elif not (path and r.path.search(path)):
            return []
    if r.regex is None:
        return []
    found: List[Finding] = []
    newlines: Optional[List[int]] = None
    for m in r.regex.finditer(raw):                                   # detect.go 440-574
        secret = m.group(0).strip("\n")
        start = m.start()
        end = start + len(secret)
        if newlines is None:
            newlines = [i for i, c in enumerate(raw) if c == "\n"]
        s_idx, e_idx = _line_bounds(raw, newlines, start, end)
        line = raw[s_idx:e_idx]
        if not ignore_allow_signature and ALLOW_SIGNATURE in line:    # detect.go 509-515
            continue
        match = secret
        g = r.regex.search(secret)                                    # detect.go 521-538 (FindStringSubmatch)
        if g is not None and (g.lastindex or 0) >= 1:
            if r.secret_group > 0:
                if r.secret_group > (r.regex.groups or 0):
                    continue
                secret = g.group(r.secret_group) or ""
            else:
                for i in range(1, r.regex.groups + 1):
                    if g.group(i):
                        secret = g.group(i)
                        break
        if r.entropy != 0.0 and shannon_entropy(secret) <= r.entropy:   # detect.go 542-555
            continue
        if any(a.allows_finding(secret, match, line, path) for a in cfg.global_allowlists):   # 557-561
            continue
        if any(a.allows_finding(secret, match, line, path) for a in r.allowlists):           # 563-566
            continue
        found.append(Finding(r.id, path, start, end, secret=secret, match=match))
    return found
