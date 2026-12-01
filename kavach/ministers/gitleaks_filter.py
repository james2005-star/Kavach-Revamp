"""The part of a gitleaks rule that is not its regex.

Kavach's secret-format rules are gitleaks rules (MIT): the regex, and since Step 1 also the rule's
keywords, entropy threshold and allowlists, plus the config's global allowlist. All of it is data
copied unchanged from gitleaks' default config (registry field `gitleaks`, and
kavach/data/gitleaks_global_allowlist.json). This module applies that data the way gitleaks does
(detect/detect.go, opened 2026-12-01):

  * a rule with keywords runs only on text that contains one of them (compared in lower case);
  * the secret is the rule's `secretGroup`, else the first non-empty capture group, else the match;
  * a rule with an entropy threshold drops a secret whose Shannon entropy is not above it;
  * a finding is dropped when the global allowlist or one of the rule's allowlists allows it: a regex
    matches the target (the secret, the whole match, or the line), or the secret contains a stopword.

`finding` also says WHY a match that the regex found is not a finding (entropy or allowlist), so the
decision table can ask about a key-shaped value instead of staying silent (decision.py, `not_a_secret`).
A text without the rule's keyword is not looked at, as in gitleaks.

Not applied: allowlist entries that are file paths or commits. A content scan has no file path, so an
allowlist that needs one (condition AND with paths) never allows, and a paths-only allowlist is skipped.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

_GLOBAL = Path(__file__).resolve().parents[1] / "data" / "gitleaks_global_allowlist.json"


def entropy(text: str) -> float:
    """Shannon entropy in bits per character (gitleaks' shannonEntropy)."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def python_regex(go_regex: str) -> str:
    """Go allows a flag group such as (?i) in the middle of a pattern, applying to what follows.
    Python wants that written as a scoped group; the meaning is the same."""
    for flag in ("(?i)", "(?s)", "(?m)"):
        at = go_regex.find(flag, 1)
        if at > 0:
            go_regex = go_regex[:at] + flag[:-1] + ":" + go_regex[at + len(flag):] + ")"
    return go_regex


@lru_cache(maxsize=512)
def _compiled(go_regex: str) -> "re.Pattern[str]":
    return re.compile(python_regex(go_regex))


@lru_cache(maxsize=1)
def global_allowlist() -> Dict[str, Any]:
    data = json.loads(_GLOBAL.read_text())
    return {"condition": "OR", "regex_target": data.get("regex_target", "secret"), "regexes": data.get("regexes", []),
            "stopwords": data.get("stopwords", []), "paths": data.get("paths", [])}


def _allowed(allowlist: Dict[str, Any], secret: str, match: str, line: str) -> bool:
    target = {"match": match, "line": line}.get(allowlist.get("regex_target"), secret)
    regex_hit = any(_compiled(rx).search(target) for rx in allowlist.get("regexes", []))
    lowered = secret.lower()
    stop_hit = bool(secret) and any(w in lowered for w in allowlist.get("stopwords", []))
    if allowlist.get("condition") == "AND":
        if allowlist.get("paths"):
            return False                  # needs a file path, which a content scan does not have
        checks = ([regex_hit] if allowlist.get("regexes") else []) + ([stop_hit] if allowlist.get("stopwords") else [])
        return bool(checks) and all(checks)
    return regex_hit or stop_hit


def secret_of(m: "re.Match[str]", fields: Dict[str, Any]) -> str:
    group = int(fields.get("secret_group") or 0)
    if group and group <= (m.re.groups or 0):
        return m.group(group) or ""
    for g in m.groups():
        if g:
            return g
    return m.group(0)


def _rule_allowlists(fields: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A rule's allowlists. An entry that is a published example key is stored in two pieces (so that no
    key-shaped text sits in the registry) and joined here."""
    out = []
    for a in fields.get("allowlists") or []:
        if any(isinstance(rx, dict) for rx in a.get("regexes", [])):
            a = dict(a, regexes=["".join(rx["join"]) if isinstance(rx, dict) else rx for rx in a["regexes"]])
        out.append(a)
    return out


REPORTED = "reported"


def finding(pattern: "re.Pattern[str]", text: str, fields: Optional[Dict[str, Any]]) -> Optional[str]:
    """What gitleaks makes of this rule in `text`.

    "reported"  at least one match survives gitleaks' checks (a finding);
    "entropy" / "allowlist" / "entropy and allowlist"
                the regex matches and a keyword is present, but every match is dropped; the value names
                the check(s) that dropped them;
    None        no regex match, or the rule has keywords and none is in the text (gitleaks never looks).
    Without gitleaks fields: "reported" on any regex match."""
    if not fields:
        return REPORTED if pattern.search(text) else None
    keywords = fields.get("keywords") or []
    if keywords:
        lowered = text.lower()
        if not any(k.lower() in lowered for k in keywords):
            return None
    threshold = float(fields.get("entropy") or 0)
    allowlists: List[Dict[str, Any]] = [global_allowlist()] + _rule_allowlists(fields)
    dropped = set()
    for m in pattern.finditer(text):
        secret = secret_of(m, fields)
        if threshold and entropy(secret) <= threshold:
            dropped.add("entropy")
            continue
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.end())
        line = text[start:len(text) if end < 0 else end]
        if any(_allowed(a, secret, m.group(0), line) for a in allowlists):
            dropped.add("allowlist")
            continue
        return REPORTED
    return " and ".join(sorted(dropped)) or None


def reports(pattern: "re.Pattern[str]", text: str, fields: Optional[Dict[str, Any]]) -> bool:
    """Would gitleaks report a finding of this rule in `text`? Without gitleaks fields: any regex match."""
    return finding(pattern, text, fields) == REPORTED
