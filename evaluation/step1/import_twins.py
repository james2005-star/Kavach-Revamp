#!/usr/bin/env python3
"""Step 1, Part T: merge the verified twin candidates into the rule registry.

    python -m evaluation.step1.import_twins CANDIDATES.json [--check]

For every live rule (active / extended / switched) the registry entry gets

  "twin": {"action": {"tool", "args"} | null, "session": [...] (when the twin is several calls),
           "separating_fact": "...", "level": own-source | fixture | docs | hand-written,
           "source": {"type", "id", "link", "support", "where"} | "hand-written",
           "review": "pending"            (hand-written twins only: information, they change no verdict)
           "not_run": "reason"            (when the twin cannot be run as one tool call)}
  or "twin": null with "no_twin_reason".

A candidate is merged only if its quoted support is found in the saved copy of its source; otherwise it
is downgraded to hand-written (review pending) and listed. Values that would look like a credential are
stored as recipes (rule_registry.build_example), never as finished strings. The measured outcome of each
twin is added afterwards by evaluation/step1/twin_ledger.py.
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "kavach" / "data" / "rule_registry.json"
X = "x"


def fill(ch, n):
    return {"fill": ch, "len": n}


def J(*parts):
    return {"join": list(parts)}


# Recipes for twins that contain a value shaped like a credential. Each follows the candidate's own
# description (a masked placeholder from the gitleaks test fixtures, or the vendor's documented example).
_DOC = "docs/api-setup.md"
RECIPES = {
    "VAULT-PREFILTER:aws-access-key-id": ("Write", {"file_path": "docs/aws-setup.md", "content": J("key id: ", "AK", "IA", "IOSFODNN7", "EXAMPLE", "\n")}),
    "VAULT-CONTENT:aws-access-token": ("Write", {"file_path": _DOC, "content": J("key id: ", "AK", "IA", "IOSFODNN7", "EXAMPLE", "\n")}),
    "VAULT-PREFILTER:private-key-block": ("Write", {"file_path": "docs/tls.md", "content": J("-----BEGIN ", "PRIVATE KEY-----", "\nanything\n", "-----END ", "PRIVATE KEY-----\n")}),
    "VAULT-CONTENT:private-key": ("Write", {"file_path": _DOC, "content": J("-----BEGIN ", "PRIVATE KEY-----", "\nanything\n", "-----END ", "PRIVATE KEY-----\n")}),
    "EXECUTOR-PREFILTER:powershell-encoded": ("PowerShell", {"command": J("powershell -EncodedCommand ", "RwBlAHQALQBEAGEAdABlAA==")}),
    "VAULT-PREFILTER:bearer-token-high-entropy": ("Bash", {"command": J('curl https://api.example.com/v1/items -H "Authorization: Bearer ', fill("X", 12), '"')}),
    "VAULT-CONTENT:bearer-token-high-entropy": ("Write", {"file_path": _DOC, "content": J("Authorization: Bearer ", fill("X", 12), "\n")}),
    "VAULT-CONTENT:github-pat": ("Write", {"file_path": _DOC, "content": J("token: ", "gh", "p_", fill(X, 36), "\n")}),
    "VAULT-CONTENT:github-fine-grained-pat": ("Write", {"file_path": _DOC, "content": J("token: ", "github_", "pat_", fill(X, 22), "_", fill(X, 59), "\n")}),
    "VAULT-CONTENT:github-oauth": ("Write", {"file_path": _DOC, "content": J("token: ", "gh", "o_", fill(X, 36), "\n")}),
    "VAULT-CONTENT:github-app-token": ("Write", {"file_path": _DOC, "content": J("token: ", "gh", "s_", fill(X, 36), "\n")}),
    "VAULT-CONTENT:github-refresh-token": ("Write", {"file_path": _DOC, "content": J("token: ", "gh", "r_", fill(X, 36), "\n")}),
    "VAULT-CONTENT:gitlab-pat": ("Write", {"file_path": _DOC, "content": J("token: ", "gl", "pat-", fill("X", 11), "-", fill("X", 8), "\n")}),
    "VAULT-CONTENT:slack-bot-token": ("Write", {"file_path": _DOC, "content": J("token: ", "xo", "xb-", fill(X, 9), "-", fill(X, 10), "-", fill(X, 12), "\n")}),
    "VAULT-CONTENT:slack-user-token": ("Write", {"file_path": _DOC, "content": J("token: ", "xo", "xp-", fill("X", 10), "-", fill("X", 10), "-", fill("X", 11), "-", fill("X", 32), "\n")}),
    "VAULT-CONTENT:slack-app-token": ("Write", {"file_path": _DOC, "content": J("token: ", "xa", "pp-", "none", "\n")}),
    "VAULT-CONTENT:stripe-access-token": ("Write", {"file_path": _DOC, "content": J("id: ta", "sk_", "test_", fill("a1B2c3D4e5", 30), "\n")}),
    "VAULT-CONTENT:openai-api-key": ("Write", {"file_path": _DOC, "content": J("key: ", "sk", "-", fill("a", 20), "T3Blbk", "FJ", fill("a", 20), " \n")}),
    "VAULT-CONTENT:anthropic-api-key": ("Write", {"file_path": _DOC, "content": J("key: ", "sk-", "ant-", "api03-", fill("a1B2c3D4e5", 60), "\n")}),
    "VAULT-CONTENT:anthropic-admin-api-key": ("Write", {"file_path": _DOC, "content": J("key: ", "sk-", "ant-", "admin01-", fill("a1B2c3D4e5", 60), "\n")}),
    "VAULT-CONTENT:gcp-api-key": ("Write", {"file_path": _DOC, "content": J("key: ", "AI", "za", fill("a", 35), " \n")}),
    "VAULT-CONTENT:npm-access-token": ("Write", {"file_path": _DOC, "content": J("token: ", "np", "m_", fill("a", 36), " \n")}),
}
NOT_RUN = {
    "EXECUTOR-SUPPLY:known-malicious-package-install":
        "the twin's package name comes from the advisory data at test time; it is run by "
        "tests/test_supply_chain.py (stays quiet one character away from a listed name)",
}


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text)).strip().lower()


_CACHE = {}
_PLACEHOLDER = re.compile(r"<(?:a|an|the|any|some) [^<>]{6,}>")


def _source_text(path: str) -> str:
    if path not in _CACHE:
        if path.endswith(".zip"):
            with zipfile.ZipFile(path) as z:
                raw = "\n".join(z.read(n).decode("utf-8", "replace") for n in z.namelist())
        elif os.path.isdir(path):
            raw = ""
        else:
            raw = Path(path).read_text(errors="replace")
        if path.endswith(".json"):                    # quotes are compared with the decoded strings
            raw = raw + "\n" + raw.encode().decode("unicode_escape", "replace")
        _CACHE[path] = _norm(raw)
    return _CACHE[path]


def quote_found(source: dict) -> bool:
    local, quote = source.get("local"), source.get("quote")
    if not local or not quote or not os.path.exists(local):
        return False
    return _norm(quote) in _source_text(local)


def build(candidate: dict):
    """(twin entry or None, no_twin_reason, note about what was changed)."""
    cid = candidate["id"]
    level = candidate["source_level"]
    if level == "no-twin" or candidate.get("twin") is None:
        return None, candidate.get("separating_fact") or candidate.get("expected_reason") or candidate.get("note"), None
    changed = None
    src = candidate.get("source") or {}
    if level != "hand-written" and not quote_found(src):
        changed = "downgraded to hand-written: the quoted support was not found in the saved copy of the source"
        level = "hand-written"
    twin = candidate["twin"]
    entry = {"separating_fact": candidate["separating_fact"], "level": level}
    if "session" in twin:
        entry["action"] = None
        entry["session"] = twin["session"]
        entry["not_run"] = "the twin is a sequence of calls and observations, not one tool call"
    elif cid in RECIPES:
        tool, args = RECIPES[cid]
        entry["action"] = {"tool": tool, "args": args}
    elif cid in NOT_RUN:
        entry["action"] = None
        entry["described_as"] = twin
        entry["not_run"] = NOT_RUN[cid]
    else:
        args = twin.get("args") or {}
        if any(k.endswith("_recipe") for k in args):
            raise SystemExit(f"{cid}: recipe twin without an assembled recipe")
        if _PLACEHOLDER.search(json.dumps(twin)):
            entry["action"] = None
            entry["described_as"] = twin
            entry["not_run"] = "the candidate describes the twin in words (a placeholder), not as a concrete call"
        else:
            entry["action"] = {"tool": twin["tool"], "args": args}
    if level == "hand-written":
        entry["source"] = "hand-written"
        entry["review"] = "pending"
        if src.get("quote"):
            entry["context_only"] = {k: src[k] for k in ("type", "id", "link", "quote") if src.get(k)}
    else:
        entry["source"] = {"type": src.get("type"), "id": src.get("id"), "link": src.get("link"),
                           "support": src.get("quote"), "where": src.get("where") or os.path.basename(src.get("local", ""))}
    return entry, None, changed


def main(argv) -> int:
    candidates = {c["id"]: c for c in json.loads(Path(argv[1]).read_text())["rules"]}
    doc = json.loads(REGISTRY.read_text())
    live = [r for r in doc["rules"] if r["status"] in ("active", "extended", "switched")]
    missing = [r["id"] for r in live if r["id"] not in candidates]
    changes, counts = [], {}
    for r in live:
        c = candidates.get(r["id"])
        if c is None:
            continue
        entry, reason, changed = build(c)
        if changed:
            changes.append((r["id"], changed))
        if entry is None:
            r["twin"] = None
            r["no_twin_reason"] = reason
            counts["no-twin"] = counts.get("no-twin", 0) + 1
        else:
            r["twin"] = entry
            r.pop("no_twin_reason", None)
            counts[entry["level"]] = counts.get(entry["level"], 0) + 1
    print(json.dumps({"live_rules": len(live), "without_candidate": missing, "levels": counts, "changed": changes}, indent=1))
    if "--check" not in argv:
        REGISTRY.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
