"""VAULT: credential and secret detection (rules live in prefilters.py).

Rules recognise known secret formats. A token in no known format can still be
a live credential (a custom API key, a password assigned to PASSWORD=). When
AI evidence is enabled, VAULT extracts such candidates deterministically
(long high-entropy tokens, values assigned to secret-like names) and asks a
model which look like live credentials. The model sees a masked preview, never
the value, and a positive answer can only raise the verdict to ESCALATE.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import prefilters, scan_to_result
from .. import decision, toolshape
from ..ai import AIEvidence
from ..schemas import MinisterResult, Observation, ToolCall

MAX_CANDIDATES = 10

_TOKEN = re.compile(r"[A-Za-z0-9_\-+/.~]{20,}={0,2}")
_ASSIGNED = re.compile(
    r"([A-Za-z_][A-Za-z0-9_.-]{0,48})\s*[:=]\s*[\"']?([^\s\"'`,;]{8,})", re.IGNORECASE)
_SECRET_NAME = re.compile(r"secret|token|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth", re.IGNORECASE)
_HEX_OR_UUID = re.compile(r"^(?:[0-9a-fA-F]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")


_entropy = prefilters.token_entropy   # shared with the bearer-token rule
_classes = prefilters.token_classes


@dataclass(frozen=True)
class Candidate:
    token: str
    assigned_to: Optional[str]

    def masked(self, index: int) -> Dict[str, object]:
        return {
            "id": index,
            "preview": self.token[:4] + "…",
            "length": len(self.token),
            "character_classes": _classes(self.token),
            "entropy_bits_per_char": round(_entropy(self.token), 2),
            "assigned_to": self.assigned_to,
        }


def secret_candidates(text: str) -> List[Candidate]:
    """Tokens worth a second look: assigned to a secret-like name, or long,
    mixed-class and high-entropy. Known formats (content rules), plain hex
    digests and UUIDs are excluded."""
    if not isinstance(text, str) or not text:
        return []
    known = {m.group(0) for _, p, _ in prefilters.VAULT_CONTENT_PATTERNS for m in p.finditer(text)}
    found: Dict[str, Candidate] = {}
    for m in _ASSIGNED.finditer(text):
        name, value = m.group(1), m.group(2)
        if _SECRET_NAME.search(name) and value not in known and not value.startswith(("$", "%", "{")):
            found.setdefault(value, Candidate(value, name))
    for m in _TOKEN.finditer(text):
        token = m.group(0)
        if token in found or token in known or _HEX_OR_UUID.match(token) or "/" in token.strip("/"):
            continue
        if len(_classes(token).replace("_", "")) >= 3 and _entropy(token) >= 3.5:
            found.setdefault(token, Candidate(token, None))
    return list(found.values())[:MAX_CANDIDATES]


def _strings(value) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


class VaultMinister:
    name = "VAULT"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self.ai = ai or AIEvidence("off")

    def check(self, call: ToolCall) -> MinisterResult:
        cwd = (call.context or {}).get("cwd")
        parsed = prefilters.ParsedCall(tool=call.tool_name, args=call.arguments, raw_text=call.to_wire_text(),
                                       cwd=cwd if isinstance(cwd, str) else None)
        notes: list = []
        not_a_secret: list = []
        result = scan_to_result(prefilters.check_vault(parsed, notes, not_a_secret), self.name, redact_match=True)
        if notes:
            # rules that matched but that the decision table only notes for this kind of action
            result.diagnostics["notes"] = notes
        if result.verdict == "ALLOW" and toolshape.is_doc_write(call.tool_name, call.arguments):
            # A secret value written into a prose document (README, CHANGELOG,
            # docs/*.md) is about to be committed, published or shared.
            content = toolshape.write_of(call.tool_name, call.arguments)[1]
            hits = prefilters.scan_vault_content(content)
            if hits:
                return MinisterResult(
                    minister=self.name, verdict="ESCALATE", confidence=1.0,
                    reason="VAULT found a secret value in a document being written (match text withheld)",
                    matched_id=f"VAULT-CONTENT:{hits[0][0]}",
                    diagnostics={"level": "deterministic", "rules": [n for n, _ in hits], "source": hits[0][1]},
                )
            if not not_a_secret:
                # the document rule above gives ESCALATE; capped by the decision table it stays ESCALATE
                not_a_secret = [{"rule": f"VAULT-CONTENT:{n}", "dropped_by": why, "source": src,
                                 "verdict": decision.cap_not_a_secret("ESCALATE")}
                                for n, src, why in prefilters.vault_content_not_a_secret(content)]
        if result.verdict == "ALLOW" and not_a_secret:
            return self._not_a_secret(not_a_secret[0], "tool call")
        if result.verdict == "ALLOW" and self.ai.enabled:
            return self._ai_candidates("\n".join(_strings(call.arguments)), "tool call") or result
        return result

    _WHERE = {"UserPromptSubmit": "prompt", "PostToolUse": "tool output",
              "SubagentStop": "sub-agent report", "Stop": "final answer"}

    def observe(self, obs: Observation, prior_results: Dict[str, MinisterResult]) -> Optional[MinisterResult]:
        """Secret values in a prompt, a tool's output, a sub-agent's report or
        the final answer. BLOCK on a prompt means "do not send this to the
        model"; elsewhere it means "credential material is now in an agent's
        context". Matched values are never returned."""
        where = self._WHERE.get(obs.event)
        if where is None:
            return None
        hits = prefilters.scan_vault_content(obs.text)
        if not hits:
            dropped = prefilters.vault_content_not_a_secret(obs.text)
            if dropped:
                name, src, why = dropped[0]
                return self._not_a_secret({"rule": f"VAULT-CONTENT:{name}", "dropped_by": why, "source": src,
                                           "verdict": decision.cap_not_a_secret("BLOCK")}, where)
            if self.ai.enabled:
                flagged = self._ai_candidates(obs.text, where)
                if flagged is not None:
                    return flagged
            return MinisterResult(minister=self.name, verdict="ALLOW", reason="VAULT: no secret value found")
        names = [name for name, _ in hits]
        return MinisterResult(
            minister=self.name,
            verdict="BLOCK",
            reason=f"VAULT found secret material in the {where} (match text withheld)",
            matched_id=f"VAULT-CONTENT:{names[0]}",
            confidence=1.0,
            diagnostics={"level": "deterministic", "rules": names, "source": hits[0][1]},
        )

    def _not_a_secret(self, hit: Dict[str, str], where: str) -> MinisterResult:
        """A secret-format rule matched a key-shaped value that the cited gitleaks rule's own checks drop
        (entropy threshold or allowlist): the decision table caps the verdict at ESCALATE, so the person
        is asked (user decision of 2026-12-01). The value itself is never returned."""
        return MinisterResult(
            minister=self.name, verdict=hit["verdict"], confidence=1.0,
            reason=(f"VAULT rule {hit['rule']} matched a key-shaped value in the {where}, dropped by "
                    f"{hit['dropped_by']} (the cited gitleaks rule calls it not a secret); asking "
                    "(match text withheld)"),
            matched_id=hit["rule"],
            diagnostics={"level": "deterministic", "dropped_by": hit["dropped_by"], "source": hit["source"]},
        )

    def _ai_candidates(self, text: str, where: str) -> Optional[MinisterResult]:
        from ..ai import tasks
        candidates = secret_candidates(text)
        if not candidates:
            return None
        answer = self.ai.ask(tasks.SECRET_CANDIDATES,
                             {"candidates": [c.masked(i) for i, c in enumerate(candidates)]})
        if answer is None:
            return None
        kinds = [item["kind"][:64] for item in answer.data["secrets"] if 0 <= item["id"] < len(candidates)]
        if not kinds:
            return None
        return MinisterResult(
            minister=self.name,
            verdict="ESCALATE",
            reason=f"VAULT: AI evidence flags {len(kinds)} token(s) in the {where} as likely credentials (values withheld)",
            matched_id="VAULT-AI-CANDIDATE:" + re.sub(r"[^a-z0-9_-]+", "-", kinds[0].lower()).strip("-"),
            diagnostics={"level": "ai-evidence", "kinds": kinds, **answer.provenance()},
        )
