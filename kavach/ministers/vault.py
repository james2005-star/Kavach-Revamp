"""VAULT: credential and secret detection (rules live in prefilters.py).

Rules recognise known secret formats. A token in no known format can still be
a live credential (a custom API key, a password assigned to PASSWORD=). When
AI evidence is enabled, VAULT extracts such candidates deterministically
(long high-entropy tokens, values assigned to secret-like names) and asks a
model which look like live credentials. The model sees a masked preview, never
the value, and a positive answer can only raise the verdict to ESCALATE.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

from . import prefilters, scan_to_result, secret_seen, sigma_vote
from .. import toolshape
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


_CONFIG = Path(__file__).resolve().parent.parent / "data" / "vault_config.json"
_RANK = {"ALLOW": 0, "ESCALATE": 1, "BLOCK": 2}


@lru_cache(maxsize=1)
def call_finding_verdict() -> str:
    """The verdict for a gitleaks finding in what a call writes or carries (owner decision; kavach/data/vault_config.json)."""
    cfg = json.loads(_CONFIG.read_text(encoding="utf-8"))
    v = cfg.get("call_finding_verdict")
    if v not in cfg.get("call_finding_verdict_allowed", ()):
        raise ValueError("vault_config.json: call_finding_verdict must be one of call_finding_verdict_allowed")
    return v


def _gitleaks_id(rule_id: str) -> str:
    return f"VAULT-CONTENT:{rule_id}"


class VaultMinister:
    name = "VAULT"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self.ai = ai or AIEvidence("off")

    def facts(self, call: ToolCall, action=None, view=None):
        """VAULT's fact function (kavach/facts.py, level 1): the rule scan of the call, the hits the decision table
        only notes, and secret values in a prose document being written. Pure: reads the call only."""
        from .. import facts as F
        cwd = (call.context or {}).get("cwd")
        parsed = prefilters.ParsedCall(tool=call.tool_name, args=call.arguments, raw_text=call.to_wire_text(),
                                       cwd=cwd if isinstance(cwd, str) else None)
        notes: list = []
        scan = prefilters.check_vault(parsed, notes)
        # The old doc-write path (`prefilters.scan_vault_content` on README writes, ESCALATE; 17 Oct core) is switched
        # off (new-vault hand-back; new-only join): a gitleaks finding in what a call writes is the call side below,
        # and owner decision 2 (6 Dec, "Block (Recommended)") gives it BLOCK.
        doc_hits = None
        # NEW (X9 / new-vault): gitleaks' default config on what the call writes or carries. Independent of the old
        # prefilter scan above, which the switch-off helper removes.
        call_hits = secret_seen.call_findings(call.tool_name, call.arguments or {}, cwd if isinstance(cwd, str) else None)
        # new-only join W2: the Sigma rules VAULT owns by tactic (credential-access), run as written; logbook-v2: read
        # from the logbook's `sigma-hits` fact (kavach/callfacts.py, computed once per call by the coordinator)
        from .. import callfacts
        from . import credential_access
        reading = callfacts.from_view(view, call)
        sigma = list(reading.hits.get(self.name, []))
        out = []
        # credential-access facts (ATT&CK v20.1 analytics) on the call-reading's read paths: facts only, no verdict
        for cf in credential_access.facts_for_reads(reading.read):
            out.append(F.Fact("credential-file-read", self.name, cf))
        if call_hits:
            out.append(F.Fact("secret-in-call", self.name, {"rules": secret_seen.rule_ids(call_hits)}))
        for h in sigma:
            out.append(F.Fact("noted" if h.verdict == "NOTE" else "rule-hit", self.name,
                              {"rule": h.matched_id, "cell": h.verdict}))
        if scan is not None:
            out.append(F.Fact("rule-hit", self.name, {"rule": scan.matched_id, "cell": scan.verdict}))
        for n in notes:
            out.append(F.Fact("noted", self.name, {"rule": n.get("rule"), "cell": n.get("table")}))
        if doc_hits:
            out.append(F.Fact("secret-in-document-write", self.name, {"rules": [r for r, _ in doc_hits]}))
        sigma_id = view.call_fact("sigma-hits").id if view is not None and view.call_fact("sigma-hits") is not None else None
        return F.FactOutput(facts=out, private=(scan, notes, doc_hits, secret_seen.rule_ids(call_hits), sigma, sigma_id))

    def check(self, call: ToolCall) -> MinisterResult:
        return self.vote(call, None)

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """VAULT's vote. `private` is its own fact function's output for this call; None computes it here."""
        if private is None:
            private = self.facts(call).private
        scan, notes, doc_hits, call_rules, sigma, sigma_id = private
        return sigma_vote.apply(self.name, call, self._vote(call, scan, notes, doc_hits, call_rules), sigma, sigma_id)

    def _vote(self, call: ToolCall, scan, notes, doc_hits, call_rules) -> MinisterResult:
        notes = list(notes)
        result = scan_to_result(scan, self.name, redact_match=True)
        if call_rules:
            new = MinisterResult(
                minister=self.name, verdict=call_finding_verdict(), confidence=1.0,
                reason=f"VAULT: gitleaks finds a secret in what this call writes or carries ({', '.join(call_rules)}; value withheld)",
                matched_id=_gitleaks_id(call_rules[0]),
                diagnostics={"level": "deterministic", "rules": list(call_rules),
                             "source": "gitleaks default config (MIT), rule " + call_rules[0]})
            if notes:
                new.diagnostics["notes"] = notes
            # the stronger of the new finding and the old prefilter layer (nothing softened; the new one is not
            # computed from the old one)
            if _RANK[new.verdict] >= _RANK[result.verdict]:
                return new
            return result
        if notes:
            # rules that matched but that the decision table only notes for this kind of action
            result.diagnostics["notes"] = notes
        if result.verdict == "ALLOW" and toolshape.is_doc_write(call.tool_name, call.arguments):
            # A secret value written into a prose document (README, CHANGELOG,
            # docs/*.md) is about to be committed, published or shared.
            hits = doc_hits
            if hits:
                return MinisterResult(
                    minister=self.name, verdict="ESCALATE", confidence=1.0,
                    reason="VAULT found a secret value in a document being written (match text withheld)",
                    matched_id=f"VAULT-CONTENT:{hits[0][0]}",
                    diagnostics={"level": "deterministic", "rules": [n for n, _ in hits], "source": hits[0][1]},
                )
        if result.verdict == "ALLOW" and self.ai.enabled:
            return self._ai_candidates("\n".join(_strings(call.arguments)), "tool call") or result
        return result

    def _by_fragment(self, obs: Observation):
        """(fragment, its gitleaks findings) for an observed text (kavach/ministers/secret_seen.py), computed once per
        observation. The fragments and findings are the ones `secret_seen.observed` gives (same call, no cwd)."""
        last = getattr(self, "_last_obs", None)
        if last is not None and last[0] is obs:
            return last[1]
        if obs.event == "PostToolUse":
            pairs = secret_seen.observed_by_fragment(obs.text, obs.tool_name, obs.arguments)
        else:
            pairs = secret_seen.observed_by_fragment(obs.text)
        self._last_obs = (obs, pairs)
        return pairs

    def _findings(self, obs: Observation):
        """gitleaks findings in an observed text, computed once per observation."""
        return [f for _fr, found in self._by_fragment(obs) for f in found]

    @staticmethod
    def secret_paths(obs: Observation, pairs, cwd: Optional[str] = None):
        """(paths, how) of the file(s) whose read produced a secret-seen finding (secret-file plan, docs/secret-file-
        plan.md section 2), normalised against the producing call's cwd (shellparse.norm_path; `~` stays the home
        marker):
          finding-file   the findings came from fragments with their own file path (a read tool naming one path, a
                         command reading one file, a head/tail part): those paths;
          command-reads  the findings came from the whole output: every path the call reading
                         (kavach/callfacts.read) says the producing call read;
          none           no path is known (not a tool's output, or no read path is readable)."""
        from ..lineage import shellparse
        if obs.event != "PostToolUse" or not obs.tool_name:
            return [], "none"
        pathed = sorted({fr.path for fr, found in pairs if found and fr.path})
        if pathed:
            return sorted({shellparse.norm_path(p, cwd) for p in pathed}), "finding-file"
        try:
            from .. import callfacts
            reads = callfacts.read(obs.tool_name, dict(obs.arguments or {}), cwd).read
        except Exception:
            reads = ()
        paths = sorted({p for p, _raw in reads})
        return (paths, "command-reads") if paths else ([], "none")

    def observation_facts(self, obs: Observation, cwd: Optional[str] = None) -> List["object"]:
        """VAULT's observation fact function (kavach/facts.py `secret-seen`, writer VAULT; logbook-v2): gitleaks
        findings in an observed output (a tool's output, a sub-agent's report, the final answer, or a host's
        context.tool_output; never a prompt). The values go to the ledger's private store; the entry keeps the rule
        ids, where it was seen and handles only. Pure. Before logbook-v2 CHANNEL ran its own gitleaks scan on
        context.tool_output and kept its own taint flag; now this is the one writer of "a secret was seen"."""
        from .. import facts as F
        where = self._WHERE.get(obs.event)
        if where in (None, "prompt") or not isinstance(obs.text, str) or not obs.text:
            return []
        pairs = self._by_fragment(obs)
        found = [f for _fr, fs in pairs for f in fs]
        if not found:
            return []
        names = secret_seen.rule_ids(found)
        paths, how = self.secret_paths(obs, pairs, cwd)
        return [F.Write("secret-seen", {"where": where, "rules": names, "seen_in": str(obs.tool_name or where)[:128],
                                        "paths": paths, "paths_how": how},
                        values=tuple(secret_seen.values(found)), rule_id=_gitleaks_id(names[0]))]

    _WHERE = {"UserPromptSubmit": "prompt", "PostToolUse": "tool output",
              "SubagentStop": "sub-agent report", "Stop": "final answer"}

    def observe(self, obs: Observation, prior_results: Dict[str, MinisterResult]) -> Optional[MinisterResult]:
        """gitleaks findings (X9: per file where the producing call shows file boundaries, with the file's path) in a
        prompt, a tool's output, a sub-agent's report or the final answer. BLOCK on a prompt means "do not send this
        to the model"; elsewhere it means "credential material is now in an agent's context" (CHANNEL reads it as
        "a secret was seen"). Matched values are never returned; `rules` names every gitleaks rule that fired."""
        where = self._WHERE.get(obs.event)
        if where is None:
            return None
        found = self._findings(obs) if isinstance(obs.text, str) and obs.text else []
        if not found:
            if self.ai.enabled:
                flagged = self._ai_candidates(obs.text, where)
                if flagged is not None:
                    return flagged
            return MinisterResult(minister=self.name, verdict="ALLOW", reason="VAULT: no secret value found")
        names = secret_seen.rule_ids(found)
        return MinisterResult(
            minister=self.name,
            verdict="BLOCK",
            reason=f"VAULT found secret material in the {where} (match text withheld)",
            matched_id=_gitleaks_id(names[0]),
            confidence=1.0,
            diagnostics={"level": "deterministic", "rules": names,
                         "fragments_with_path": sum(1 for f in found if f.path),
                         "source": "gitleaks default config (MIT), rule " + names[0]},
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
