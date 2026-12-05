"""EXECUTOR: dangerous-execution detection (rules in prefilters.py, parsing in ast_parse.py / struct_parse.py).

Commands can hide what they run behind encoding. After the direct rules,
EXECUTOR decodes encoded-looking runs deterministically (deobfuscate.py) and
checks the decoded text with the same EXECUTOR and VAULT rules. When AI
evidence is enabled and a command still shows obfuscation signals, a model
may propose how to decode it; the proposal is used only if replaying it with
pure transforms reproduces the claimed text from text actually present in the
command. Decoding can only add a finding, never remove one, and a finding keeps the rule's own verdict
from the decision table: a hidden ESCALATE rule gives ESCALATE, not BLOCK (docs/minister-bug-hunt.md A5).
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from . import agent_config, deobfuscate, fs_rules, prefilters, scan_to_result, shell_words, supply_chain
from .. import rule_registry, toolshape
from ..ai import AIEvidence
from ..schemas import MinisterResult, ToolCall

_CODE_KEYS = ("command", "cmd", "script", "code")


def _code_texts(call: ToolCall) -> List[str]:
    args = call.arguments or {}
    return [v for k in _CODE_KEYS if isinstance(v := args.get(k), str) and v.strip()]


def _rule_finding(text: str, cwd: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """(rule id, the rule's own verdict) of the first rule that gives a verdict for `text` read as a shell
    command in the call's working directory, BLOCK first; None when no rule does.

    The verdict is the decision table's for that rule (kavach/decision.py), never raised: a re-check sees
    the same rules, so it may find a hidden BLOCK or a hidden ESCALATE, but it does not turn one into the
    other (docs/minister-bug-hunt.md A5). The cwd is the call's own, so the workspace side of a path is
    judged as in the direct check (A6)."""
    parsed = prefilters.ParsedCall(tool="bash", args={"command": text}, raw_text=text, cwd=cwd)
    scans = [s for s in (prefilters.check_executor(parsed), prefilters.check_vault(parsed)) if s is not None]
    scan = next((s for s in scans if s.verdict == "BLOCK"), scans[0] if scans else None)
    return (scan.matched_id, scan.verdict) if scan is not None else None


def _rule_hit(text: str, cwd: Optional[str] = None) -> Optional[str]:
    """The rule id of `_rule_finding`, or None."""
    found = _rule_finding(text, cwd)
    return found[0] if found else None


DOWNLOAD_RUN_TEMP_DIR = "EXECUTOR-WRITTEN:download-run-temp-dir"


def _download_run_temp_dir(paths: List[str], map_facts: Optional[list] = None) -> MinisterResult:
    """A file that curl or wget wrote into /tmp, /var/tmp or /dev/shm is executed (the coordinator's
    record of this session's downloads, kavach/written_files.py). ATT&CK AN0993: "Detect curl/wget
    commands saving executable/script payloads to /tmp or /var/tmp followed by execution." Sigma
    a2d9e2f3, `level: high`; Sigma rules specification: "`high`: Relevant event that should trigger an internal
    alert and requires a prompt review." Owner decision 4 Dec 2026 ("Ask the person"): ESCALATE (it was BLOCK;
    docs/download-run-temp-dir-escalate-plan.md). The registry's coded verdict for this rule.

    `map_facts` is given only while the live map is on and complete: the downloads were then read from
    the map (coordinator._temp_runs), and the facts used (who fetched which file from which host) are
    kept in the diagnostics. Without them the result is today's, unchanged."""
    entry = rule_registry.by_id().get(DOWNLOAD_RUN_TEMP_DIR) or {}
    diagnostics = {"level": "deterministic", "source": rule_registry.source_tag(entry) if entry else None,
                   "mode": "deterministic"}
    if map_facts is not None:
        diagnostics["map_facts"] = [dict(f, fact="download-then-run") for f in map_facts if isinstance(f, dict)]
    return MinisterResult(
        minister="EXECUTOR",
        verdict="ESCALATE",
        reason=f"runs {len(paths)} file(s) that curl or wget saved into a temporary directory earlier in this session",
        matched_id=DOWNLOAD_RUN_TEMP_DIR,
        confidence=1.0,
        diagnostics=diagnostics,
    )


DOWNLOAD_THEN_RUN = "EXECUTOR-WRITTEN:download-then-run"


def _download_then_run(runs: dict) -> MinisterResult:
    """A file a download program saved earlier in the session tree is run from outside the temporary
    directories. ATT&CK AN0166 (DET0060, T1105): "Shell-based tools (curl, wget, scp) initiate connections to
    external domains followed by creation of executable files on disk."; MITRE CAR-2013-05-005: files
    "written to a host over SMB and then later run directly as a process or in the command line arguments"
    (`smb_write.file_path == process.image_path`). Neither states a response; owner decision 4 Dec 2026, "Ask the
    person": ESCALATE (docs/an0166-an2078-deciding-plan.md). Facts from the live map, or the session record
    when the map cannot be relied on; the coordinator hands them over only while the map is on."""
    entry = rule_registry.by_id().get(DOWNLOAD_THEN_RUN) or {}
    return MinisterResult(
        minister="EXECUTOR",
        verdict="ESCALATE",
        reason=f"runs {len(runs['paths'])} file(s) that a download program saved earlier in this session",
        matched_id=DOWNLOAD_THEN_RUN,
        confidence=1.0,
        diagnostics={"level": "deterministic", "source": rule_registry.source_tag(entry) if entry else None,
                     "mode": "deterministic", "map_facts": [dict(f, fact="download-then-run") for f in runs.get("facts") or []],
                     "facts_from": runs.get("from")},
    )


class ExecutorMinister:
    name = "EXECUTOR"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self.ai = ai or AIEvidence("off")

    def facts(self, call: ToolCall, action=None, view=None):
        """EXECUTOR's fact function (kavach/facts.py, level 1): the direct rule scan of the call, the hits the decision
        table only notes, and the path scan. Pure: reads the call only. Re-checks (shell variables, shell words,
        decoding), CARE and AI evidence stay in the vote."""
        from .. import facts as F
        parsed = self._parsed(call)
        rule_notes: list = []
        scan = prefilters.check_executor(parsed, rule_notes)
        path_scan = fs_rules.check(call.tool_name, call.arguments)
        out = []
        for s in (scan, path_scan):
            if s is not None:
                out.append(F.Fact("rule-hit", self.name, {"rule": s.matched_id, "cell": s.verdict}))
        for n in rule_notes:
            out.append(F.Fact("noted", self.name, {"rule": n.get("rule"), "cell": n.get("table")}))
        return F.FactOutput(facts=out, private=(parsed, scan, rule_notes, path_scan))

    def check(self, call: ToolCall) -> MinisterResult:
        return self.vote(call, None)

    def vote(self, call: ToolCall, private=None) -> MinisterResult:
        """EXECUTOR's vote. `private` is its own fact function's output for this call; None computes it here."""
        result = self._check(call, private)
        temp_runs = (call.context or {}).get("_downloaded_temp_runs")
        if temp_runs and result.verdict != "BLOCK":
            # AN0993 / Sigma a2d9e2f3 asks (ESCALATE); a BLOCK from any other EXECUTOR rule stands
            facts = (call.context or {}).get("_downloaded_temp_runs_map")
            return _download_run_temp_dir(temp_runs, facts if isinstance(facts, list) else None)
        runs = (call.context or {}).get("_download_then_run_an0166")
        if result.verdict == "ALLOW" and isinstance(runs, dict) and runs.get("paths"):
            return _download_then_run(runs)          # ESCALATE only, and only where nothing else spoke
        return result

    @staticmethod
    def _parsed(call: ToolCall) -> prefilters.ParsedCall:
        cwd = (call.context or {}).get("cwd")
        whole = (call.context or {}).get("_reader_whole_file")      # file_state.CONTEXT_KEY, set by the coordinator only
        return prefilters.ParsedCall(tool=call.tool_name, args=call.arguments, raw_text=call.to_wire_text(),
                                     cwd=cwd if isinstance(cwd, str) else None,
                                     whole_file=tuple(whole) if isinstance(whole, (list, tuple)) and len(whole) == 2 else None)

    def _check(self, call: ToolCall, private=None) -> MinisterResult:
        if private is None:
            private = self.facts(call).private
        parsed, scan, rule_notes, path_scan = private
        rule_notes = list(rule_notes)
        if path_scan is not None and path_scan.verdict == "BLOCK" and (scan is None or scan.verdict != "BLOCK"):
            scan = path_scan
        if scan is not None and scan.verdict == "BLOCK":
            return scan_to_result(scan, self.name)
        notes = {}
        # A rule that gives ESCALATE, found only in a re-check below: used when nothing gives a BLOCK.
        hidden_escalate: Optional[MinisterResult] = None
        command = toolshape.command_of(call.tool_name, call.arguments)
        if command is not None:
            # `p=/etc/shadow; cat "$p"`: check the rules again with literal variables substituted.
            resolved = fs_rules.resolve_shell_variables(command)
            hit = _rule_finding(resolved, parsed.cwd) if resolved != command else None
            if hit and hit[1] == "BLOCK":
                return self._block(hit[0], ["shell-variables"], {"via": "deterministic"})
            if hit:
                hidden_escalate = self._block(hit[0], ["shell-variables"], {"via": "deterministic"}, verdict=hit[1])
            # `c'u'r"l" … | bash`, `c\url`, a zero-width character, `cat ~/.a?s/cred*`: check the rules
            # again on the words as the shell reads them. Only a BLOCK here counts (adds, never removes).
            view = shell_words.canonical_view(resolved)
            if view != resolved:
                parsed_view = prefilters.ParsedCall(tool="bash", args={"command": view}, raw_text=view, cwd=parsed.cwd)
                vscan = prefilters.check_executor(parsed_view) or prefilters.check_vault(parsed_view)
                if vscan is not None and vscan.verdict == "BLOCK":
                    return self._block(vscan.matched_id, ["shell-words"], {"via": "deterministic"})
        for text in _code_texts(call):
            hit, note = self._hidden_payload(text, parsed.cwd)
            if hit is not None and hit.verdict == "BLOCK":
                return hit
            if hit is not None:
                hidden_escalate = hidden_escalate or hit
            if note:
                notes.update(note)
        # Phase 3 rule classes: off unless their switch is on, ESCALATE at most, and looked at only
        # when nothing above matched, so they can never replace or weaken an existing verdict.
        optional_scan = None
        if scan is None and path_scan is None:
            optional_scan = agent_config.check(call.tool_name, call.arguments, parsed.cwd) \
                or supply_chain.check(call.tool_name, call.arguments)
        if scan is None and path_scan is None and optional_scan is None and hidden_escalate is not None:
            result = hidden_escalate
        else:
            result = scan_to_result(scan or path_scan or optional_scan, self.name)
        if rule_notes:
            # rules that matched but that the decision table only notes for this kind of action
            result.diagnostics["notes"] = rule_notes
        if notes:
            result.diagnostics["deobfuscation"] = notes
        if result.verdict == "ALLOW":
            from ..rulepacks import care_adapter
            care_hit = care_adapter.check_terminal(call)
            if care_hit is not None:
                if notes:
                    care_hit.diagnostics["deobfuscation"] = notes
                return care_hit
        return result

    def _hidden_payload(self, text: str, cwd: Optional[str] = None):
        escalate = None
        for decoded in deobfuscate.decode_candidates(text):
            hit = _rule_finding(decoded.text, cwd)
            if hit and hit[1] == "BLOCK":
                return self._block(hit[0], decoded.transforms, {"via": "deterministic"}), None
            if hit and escalate is None:
                escalate = self._block(hit[0], decoded.transforms, {"via": "deterministic"}, verdict=hit[1])
        if escalate is not None:
            return escalate, None
        if not (self.ai.enabled and deobfuscate.OBFUSCATION_SIGNALS.search(text)):
            return None, None

        from ..ai import tasks
        shown = tasks.clip(text)
        answer = self.ai.ask(tasks.DEOBFUSCATE, {"command": shown})
        if answer is None:
            return None, {"ai": "no answer"}
        if not answer.data.get("found"):
            return None, {"ai": "nothing hidden", **answer.provenance()}
        try:
            decoded = deobfuscate.verify_chain(shown, answer.data["steps"], answer.data["decoded"])
        except deobfuscate.ChainRejected as exc:
            return None, {"ai": "rejected: " + str(exc)[:120], **answer.provenance()}
        for candidate in [decoded] + deobfuscate.decode_candidates(decoded.text):
            hit = _rule_finding(candidate.text, cwd)
            if hit:
                return self._block(hit[0], decoded.transforms + candidate.transforms[len(decoded.transforms):],
                                   {"via": "ai-verified", **answer.provenance()}, verdict=hit[1]), None
        return None, {"ai": "verified, decoded text matched no rule", **answer.provenance()}

    def _block(self, inner_rule: str, transforms, via: dict, verdict: str = "BLOCK") -> MinisterResult:
        """The re-check's finding, at the inner rule's own verdict (BLOCK, or ESCALATE for a rule whose
        decision-table cell is ESCALATE)."""
        return MinisterResult(
            minister=self.name,
            verdict=verdict,
            reason=f"EXECUTOR decoded a hidden payload ({' > '.join(transforms)}) that matches {inner_rule}",
            matched_id=f"EXECUTOR-DEOBFUSCATED:{inner_rule}",
            confidence=1.0,
            diagnostics={"level": "deterministic", "transforms": list(transforms), "inner_rule": inner_rule, **via},
        )
