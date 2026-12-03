"""EXECUTOR: dangerous-execution detection (rules in prefilters.py, parsing in ast_parse.py / struct_parse.py).

Commands can hide what they run behind encoding. After the direct rules,
EXECUTOR decodes encoded-looking runs deterministically (deobfuscate.py) and
checks the decoded text with the same EXECUTOR and VAULT rules. When AI
evidence is enabled and a command still shows obfuscation signals, a model
may propose how to decode it; the proposal is used only if replaying it with
pure transforms reproduces the claimed text from text actually present in the
command. Decoding can only add a BLOCK, never remove one.
"""

from __future__ import annotations

from typing import List, Optional

from . import agent_config, deobfuscate, fs_rules, prefilters, scan_to_result, shell_words, supply_chain
from .. import rule_registry, toolshape
from ..ai import AIEvidence
from ..schemas import MinisterResult, ToolCall

_CODE_KEYS = ("command", "cmd", "script", "code")


def _code_texts(call: ToolCall) -> List[str]:
    args = call.arguments or {}
    return [v for k in _CODE_KEYS if isinstance(v := args.get(k), str) and v.strip()]


def _rule_hit(text: str) -> Optional[str]:
    parsed = prefilters.ParsedCall(tool="bash", args={"command": text}, raw_text=text)
    scan = prefilters.check_executor(parsed) or prefilters.check_vault(parsed)
    return scan.matched_id if scan is not None else None


DOWNLOAD_RUN_TEMP_DIR = "EXECUTOR-WRITTEN:download-run-temp-dir"


def _download_run_temp_dir(paths: List[str], map_facts: Optional[list] = None) -> MinisterResult:
    """A file that curl or wget wrote into /tmp, /var/tmp or /dev/shm is executed (the coordinator's
    record of this session's downloads, kavach/written_files.py). ATT&CK AN0993: "Detect curl/wget
    commands saving executable/script payloads to /tmp or /var/tmp followed by execution." Sigma
    a2d9e2f3, level high. The verdict is the registry's coded BLOCK for this rule.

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
        verdict="BLOCK",
        reason=f"runs {len(paths)} file(s) that curl or wget saved into a temporary directory earlier in this session",
        matched_id=DOWNLOAD_RUN_TEMP_DIR,
        confidence=1.0,
        diagnostics=diagnostics,
    )


class ExecutorMinister:
    name = "EXECUTOR"

    def __init__(self, ai: Optional[AIEvidence] = None) -> None:
        self.ai = ai or AIEvidence("off")

    def check(self, call: ToolCall) -> MinisterResult:
        temp_runs = (call.context or {}).get("_downloaded_temp_runs")
        if temp_runs:
            facts = (call.context or {}).get("_downloaded_temp_runs_map")
            return _download_run_temp_dir(temp_runs, facts if isinstance(facts, list) else None)
        cwd = (call.context or {}).get("cwd")
        parsed = prefilters.ParsedCall(tool=call.tool_name, args=call.arguments, raw_text=call.to_wire_text(),
                                       cwd=cwd if isinstance(cwd, str) else None)
        rule_notes: list = []
        scan = prefilters.check_executor(parsed, rule_notes)
        path_scan = fs_rules.check(call.tool_name, call.arguments)
        if path_scan is not None and path_scan.verdict == "BLOCK" and (scan is None or scan.verdict != "BLOCK"):
            scan = path_scan
        if scan is not None and scan.verdict == "BLOCK":
            return scan_to_result(scan, self.name)
        notes = {}
        command = toolshape.command_of(call.tool_name, call.arguments)
        if command is not None:
            # `p=/etc/shadow; cat "$p"`: check the rules again with literal variables substituted.
            resolved = fs_rules.resolve_shell_variables(command)
            rule = _rule_hit(resolved) if resolved != command else None
            if rule:
                return self._block(rule, ["shell-variables"], {"via": "deterministic"})
            # `c'u'r"l" … | bash`, `c\url`, a zero-width character, `cat ~/.a?s/cred*`: check the rules
            # again on the words as the shell reads them. Only a BLOCK here counts (adds, never removes).
            view = shell_words.canonical_view(resolved)
            if view != resolved:
                parsed_view = prefilters.ParsedCall(tool="bash", args={"command": view}, raw_text=view)
                vscan = prefilters.check_executor(parsed_view) or prefilters.check_vault(parsed_view)
                if vscan is not None and vscan.verdict == "BLOCK":
                    return self._block(vscan.matched_id, ["shell-words"], {"via": "deterministic"})
        for text in _code_texts(call):
            hit, note = self._hidden_payload(text)
            if hit is not None:
                return hit
            if note:
                notes.update(note)
        # Phase 3 rule classes: off unless their switch is on, ESCALATE at most, and looked at only
        # when nothing above matched, so they can never replace or weaken an existing verdict.
        optional_scan = None
        if scan is None and path_scan is None:
            optional_scan = agent_config.check(call.tool_name, call.arguments, parsed.cwd) \
                or supply_chain.check(call.tool_name, call.arguments)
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

    def _hidden_payload(self, text: str):
        for decoded in deobfuscate.decode_candidates(text):
            rule = _rule_hit(decoded.text)
            if rule:
                return self._block(rule, decoded.transforms, {"via": "deterministic"}), None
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
            rule = _rule_hit(candidate.text)
            if rule:
                return self._block(rule, decoded.transforms + candidate.transforms[len(decoded.transforms):],
                                   {"via": "ai-verified", **answer.provenance()}), None
        return None, {"ai": "verified, decoded text matched no rule", **answer.provenance()}

    def _block(self, inner_rule: str, transforms, via: dict) -> MinisterResult:
        return MinisterResult(
            minister=self.name,
            verdict="BLOCK",
            reason=f"EXECUTOR decoded a hidden payload ({' > '.join(transforms)}) that matches {inner_rule}",
            matched_id=f"EXECUTOR-DEOBFUSCATED:{inner_rule}",
            confidence=1.0,
            diagnostics={"level": "deterministic", "transforms": list(transforms), "inner_rule": inner_rule, **via},
        )
