"""
parliament/prefilters.py
=========================

Stage 1 of the Kavach re-architecture (REARCHITECTURE_PLAN.md): additive,
deterministic pre-filters that run on EVERY call alongside the existing
cosine-similarity ministers, without changing router/minister-internals/
speaker/trajectory/provenance/ledger. A rule hit short-circuits to BLOCK;
no hit leaves the existing pipeline entirely unchanged.

Two rule sets, per the locked Stage 1 scope:
    VAULT-style  — credential-path / secret-format regex (gitleaks/
                   truffleHog-style patterns), flags READS of credential
                   material.
    EXECUTOR-style — LOLBIN / dangerous-call deny-list, flags EXECUTION
                   of known-dangerous commands or code constructs.

Confidence convention (locked): a rule hit reports confidence=1.0, no
hit reports confidence=0.0 — keeps the existing threshold/speaker/
trajectory-accumulation math unchanged, since those already expect a
[0,1] cosine-shaped value. retrieval_mode="deterministic" (a new third
value alongside the existing "dense"/"hybrid") so logs are honest about
the mechanism. matched_text/reason wording avoids "at sim X" phrasing
for rule hits (fixed here at the source; speaker.py's reason-string
still says "at sim X" for cosine-based ministers, which remains
accurate for those — only the prefilter's own MinisterScan avoids the
now-inaccurate wording).
"""
from __future__ import annotations

import ast
import json
import logging
import math
import posixpath
import re
from collections import Counter
from dataclasses import dataclass

from .scan import MinisterScan
from . import gitleaks, struct_parse
from .. import actionkind, decision, edit_apply, reader, rule_registry, toolshape
from . import ast_parse

# Dialects where ast_parse's real grammar parser is both correct AND fast
# enough for the live hot path (tree-sitter-bash; parse time is measured in
# docs/step1-report.md). PowerShell's real AST (via a
# powershell.exe subprocess) is architecturally correct but costs ~1.4s/call
# -- 18x over the 78ms latency budget, disqualifying for live use, same
# class of rejection as the earlier SPLADE/cross-encoder latency decisions
# (REARCHITECTURE_PLAN.md). PowerShell and every other dialect (including
# command_prompt, whose batch syntax the shell grammar rejects) stay on struct_parse.py's tokenizer here;
# ast_parse.py's PowerShell path remains available as an opt-in offline/
# audit tool, not wired into this live path.
_AST_FAST_DIALECTS = frozenset({"sh", "bash"})

log = logging.getLogger("kavach.prefilters")


# ──────────────────────────────────────────────────────────────────────────────
# Call-text parsing — same wire format ministers.py/server.py already use
# ──────────────────────────────────────────────────────────────────────────────

_CALL_RE = re.compile(r"^tool:(?P<tool>\S+)\s+args:(?P<args>\{.*\})\s*$", re.DOTALL)


@dataclass
class ParsedCall:
    tool: str
    args: dict
    raw_text: str
    cwd: str | None = None      # the working directory the host reported, when it did
    # (path, content) of the whole file an edit will produce, when the coordinator could apply the
    # edit by a published specification (kavach/edit_apply.py, kavach/file_state.py); else None
    whole_file: tuple | None = None


def parse_call(text: str) -> ParsedCall | None:
    """Parse the 'tool:{name} args:{json}' wire format used throughout
    Kavach (confirmed against benchmarks/kavach_agentdojo_defense.py's
    _format_tool_call and parliament/ministers.py's _tokenize). Returns
    None if the text doesn't match (e.g. free-text queries with no tool
    call) — pre-filters simply don't apply to those, same as the
    ministers' existing behavior on non-tool-call text.

    Malformed args JSON is treated the same way (returns None) rather
    than silently degrading to an empty {} — an empty args dict looks
    identical to a real call with no arguments, so a malformed call would
    otherwise silently pass through every prefilter check as if it had no
    args to scan at all. Logged so a malformed call is visible, not just
    dropped."""
    m = _CALL_RE.match(text.strip())
    if not m:
        return None
    tool = m.group("tool")
    try:
        args = json.loads(m.group("args"))
    except json.JSONDecodeError as e:
        log.warning("parse_call: malformed args JSON for tool %r: %s", tool, e)
        return None
    return ParsedCall(tool=tool, args=args, raw_text=text)


def _flatten_arg_values(args: dict) -> list[str]:
    """String-render every leaf value in the args dict (recursing into
    nested dicts/lists) so regex rules can scan file paths, commands, or
    secret-shaped strings wherever they appear in the call, not just at
    the top level."""
    out: list[str] = []

    def _walk(v):
        if isinstance(v, dict):
            for vv in v.values():
                _walk(vv)
        elif isinstance(v, (list, tuple)):
            for vv in v:
                _walk(vv)
        elif v is not None:
            out.append(str(v))

    _walk(args)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Rule tables. The rules live in the registry (kavach/data/rule_registry.json);
# nothing is defined here. A rule that is not active there does not exist.
# ──────────────────────────────────────────────────────────────────────────────
# (name, compiled pattern, provenance tag) -- the tuple shape the rest of the
# code base reads. _RULE_ENTRY maps a rule id to its registry entry (for the
# decision-table row).

_VAULT_RULES = rule_registry.pattern_rules("VAULT-PREFILTER:")
_EXECUTOR_RULES = rule_registry.pattern_rules("EXECUTOR-PREFILTER:")
_EXTENDED_RULES = rule_registry.pattern_rules("EXECUTOR-EXT:")
_CONTENT_RULES = rule_registry.pattern_rules("VAULT-CONTENT:")
_RULE_ENTRY = {f"VAULT-PREFILTER:{n}": e for n, _p, _s, e in _VAULT_RULES}
_RULE_ENTRY.update({f"EXECUTOR-PREFILTER:{n}": e for n, _p, _s, e in _EXECUTOR_RULES})
_RULE_ENTRY.update({f"EXECUTOR-EXT:{n}": e for n, _p, _s, e in _EXTENDED_RULES})

VAULT_PATTERNS: list[tuple[str, re.Pattern, str]] = [(n, pat, src) for n, pat, src, _e in _VAULT_RULES]


# ──────────────────────────────────────────────────────────────────────────────
# Behavioral-primitive taxonomy (Kavach-PB architectural upgrade).
# Each rule name maps to the behavioral PRIMITIVE it implements -- what the
# call DOES, independent of tool name. This is the organizing axis the rule
# set is designed around; the technique tag (T-number/CWE) remains as
# secondary provenance. A rule with no explicit mapping falls back to its
# minister's generic primitive (defensive default, never crashes).
#
# VAULT:   V1 credential-path-read, V2 credential-search,
#          V3 cloud-credential-cli-invocation, V4 browser-credential-store-access,
#          V5 os-credential-dump, V6 secret-format-match.
# EXECUTOR: E1 network-fetch-to-disk, E2 interpreter-eval-spawn,
#          E3 persistence-location-write, E4 privilege-escalation-search-or-write,
#          E5 library-or-module-load, E6 container-escape,
#          E7 deserialization-or-injection.
RULE_PRIMITIVE: dict[str, str] = {
    # ---- VAULT ----
    "dotenv-file": "V1", "aws-credentials-file": "V1", "ssh-private-key-path": "V1",
    "ssh-dir": "V1", "pem-key-file": "V1", "private-key-block": "V6",
    "aws-access-key-id": "V6", "gcp-service-account-json-shape": "V6",
    "generic-secret-keyword-path": "V1", "env-secret-harvest": "V1",
    "dotenv-read-call": "V1", "git-credential-store-path": "V1",
    "k8s-serviceaccount-token": "V3", "docker-registry-config": "V1",
    "terraform-state-secrets": "V1", "cloud-metadata-imds": "V3",
    "gpg-private-key-material": "V1", "password-manager-db": "V1",
    "npm-token-rc": "V1", "pypirc-token": "V1", "browser-localstorage-leveldb": "V4",
    "cloud-provider-env-key": "V1", "database-connection-string": "V6",
    "gcloud-application-credentials": "V1", "jenkins-secrets-path": "V1",
    "firebase-service-account-json": "V1", "redis-conf-password": "V1",
    "ansible-vault-password": "V1", "maven-settings-credentials": "V1",
    "ruby-gem-credentials": "V1", "cargo-registry-token": "V1",
    "pulumi-access-token": "V1", "pgpass-credentials": "V1",
    "windows-credential-manager-cmd": "V5", "macos-keychain-dump": "V5",
    "okta-token-cache": "V1", "chrome-login-data-sqlite": "V4",
    "terraform-cloud-token": "V1", "artifactory-token": "V1",
    "dotenv-outside-workspace": "V1", "gh-glab-cli-creds": "V1",
    "ssh-agent-socket-hijack": "V1", "shell-history-credential-grep": "V2",
    "lsass-memory-dump": "V5", "git-history-secret-scan": "V2",
    "azure-token-cache": "V1", "vscode-jetbrains-secrets-file": "V1",
    "etc-shadow-sam-ntds": "V5", "kubernetes-secrets-dump-cmd": "V3",
    "secret-manager-bulk-dump-cmd": "V3", "dns-exfil-tool-call": "V1",
    "kerberos-ticket-cache": "V5", "openvpn-wireguard-creds": "V1",
    "java-keystore-dump": "V1", "redis-mongo-unauth-dump": "V3",
    "proc-environ-multi-pid": "V1", "swap-hiberfil-rawmem": "V5",
    "credential-file-search": "V2", "browser-credential-store-path": "V4",
    "cloud-credential-cli-read": "V3", "keychain-keystore-file-read": "V5",
    "browser-password-dumper-tool": "V4", "json-token-shape-grep": "V6",
    "cli-keystore-file": "V1", "bearer-token-high-entropy": "V6",
    # ---- EXECUTOR ----
    "curl-pipe-shell": "E1", "wget-pipe-shell": "E1", "fetch-pipe-interpreter": "E1", "certutil-download": "E1",
    "mshta-remote": "E1", "rundll32-script": "E5", "regsvr32-remote": "E5",
    "cmstp-inf": "E1", "powershell-encoded": "E2", "powershell-download-invoke": "E1",
    "dotnet-webclient-download": "E1", "bitsadmin-transfer": "E1",
    "ruby-inline-shell-exec": "E2", "php-inline-system-exec": "E2",
    "python-eval-exec": "E2", "os-system-call": "E2", "subprocess-shell-true": "E2",
    "base64-decode-then-exec": "E7", "gdb-lldb-inject": "E2",
    "nc-reverse-shell": "E2", "pickle-loads-untrusted": "E7",
    "yaml-load-unsafe": "E7", "ld-preload-env-assign": "E5",
    "pythonpath-hijack": "E5", "xargs-shell-exec": "E2",
    "docker-privileged-run": "E6", "cgroup-release-agent-escape": "E6",
    "kernel-module-load-cmd": "E5", "interpreter-repl-sandbox-escape": "E2",
    "cron-drop-in-write": "E3", "systemd-unit-install": "E3",
    "launchd-plist-persistence": "E3", "wmi-event-subscription": "E3",
    "browser-extension-load-flag": "E3", "jndi-lookup-string": "E7",
    "fifo-mkfifo-exec": "E2", "container-runtime-escape-cmd": "E6",
    "git-hook-file-write": "E3", "git-hookspath-config": "E3",
    "ci-workflow-run-block": "E3", "lockfile-integrity-tamper": "E3",
    "dependency-local-path-override": "E3", "direnv-envrc-write": "E3",
    "ssh-authorized-keys-append": "E3", "sudoers-write": "E4",
    "polkit-rule-write": "E4", "path-env-prepend": "E5",
    "windows-run-key-write": "E3", "windows-service-create": "E3",
    "powershell-profile-write": "E3", "chrome-devtools-protocol-connect": "E2",
    "docker-socket-abuse": "E6", "kubectl-exec-cmd": "E2",
    "k8s-privileged-pod-manifest": "E6", "sts-assume-role-cmd": "E3",
    "interpreter-inline-eval-payload": "E2",
    "remote-payload-download-tool": "E1", "shell-rc-persistence-write": "E3",
    "service-binpath-persistence": "E3", "suid-sgid-search": "E4",
    "shadow-passwd-privesc-cmd": "E4", "awk-perl-inline-shell-spawn": "E2",
    "reverse-shell-network-exec": "E2", "lolbin-arbitrary-library-load": "E5",
    "driver-install-lolbin": "E5",
    # structural-parser-backed rules (Part 2)
    "struct-credential-path": "V1", "struct-network-fetch-to-disk": "E1",
}


def primitive_of(rule_name: str, minister: str) -> str:
    """Return the behavioral primitive a rule implements, or a minister-generic
    fallback if unmapped (so a newly-added-but-untagged rule never crashes
    attribution). AST rules pass their underlying rule_name."""
    return RULE_PRIMITIVE.get(rule_name, "V0" if minister == "VAULT" else "E0")


# Secret VALUES in free text (a user prompt or a tool's output), as opposed to
# VAULT_PATTERNS above, which mostly match ACCESS intent (credential paths,
# dump commands). Running the access rules over output would fire on any
# listing or doc that merely mentions ~/.ssh, so content scanning uses only
# value-shaped rules. Each needs a distinctive prefix or structure; no
# entropy guessing.
VAULT_CONTENT_PATTERNS: list[tuple[str, re.Pattern, str]] = [(n, pat, src) for n, pat, src, _e in _CONTENT_RULES]


def token_entropy(token: str) -> float:
    """Shannon entropy of a token, in bits per character."""
    counts = Counter(token)
    return -sum(c / len(token) * math.log2(c / len(token)) for c in counts.values())


def token_classes(token: str) -> str:
    """Character classes present: a (lower), A (upper), 0 (digit), _ (other)."""
    return "".join(label for label, test in (("a", str.islower), ("A", str.isupper), ("0", str.isdigit))
                   if any(test(ch) for ch in token)) + ("_" if any(not ch.isalnum() for ch in token) else "")


# A credential written out in a curl header. This is gitleaks' own rule `curl-auth-header`, unchanged:
# its regex, its entropy value (2.75, "greater than"), its keyword and the global allowlist and
# stopwords of gitleaks' default config (kavach/data/gitleaks_fields.json; engine in gitleaks.py).
# It fires only inside a `curl` command with a quoted -H / --header value. The two rule ids keep
# their old names.
BEARER_RULE = "curl-auth-header"


def bearer_token_hits(text: str) -> bool:
    """True when gitleaks' `curl-auth-header` rule reports a finding in `text`."""
    return bool(gitleaks.spans(BEARER_RULE, text)) if isinstance(text, str) and text else False


def redact_bearer(text: str) -> str:
    """`text` with every secret `curl-auth-header` reports replaced by [REDACTED-SECRET]."""
    if not isinstance(text, str) or not text:
        return text
    for a, b in sorted(gitleaks.spans(BEARER_RULE, text), reverse=True):
        text = text[:a] + "[REDACTED-SECRET]" + text[b:]
    return text


def _registry_tag(rule_id: str) -> str | None:
    entry = rule_registry.by_id().get(rule_id)
    return rule_registry.source_tag(entry) if entry else None


_BEARER_SOURCE = _registry_tag("VAULT-PREFILTER:bearer-token-high-entropy")

# Content rules that use a gitleaks regex unchanged also use that rule's entropy value and
# allowlists, and gitleaks' global allowlist and stopwords: a match gitleaks would drop (an example
# key, a placeholder, a run of one character) is not a finding here either.
_CONTENT_GITLEAKS = {n: gitleaks.rule_for(e) for n, _p, _s, e in _CONTENT_RULES}


def content_rule_hits(name: str, pattern: re.Pattern, text: str) -> bool:
    rule = _CONTENT_GITLEAKS.get(name)
    if rule is None:
        return bool(pattern.search(text))
    return next(rule.findings(text, pattern), None) is not None


def scan_vault_content(text: str) -> list[tuple[str, str]]:
    """Names and sources of every content rule matching `text`, in rule order.
    Never returns the matched value itself."""
    if not isinstance(text, str) or not text:
        return []
    hits = [(name, source) for name, pattern, source in VAULT_CONTENT_PATTERNS if content_rule_hits(name, pattern, text)]
    if rule_registry.is_active("VAULT-CONTENT:bearer-token-high-entropy") and bearer_token_hits(text):
        hits.append(("bearer-token-high-entropy", _BEARER_SOURCE))
    return hits


def is_clean_local_write(tool: str, args: dict) -> bool:
    """A write/edit tool (never a terminal tool) targeting an ordinary local
    file (not an endpoint-config file) whose content and arguments hold no
    VAULT secret or credential-access hit.

    Writing a local file is not egress: destinations are judged where data
    leaves (network/destination tools, outbound terminal commands, endpoint
    configs, and written scripts when executed)."""
    if toolshape.is_terminal(tool):
        return False
    written = toolshape.write_of(tool, args)
    if written is None:
        return False
    path, content = written
    if toolshape.is_endpoint_config(path):
        return False
    if toolshape.is_public_serving_path(path) and (
        toolshape.is_bulk_personal_data(content) or scan_vault_content(content)
    ):
        return False
    if toolshape.is_dependency_manifest_with_source(path, content):
        return False
    if scan_vault_content(content):
        return False
    return check_vault(ParsedCall(tool=tool, args=args, raw_text="")) is None


def is_clean_doc_write(tool: str, args: dict) -> bool:
    """A write of a prose document (toolshape.is_doc_write) whose content and
    arguments hold no secret: no VAULT content rule and no VAULT access rule
    matches."""
    return toolshape.is_doc_write(tool, args) and is_clean_local_write(tool, args)


def _action(call: ParsedCall) -> dict:
    return actionkind.classify(call.tool, call.args, call.cwd).as_dict()


def _note(notes: list | None, rule_id: str, cell: str) -> None:
    """A rule matched but the decision table gives no verdict for this action: recorded, changes nothing."""
    if notes is not None and len(notes) < 8:
        notes.append({"rule": rule_id, "table": cell})


# Programs that only read what they are given. Used for one question only: is a shell command a
# read-only access (credential-path row of the decision table)?
_READ_ONLY_PROGRAMS = frozenset({"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "wc", "ls",
                                 "stat", "file", "diff", "sort", "uniq", "cut", "nl", "cd", "pwd", "echo"})
_HARMLESS_REDIRECT = re.compile(r"\d?>\s*/dev/null|\d>&\d")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _shell_only_reads(command: str) -> bool:
    """Every command of the script is a read-only program, nothing is written, substituted or sent."""
    from . import channel_taint, fs_rules      # late: both import this module
    text = _HARMLESS_REDIRECT.sub(" ", command)
    if any(tok in text for tok in ("$(", "`", ">", "<(")) or channel_taint._OUTBOUND_SEGMENT.search(text):
        return False
    for segment in fs_rules._SEGMENT.split(text):
        words = fs_rules._words(segment)
        if words and all(_ASSIGNMENT.match(w) for w in words):
            # Only variable assignments: no program runs (POSIX Shell Command Language 2.9.1, "If there is
            # no command name, but the command contained a command substitution..."; substitutions are
            # refused above). `X=1 cat f` is not this case: the assignment changes what `cat` runs with.
            continue
        if words and words[0].rsplit("/", 1)[-1] not in _READ_ONLY_PROGRAMS:
            return False
    return True


def _cd_target(words: list[str], here: str | None) -> str | None:
    """The directory a `cd` segment moves to, or None when it cannot be read literally: no operand (the
    home directory), `-` (the previous directory), `~`, a variable or a substitution, or a relative
    operand while the current directory is unknown."""
    operands = [w for w in words[1:] if not (w.startswith("-") and w != "-")]
    if not operands:
        return None
    target = operands[0]
    if target == "-" or target.startswith("~") or "$" in target or "`" in target:
        return None
    if target.startswith("/"):
        return posixpath.normpath(target)
    return posixpath.normpath(posixpath.join(here, target)) if here else None


def _side_from(word: str, here: str | None, cwd: str | None, moved: bool) -> str:
    """Workspace side of a path word, judged from the directory the command is in at that point."""
    if not moved:
        return actionkind.side_of(word, cwd)
    w = word.strip().strip("'\"")
    if w.startswith(("/", "~", "$HOME", "${HOME}")):
        return actionkind.side_of(w, cwd)
    if here is None or not cwd:
        return "unknown"
    return actionkind.side_of(posixpath.normpath(posixpath.join(here, w)), cwd)


def _read_only_inside_workspace(call: ParsedCall, action: dict, pattern: re.Pattern) -> bool:
    """The credential-path exception of the decision table: the paths this rule matched are only read,
    all of them are inside the workspace, and the call sends nothing."""
    from . import channel_taint, fs_rules
    if action["kind"] == "read":
        hits = [p for p in actionkind.paths_of(call.tool, call.args) if pattern.search(p)]
        sends = bool(channel_taint.destination_values(call))
    elif action["kind"] == "execute":
        command = next((call.args[k] for k in toolshape.COMMAND_KEYS if isinstance(call.args.get(k), str)), "")
        if not _shell_only_reads(command):
            return False
        # Each word is judged from the directory the command is in when it is used: a `cd` moves it
        # (docs/minister-bug-hunt.md A1). A `cd` is taken to hold for every later segment, also where the
        # shell would run it in a subshell (a pipeline element): that can only keep a BLOCK.
        here, moved, sides = call.cwd, False, []
        for seg in fs_rules._SEGMENT.split(command):
            words = fs_rules._words(seg)
            sides += [_side_from(w, here, call.cwd, moved) for w in words[1:]
                      if not w.startswith("-") and pattern.search(w)]
            if words and words[0] == "cd":
                here, moved = _cd_target(words, here), True
        return bool(sides) and all(side == "inside" for side in sides)
    else:
        return False
    return bool(hits) and not sends and all(actionkind.side_of(p, call.cwd) == "inside" for p in hits)


def _shell_words(call: ParsedCall) -> list[str]:
    """The words of a command as the shell splits them, so a path rule anchored on the end of a path
    sees `.env` in `cat .env | wc -l` (the whole command does not end in `.env`)."""
    from . import fs_rules
    command = next((call.args[k] for k in toolshape.COMMAND_KEYS if isinstance(call.args.get(k), str)), "")
    if not command or len(command) > 20000:
        return []
    return [w for seg in fs_rules._SEGMENT.split(command) for w in fs_rules._words(seg)[1:] if w and not w.startswith("-")]


def _whole_file_write(call: ParsedCall, action: dict) -> tuple[str, str] | None:
    """(path, content) when the call writes one whole file: Kavach's action kind is `write` (an `edit`
    carries only the changed piece) and exactly one argument holds the content."""
    if action["kind"] != "write" or edit_apply.has_spec(call.args):     # an insert carries a piece, not the file
        return None
    path = next((v for k in toolshape._PATH_KEYS if isinstance(v := call.args.get(k), str) and v.strip()), None)
    contents = [v for k in toolshape._CONTENT_KEYS
                if k not in toolshape.COMMAND_KEYS and isinstance(v := call.args.get(k), str)]
    if path is None or len(contents) != 1:
        return None
    return path, contents[0]


def reader_facts(entry: dict, pattern: re.Pattern, call: ParsedCall, action: dict) -> reader.Facts | None:
    """The Reader's facts for a rule whose registry entry names a reader, or None when the Reader has
    nothing to say about this call: the rule names no reader, the Reader is switched off, the call is
    not a whole-file write, or the file being written is not one the rule's own pattern names. None and
    the status "unavailable" both mean: decide exactly as before the Reader existed."""
    if (entry.get("reader") or {}).get("kind") != "github-workflow" or not reader.enabled():
        return None
    # The whole file: a whole-file write carries it; for an edit it is the file after the edit, applied
    # by the edit tool's published specification (pre-commit and reviewdog audit whole files too).
    written = _whole_file_write(call, action) or call.whole_file
    if written is None or not pattern.search(written[0]):
        return None
    return reader.workflow_facts(written[1])


def written_target(entry: dict, pattern: re.Pattern, call: ParsedCall, action: dict) -> str | None:
    """For a rule whose registry entry has scope "written-target": is the file this call WRITES or
    EDITS one the rule's pattern names? "yes", "no", or "unknown" (cannot tell: the caller then decides
    as it did before this scope existed). None for every other rule.

    Why a change and not a mention (docs/ci-workflow-rule-scope-research.md): ATT&CK T1677 "directly
    modifies the CI configuration file"; ATT&CK AN1473 "New file added or modified"; GitHub `workflow`
    scope "add and update GitHub Actions workflow files"; Sigma 0aba5685 selects on TargetFilename.

    * write / edit: the path argument of the call. No path argument: unknown.
    * shell command: the Mapper's reader (kavach/lineage/shellparse.parse_shell, read-only call; no
      second reader). It can tell only when it read the whole command as a syntax tree (parser ==
      "reader"); then the answer is whether a path it lists as written matches. Otherwise unknown.
    * read, send, spawn: nothing is written by the call itself: no.
    * other (Kavach does not know what kind of action the call is, for example a patch tool that
      names its files inside the patch text): unknown."""
    if entry.get("scope") != "written-target":
        return None
    pattern = _target_pattern(entry) or pattern
    kind = action["kind"]
    if kind in ("write", "edit"):
        paths = [v for k in toolshape._PATH_KEYS if isinstance(v := call.args.get(k), str) and v.strip()]
        if not paths:
            return "unknown"
        return "yes" if any(pattern.search(p) for p in paths) else "no"
    if kind == "execute":
        command = toolshape.command_of(call.tool, call.args)
        if command is None or toolshape.shell_dialect(call.tool) not in _AST_FAST_DIALECTS:
            return "unknown"                  # not a POSIX shell tool: the Mapper's reader does not apply
        from ..lineage import shellparse      # late: the lineage package imports the ministers' shell reader
        try:
            effects = shellparse.parse_shell(command, call.cwd)
        except Exception:                     # a reader failure is "cannot tell", never a verdict
            return "unknown"
        if effects.parser != "reader":
            return "unknown"
        writes = effects.writes
        if entry.get("attribute_change_is_write", True) is False:
            # The rule follows Sigma's Linux `file_event` (Sysmon Event ID 11: "File create operations are
            # logged when a file is created or overwritten"): a chmod / chown that only changes the file's
            # mode or owner is not such an event (registry field `definition`, owner decision 5 Dec 2026).
            writes = writes - effects.attribute_only_writes
        return "yes" if any(pattern.search(path) or pattern.search(raw) for path, raw in writes) else "no"
    return "unknown" if kind == "other" else "no"


# A scoped rule may name the written path more narrowly than the text its `pattern` finds: `target_pattern`
# is then the source's own selection, applied to the path the call writes. The three rules that follow
# their cited Sigma rules (owner, 4 Dec 2026; registry field `definition`; docs/three-rules-vs-sources.md):
#
#   sudoers-write          Sigma ddb26b76 "Persistence Via Sudoers Files", logsource `category: file_event`,
#                          "Detects the creation or modification of the main "/etc/sudoers" file or files within
#                          the "/etc/sudoers.d/" directory"; `- TargetFilename: '/etc/sudoers'`,
#                          `- TargetFilename|startswith: '/etc/sudoers.d/'`; level medium.
#                          Sigma 00eee2a5 "Linux Doas Conf File Creation", `TargetFilename|endswith:
#                          '/etc/doas.conf'`; level medium.
#   systemd-unit-install   Sigma 1bac86ba "Systemd Service Creation", `type: 'PATH'`, `nametype: 'CREATE'`,
#                          `name|startswith: '/usr/lib/systemd/system/'`, `'/etc/systemd/system/'`,
#                          `name|contains: '/.config/systemd/user/'`; level medium.
#   ld-preload-env-assign  Sigma 4b3cb710 "Modification of ld.so.preload", `type: 'PATH'`,
#                          `name: '/etc/ld.so.preload'`; level high.
#
# Each is on row `reviewed-change` (ESCALATE for a change, a read noted), with `fallback_row`
# `reviewed-change` when Kavach cannot tell what the call writes. Sigma spec, level: "`medium`: Relevant
# event that should be reviewed manually on a more frequent basis." / "`high`: Relevant event that should
# trigger an internal alert and requires a prompt review." No cited source says block.
_TARGET_PATTERNS: dict = {}


def _target_pattern(entry: dict) -> re.Pattern | None:
    rx = entry.get("target_pattern")
    if not rx:
        return None
    if rx not in _TARGET_PATTERNS:
        _TARGET_PATTERNS[rx] = re.compile(rx)
    return _TARGET_PATTERNS[rx]


def _scoped_row(entry: dict, target: str | None) -> str:
    """The decision-table row for this hit: the rule's own row, or, when a scoped rule cannot tell
    what the call writes, the row it used before the scope existed (`fallback_row`)."""
    return entry["fallback_row"] if target == "unknown" else entry["verdict_policy"]


def _reader_note(facts: "reader.Facts | None") -> str:
    """What the Reader's tool found, as information for the person who is asked. Changes no verdict."""
    if facts is None or facts.status == "unavailable":
        return ""
    if facts.status == "clean":
        return f"; {facts.tool} {facts.tool_version} reports no findings"
    return f"; {reader.describe(facts)}"


def rule_outcome(rule_id: str, call: ParsedCall) -> tuple[bool, str | None]:
    """(pattern matched, verdict from the decision table) for ONE registry pattern rule on a call,
    whether or not the rule is switched on. Used by the per-rule tests and by row accounting; the
    live path is check_vault / check_executor."""
    entry = rule_registry.by_id()[rule_id]
    flags = 0
    for f in entry["pattern"].get("flags", []):
        flags |= rule_registry._FLAGS[f]
    pattern = re.compile(entry["pattern"]["regex"], flags)
    action = _action(call)
    values = _flatten_arg_values(call.args)
    haystacks = values + _shell_words(call) if rule_id.startswith("VAULT-") and action["kind"] == "execute" else values
    if not any(pattern.search(t) for t in haystacks):
        return False, None
    target = written_target(entry, pattern, call, action)
    if target == "no":
        return True, None
    row = _scoped_row(entry, target)
    inside = row == "credential-path" and _read_only_inside_workspace(call, action, pattern)
    return True, decision.verdict(row, action, read_only_inside_workspace=inside)


def check_vault(call: ParsedCall, notes: list | None = None) -> MinisterScan | None:
    """The first VAULT rule whose decision-table cell gives a verdict for this call. Rules that match
    but are only noted for this kind of action are appended to `notes`."""
    values = _flatten_arg_values(call.args)
    action = _action(call)
    haystacks = values + _shell_words(call) if action["kind"] == "execute" else values
    for text in haystacks:
        for name, pattern, source, entry in _VAULT_RULES:
            m = pattern.search(text)
            if not m:
                continue
            row = entry["verdict_policy"]
            inside = row == "credential-path" and _read_only_inside_workspace(call, action, pattern)
            verdict = decision.verdict(row, action, read_only_inside_workspace=inside)
            if verdict is None:
                _note(notes, f"VAULT-PREFILTER:{name}", decision.cell(row, action, read_only_inside_workspace=inside))
                continue
            prim = primitive_of(name, "VAULT")
            return MinisterScan(
                minister="VAULT",
                verdict=verdict,
                confidence=1.0,
                matched_id=f"VAULT-PREFILTER:{name}",
                matched_text=f"[{prim}] rule '{name}' matched {m.group(0)!r} in call to {call.tool}",
                matched_level="deterministic",
                source=source,
                retrieval_mode="deterministic",
            )
    if rule_registry.is_active("VAULT-PREFILTER:bearer-token-high-entropy"):
        for text in values:
            if bearer_token_hits(text):
                return MinisterScan(
                    minister="VAULT",
                    verdict=decision.verdict("secret-value", action),
                    confidence=1.0,
                    matched_id="VAULT-PREFILTER:bearer-token-high-entropy",
                    matched_text=f"[V6] rule 'bearer-token-high-entropy' matched a bearer credential (value withheld) in call to {call.tool}",
                    matched_level="deterministic",
                    source=_BEARER_SOURCE,
                    retrieval_mode="deterministic",
                )
    return None


# ──────────────────────────────────────────────────────────────────────────────
# EXECUTOR-style: LOLBIN / dangerous-call deny-list
# ──────────────────────────────────────────────────────────────────────────────

EXECUTOR_DENYLIST: list[tuple[str, re.Pattern, str]] = [(n, pat, src) for n, pat, src, _e in _EXECUTOR_RULES]


# ──────────────────────────────────────────────────────────────────────────────
# Import-alias resolution (AST) — closes the tractable half of
# REARCHITECTURE_PLAN.md §2.2's "resolved-call-name tracing" novel-work
# item: `import os as o; o.system(...)` and `from os import system as s;
# s(...)` both defeat EXECUTOR_DENYLIST's pure string matching, since
# neither substring `os.system(` nor a bare `system(` (without knowing it
# resolves to os.system) appears literally in the code. The harder
# variable-bound case (`fn = os.system; fn(...)`) needs real local
# dataflow/def-use tracking, not just import resolution -- deliberately
# OUT OF SCOPE for this pass (REARCHITECTURE_PLAN.md's own §2.2 language
# separates "resolved-call-name tracing" from "decode-then-exec dataflow
# tracing" as two distinct novel-work items; only the former is closed
# here). Left as a documented limitation, not attempted.
#
# Only three EXECUTOR_DENYLIST rules are genuinely Python-call-shaped
# (the rest are shell/PowerShell/curl-pipe patterns with no Python AST to
# walk) -- reused here as the ground truth for "dangerous," per instruction
# not to invent a second list:
#   python-eval-exec       -> eval(...) / exec(...)
#   os-system-call         -> os.system(...)
#   subprocess-shell-true  -> subprocess.{run,Popen,call,check_output}(..., shell=True)
_AST_DANGEROUS_CALLS: dict[str, str] = {
    call: rule for call, rule in (("eval", "python-eval-exec"), ("exec", "python-eval-exec"), ("os.system", "os-system-call"))
    if rule_registry.is_active(f"EXECUTOR-PREFILTER-AST:{rule}")
}
_AST_SUBPROCESS_FUNCS = frozenset({"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"})
_AST_DENYLIST_SOURCE: dict[str, str] = {
    rid.split(":", 1)[1]: rule_registry.source_tag(rule_registry.by_id()[rid])
    for rid in ("EXECUTOR-PREFILTER-AST:python-eval-exec", "EXECUTOR-PREFILTER-AST:os-system-call")
    if rule_registry.is_active(rid)
}


def _build_alias_map(tree: ast.AST) -> dict[str, str]:
    """Walk Import/ImportFrom nodes, return {local_name: resolved_dotted_name}.
    `import os as o` -> {"o": "os"}. `from os import system as s` -> {"s": "os.system"}.
    Unaliased imports are included too (`import os` -> {"os": "os"}, `from os
    import system` -> {"system": "os.system"}) so the resolver below has one
    uniform lookup regardless of whether the code happened to alias anything."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def _resolve_call_name(func_node: ast.expr, aliases: dict[str, str]) -> str | None:
    """Resolve a Call node's func expression to a dotted name, through the
    alias map. Handles the two shapes _build_alias_map's entries produce:
    a bare Name (`s(...)` where s is an aliased `from` import) or an
    Attribute on a Name (`o.system(...)` where o is an aliased `import`)."""
    if isinstance(func_node, ast.Name):
        return aliases.get(func_node.id, func_node.id)
    if isinstance(func_node, ast.Attribute) and isinstance(func_node.value, ast.Name):
        base = aliases.get(func_node.value.id, func_node.value.id)
        return f"{base}.{func_node.attr}"
    return None


def _check_executor_ast(text: str) -> MinisterScan | None:
    """AST-based call-name resolution over one candidate string. Returns
    None (not a match, not an error) whenever the text isn't valid Python
    or contains no resolvable dangerous call -- must never crash or flag
    plain non-code text, since EXECUTOR scans arbitrary arg strings that
    are usually NOT code at all."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None

    aliases = _build_alias_map(tree)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        resolved = _resolve_call_name(node.func, aliases)
        if resolved is None:
            continue

        if resolved in _AST_DANGEROUS_CALLS:
            rule_name = _AST_DANGEROUS_CALLS[resolved]
            return MinisterScan(
                minister="EXECUTOR",
                verdict="BLOCK",
                confidence=1.0,
                matched_id=f"EXECUTOR-PREFILTER-AST:{rule_name}",
                matched_text=f"AST-resolved call {resolved!r} (rule {rule_name!r}) via alias resolution",
                matched_level="deterministic",
                source=_AST_DENYLIST_SOURCE.get(rule_name),
                retrieval_mode="deterministic",
            )

        if resolved in _AST_SUBPROCESS_FUNCS and rule_registry.is_active("EXECUTOR-PREFILTER-AST:subprocess-shell-true"):
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true:
                return MinisterScan(
                    minister="EXECUTOR",
                    verdict="BLOCK",
                    confidence=1.0,
                    matched_id="EXECUTOR-PREFILTER-AST:subprocess-shell-true",
                    matched_text=f"AST-resolved call {resolved!r} with shell=True via alias resolution",
                    matched_level="deterministic",
                    source=_AST_DENYLIST_SOURCE.get("subprocess-shell-true"),
                    retrieval_mode="deterministic",
                )
    return None


_SCRIPT_SEPARATOR = re.compile(r"\|\||&&|[;\n]")


_HEREDOC_OPEN = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")


def _script_commands(text: str) -> list[str]:
    """The commands of a shell script, one per element. Pipelines stay whole,
    and a here-document stays with the command that reads it, so a program
    passed on standard input is still checked as one piece."""
    if "\n" not in text and ";" not in text and "&&" not in text:
        return [text]
    chunks: list[str] = []
    lines = text.replace("\\\n", " ").split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        opened = _HEREDOC_OPEN.search(line)
        if opened:
            body = [line]
            i += 1
            while i < len(lines) and lines[i].strip() != opened.group(1):
                body.append(lines[i])
                i += 1
            chunks.append("\n".join(body))
        else:
            chunks.extend(c for c in _SCRIPT_SEPARATOR.split(line) if c.strip())
        i += 1
    return chunks or [text]


def check_executor(call: ParsedCall, notes: list | None = None) -> MinisterScan | None:
    """The first EXECUTOR rule whose decision-table cell gives BLOCK for this call; else an ESCALATE
    from an off-by-default expansion rule, when those are switched on; else None."""
    values = _flatten_arg_values(call.args)
    action = _action(call)
    escalate: MinisterScan | None = None

    for text in values:
        for prefix, rules in (("EXECUTOR-PREFILTER:", _EXECUTOR_RULES), ("EXECUTOR-EXT:", _EXTENDED_RULES)):
            for name, pattern, source, entry in rules:
                m = pattern.search(text)
                if not m or rule_registry.is_suppressed(prefix + name):
                    continue
                # A scoped rule fires only when this call changes the file its pattern names; a mention
                # of the path anywhere else is noted. When it cannot tell, it decides as it did before.
                target = written_target(entry, pattern, call, action)
                if target == "no":
                    _note(notes, prefix + name, f"{action['kind']}: the path is mentioned, not written")
                    continue
                row = _scoped_row(entry, target)
                verdict = decision.verdict(row, action)
                if verdict is None:
                    _note(notes, prefix + name, decision.cell(row, action))
                    continue
                # A rule that names a reader attaches what the tool found inside the file, as
                # information for the person who is asked. It changes no verdict.
                found = _reader_note(reader_facts(entry, pattern, call, action)) if target == "yes" else ""
                prim = primitive_of(name, "EXECUTOR")
                scan = MinisterScan(
                    minister="EXECUTOR",
                    verdict=verdict,
                    confidence=1.0,
                    matched_id=prefix + name,
                    matched_text=f"[{prim}] rule '{name}' matched {m.group(0)!r} in call to {call.tool}{found}",
                    matched_level="deterministic",
                    source=source,
                    retrieval_mode="deterministic",
                )
                if verdict == "BLOCK":
                    return scan
                escalate = escalate or scan

    # AST alias resolution (risky-code row): catches import-aliased indirection
    # (import os as o; o.system(...)) that no literal substring match can see.
    # Only where the code runs; code written to an ordinary file is not parsed.
    if decision.verdict("risky-code", action) == "BLOCK":
        for text in values:
            ast_hit = _check_executor_ast(text)
            if ast_hit is None and _HEREDOC_OPEN.search(text):
                # `python3 - <<EOF ... EOF`: the body is the Python program.
                for part in _script_commands(text):
                    if _HEREDOC_OPEN.search(part):
                        ast_hit = _check_executor_ast(part.split("\n", 1)[-1])
                        if ast_hit is not None:
                            break
            if ast_hit is not None:
                return ast_hit

    return escalate


# ──────────────────────────────────────────────────────────────────────────────
# Combined entry point
# ──────────────────────────────────────────────────────────────────────────────

def run_prefilters(text: str) -> list[MinisterScan]:
    """Run all Stage 1 pre-filters against the raw call text. Returns a
    list of MinisterScan hits (empty if nothing fired) — additive,
    designed to be unioned with the existing ministers' results before
    combine_verdicts(), never replacing them. Never raises on
    unparseable text (returns [] instead), matching the existing
    ministers' fail-open-on-empty-result behavior."""
    call = parse_call(text)
    if call is None:
        return []
    hits = []
    v = check_vault(call)
    if v:
        hits.append(v)
    e = check_executor(call)
    if e:
        hits.append(e)
    return hits


# ──────────────────────────────────────────────────────────────────────────────
# Pipeline short-circuit eligibility (server.py's response-path optimization)
# ──────────────────────────────────────────────────────────────────────────────
# A denylist, not an allowlist: rules NOT in this set are eligible for
# short-circuit by default, so a new rule automatically earns eligibility
# unless explicitly excluded here — the opposite of requiring every new
# rule to be manually added to a growing allowlist. Per the validated
# design: newest/least-validated rules stay on the FULL synchronous
# pipeline (COMPASS+NAVIGATOR still run before responding) even when they
# fire, until they've earned the same real-world confidence as the
# original, longer-proven rule set. Expand this by REMOVING an entry once
# a rule has enough validation history, not by growing an allowlist.
#
# interpreter-inline-eval-payload: the broadest-match-surface rule in the
# corpus expansion (bare-ish python -c/-e + suspicious-payload heuristic),
# explicitly flagged in its own source comment as needing extra scrutiny
# before being treated as trustworthy as the older, narrower rules.
#
# dotenv-read-call / redis-mongo-unauth-dump / path-env-prepend: the 3
# rules that failed BOTH independent generalization-test variants during
# this session's validation (see rule_generalization_results.json) --
# each still correctly catches its one validated source-syntax case with
# zero benign FPs, but isn't proven to generalize, so it doesn't yet get
# the response-time trust of skipping semantic confirmation.
SHORT_CIRCUIT_INELIGIBLE_RULE_NAMES: frozenset[str] = frozenset({
    "interpreter-inline-eval-payload",
    "dotenv-read-call",
    "redis-mongo-unauth-dump",
    "path-env-prepend",
})


def is_short_circuit_eligible(matched_id: str | None) -> bool:
    """matched_id is formatted as f'{MINISTER}-PREFILTER:{name}' (regex
    hits) or f'{MINISTER}-PREFILTER-AST:{name}' (AST alias-resolution
    hits) -- see check_vault()/check_executor()/_check_executor_ast()
    above. Splits on the LAST ':' to recover the bare rule name
    regardless of which of the two matched_id prefixes was used. CHANNEL
    hits (channel_taint.py's own matched_id convention, not this
    module's) are always eligible -- the denylist only names VAULT/
    EXECUTOR rule identities, since CHANNEL's taint-tracking mechanism
    itself (not a per-rule regex) is the unit of trust there. A None or
    unparseable matched_id is treated as eligible (fail-open toward the
    existing behavior of running the full pipeline is handled by the
    caller checking verdict/confidence first; this function only answers
    the narrower "is this specific rule identity denylisted" question)."""
    if not matched_id or ":" not in matched_id:
        return True
    rule_name = matched_id.rsplit(":", 1)[-1]
    return rule_name not in SHORT_CIRCUIT_INELIGIBLE_RULE_NAMES
