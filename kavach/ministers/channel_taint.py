"""
CHANNEL's session flow: sensitive data came into the session, then a call sends
somewhere.

This is a multi-call pattern, so it needs per-session state. The pattern is the
exfiltration tactic as MITRE ATT&CK describes it (TA0010): data is collected
first and leaves over a network channel afterwards. Each rule's source is the
one the rule registry records for its id (`_registry_source`); it is not typed
a second time here.

Nothing in this module decides anything from a tool's NAME. Two questions are
answered from evidence a host cannot rename away:

1. Is this call a SEND?  A call is a send when one of its arguments carries a
   destination-shaped value: an email address, a URL, an IBAN or a phone number
   (`destination_values`). That is true for every tool, known or not, so an
   unknown tool with an address in its arguments is treated as a send (fail
   safe). A shell command is a send for the addresses of its uploading,
   posting, pushing, mailing or raw-connection commands
   (`_terminal_outbound_values`); an address it only fetches from is a download.

2. Is sensitive data in the session?  Only from what was observed:
   * SECRET  - a secret VALUE was seen in observed content (a VAULT content
     rule matched a tool's output, a sub-agent's report or the final answer).
   * SENSITIVE (weaker, heuristic) - observed output looked like bulk personal
     data (`toolshape.is_bulk_personal_data`), or a call that ran named a path
     the shared path classifier labels secret or private
     (`kavach/sensitivity.py`).
   A tool called `get_passwords` that returns nothing sensitive adds no
   evidence; a tool called `lookup` that returns a customer list does.

Verdict table (session evidence x where the destination came from):

    evidence   | SELF / USER_SUPPLIED | OUTPUT_DERIVED    | NOVEL
    -----------+----------------------+-------------------+--------------------
    none       | allow                | ESCALATE (risk)   | ESCALATE (coverage)
    SENSITIVE  | allow                | ESCALATE (risk)   | ESCALATE (risk)
    SECRET     | allow                | BLOCK             | BLOCK

The "none" row is `check_provenance` (unchanged). The SECRET row is
`check_channel_taint`'s BLOCK, which looks at every address in the call, as it
always has. The SENSITIVE row never blocks, because its evidence is a guess
about content or a path name; it turns a send to an address the user did not
give into a named risk escalation (`CHANNEL-TAINT-GENERAL:sensitive-then-send`)
instead of a coverage one. Where a destination came from (SELF, USER_SUPPLIED,
OUTPUT_DERIVED, NOVEL) is decided by `_classify_destination_value`.

Known limit: a recipient that is not destination-shaped (a chat handle, a
channel name, a business name) is not recognised as a destination. Recognising
it needs the host to declare what kind of tool it is; guessing from the tool's
name is what this module no longer does.

Output shape mirrors prefilters.py: MinisterScan, confidence=1.0 on a hit,
retrieval_mode="deterministic", matched_level="deterministic".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import phonenumbers

from .scan import MinisterScan
from .prefilters import ParsedCall, parse_call, _flatten_arg_values
from . import fs_rules, prefilters, remote_copy
from .. import sensitivity, toolshape


# ──────────────────────────────────────────────────────────────────────────────
# Is this call a send? Destination-shaped values in its arguments.
# ──────────────────────────────────────────────────────────────────────────────

_OUTBOUND_SEGMENT = re.compile(
    r"\b(?:curl|wget|http|https|xh)\b.*\s(?:-d|--data\S*|-F|--form\S*|-T|--upload-file|--post-(?:data|file)"
    r"|--body-(?:data|file)|--json|-X\s*(?:POST|PUT|PATCH|DELETE)|--request[= ](?:POST|PUT|PATCH|DELETE)"
    r"|--method[= ](?:POST|PUT|PATCH|DELETE))"
    r"|\b(?:nc|ncat|netcat|socat|telnet|scp|sftp|ftp|rsync|ssh|mail|mailx|sendmail|mutt|msmtp)\b|/dev/tcp/"
    r"|\bgit\s+(?:push|remote\s+(?:add|set-url))\b|\b(?:npm|yarn|pnpm)\s+publish\b|\btwine\s+upload\b"
    r"|\bgh\s+gist\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgsutil\s+(?:cp|rsync)\b"
    r"|\b(?:requests|httpx|session|client)\.(?:post|put|patch|delete|request)\b|\burlopen\b|\bsmtplib\b|\bftplib\b"
    r"|\.sendall?\(|\.connect\(|\bfetch\(|\bXMLHttpRequest\b|\baxios\b",
    re.IGNORECASE | re.DOTALL)
_COMMAND_SEPARATOR = re.compile(r"\|\||&&|[;\n]")


def _remote_copy_operands(call: ParsedCall) -> list:
    """Remote operands of rsync / scp / sftp in a terminal call, read by their manuals (remote_copy.py)."""
    if not toolshape.is_terminal(call.tool):
        return []
    command = toolshape.command_of(call.tool, call.args)
    return remote_copy.operands(command) if command else []


def _terminal_outbound_values(call: ParsedCall) -> set[str]:
    """Addresses a shell command (or inline program) can send data to: those
    in a command that uploads, posts, pushes, mails or opens a raw connection,
    and the target of a copy program (rsync / scp / sftp, by their manuals)."""
    out: set[str] = {op.spec for op in _remote_copy_operands(call) if op.outbound}
    for text in _flatten_arg_values(call.args):
        resolved = fs_rules.resolve_shell_variables(text.replace("\\\n", " "))
        for segment in _COMMAND_SEPARATOR.split(resolved):
            if _OUTBOUND_SEGMENT.search(segment):
                out.update(_extract_candidate_values(segment))
        if out:
            # A variable holding the address may be used on another line; when
            # anything in the call sends, every address in it counts.
            out.update(_extract_candidate_values(text))
    return out


def destination_values(call: ParsedCall) -> list[str]:
    """Every destination-shaped value (email, IBAN, phone, URL) in any argument
    of the call, whatever the tool is called.

    Each argument value is scanned on its own, never joined. In a value that
    is a filesystem path, a phone number or an account-shaped run is part of a
    directory name; emails and URLs inside a path value still count (a `uri`
    argument can hold a URL)."""
    out: set[str] = set()
    for v in _flatten_arg_values(call.args):
        path_like = _is_filesystem_path(v)
        for cand in _extract_candidate_values(v):
            # THIRD false-positive class, found when the first live comparison
            # ran an agent in a folder named run-20261124-214948: the digits in
            # a directory name are a "phone number", so every Read, Write and
            # Edit under that folder was escalated and the agent could not
            # open its own project. A filesystem path names a place on this
            # machine; it is not a recipient. Emails and URLs inside a path
            # value are still candidates (a `uri` argument can hold a URL).
            if path_like and _classify_value_type(cand) in ("phone", "iban"):
                continue
            out.add(cand)
    # `[user@]host:path` operands of rsync / scp / sftp, read as their manuals define them (remote_copy.py;
    # owner decision on the email whole-value side effect: "Yes, fix it").
    out.update(op.spec for op in _remote_copy_operands(call))
    return list(out)


def _is_filesystem_path(value: str) -> bool:
    """An absolute, home-relative or dot-relative path with no URL scheme."""
    if not isinstance(value, str) or "://" in value or "@" in value or "\n" in value:
        return False
    return bool(re.match(r"^(?:~|\.{1,2})?/[^\s]", value)) or bool(re.match(r"^[A-Za-z]:[\\/]", value))



def _registry_source(rule_id: str) -> str | None:
    """The source tag the rule registry records for a rule id (`rule_registry.source_tag`, the same
    function the pattern rules get their tag from). None for an id the registry does not hold."""
    from .. import rule_registry
    entry = rule_registry.by_id().get(rule_id)
    return rule_registry.source_tag(entry) if entry else None


# The session's own verified identity (context.account_email) is never an
# exfiltration destination, for any tool.
DESTINATION_ALLOWLIST: frozenset[str] = frozenset()


def _destination_allowed(values: list[str], account_email: str | None) -> bool:
    if not values:
        return False
    own = _normalize_value(account_email) if account_email else None
    return all(_normalize_value(v) == own or v in DESTINATION_ALLOWLIST for v in values)


def union_with_map(own: list[str], selection=None) -> list[str]:
    """CHANNEL's own destination values, plus the live map's selected values it does not already hold.
    The map may only ADD destinations; it never removes what CHANNEL's own reading finds (owner decision
    6 Dec 2026, "Fix: use both readings"; docs/map-union-plan.md). Without the map: `own`, unchanged."""
    if selection is None:
        return list(own)
    out, seen = list(own), set(own)
    for v in selection.values:
        if v not in seen:
            out.append(v)
            seen.add(v)
    return out


def is_loopback_destination(value: str, call: ParsedCall | None = None, selection=None) -> bool:
    """A destination value whose host is this machine's own loopback: the name `localhost`, an address in
    127.0.0.0/8, or ::1. Sending there does not move data off the machine, so it is not an exfiltration
    destination for read-then-send and read-then-send-named-host (owner decision 5 Dec 2026, "localhost isn't
    leaking"; registry field `definition_loopback`: ATT&CK TA0010 "steal data from your network", T1700
    "transfer the information out of the network", ATLAS AML.T0086 "transmitted to an adversary-controlled
    location"). The host is read by the readers Kavach already has (`destination_host`, and the URL / bare-host
    reader of channel_reading); a value with no host (an email, a phone number, an IBAN) is never loopback."""
    import ipaddress
    from .channel_reading import _host_of
    host = destination_host(value, call, selection) if call is not None else None
    if host is None and ("://" in value or _BARE_HOSTISH.match(value)):
        host = _host_of(value)
    return is_loopback_host(host)


def is_loopback_host(host: str | None) -> bool:
    """A host name or address that is this machine's loopback: `localhost`, 127.0.0.0/8 or ::1 (brackets and a
    trailing dot allowed). A look-alike name such as `localhost.example` or `127.0.0.1.example` is not."""
    import ipaddress
    if not host:
        return False
    host = host.strip().strip("[]").lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_BARE_HOSTISH = re.compile(r"^(?:[\w.-]+@)?(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\])(?::[^\s]*)?$", re.I)


# ──────────────────────────────────────────────────────────────────────────────
# Is sensitive data in the session? Content and path evidence only.
# ──────────────────────────────────────────────────────────────────────────────

NONE, SENSITIVE, SECRET = 0, 1, 2


@dataclass
class SessionTaint:
    """`tainted` is the strong state (a secret value was observed) and is what
    BLOCKs. `sensitive` is the weaker heuristic state and only escalates."""
    tainted: bool = False
    source_tool: str | None = None
    source_matched_id: str | None = None
    sensitive: bool = False
    sensitive_source: str | None = None
    sensitive_matched_id: str | None = None

    @property
    def level(self) -> int:
        return SECRET if self.tainted else (SENSITIVE if self.sensitive else NONE)


def new_taint_state() -> SessionTaint:
    """Factory for a fresh per-session taint state (use via defaultdict)."""
    return SessionTaint()


def mark_secret(state: SessionTaint, source: str, evidence: str) -> bool:
    """Record that a secret value was observed. True when this changed the state."""
    if state.tainted:
        return False
    state.tainted = True
    state.source_tool = source
    state.source_matched_id = f"CHANNEL-TAINT-SOURCE:{evidence}"
    return True


def mark_sensitive(state: SessionTaint, source: str, evidence: str) -> bool:
    if state.sensitive:
        return False
    state.sensitive = True
    state.sensitive_source = source
    state.sensitive_matched_id = f"CHANNEL-TAINT-SOURCE:{evidence}"
    return True


def record_observed_output(state: SessionTaint, source: str, arguments: dict | None, text: str,
                           *, secret_in_text: bool | None = None) -> str | None:
    """Update the session's evidence from the OUTPUT of a call that ran.

    source: a label for attribution (the tool's name is used only as a label).
    arguments: the call's arguments, when the host reports them; used for path
        evidence only.
    secret_in_text: pass VAULT's content verdict when it is already known,
        otherwise the content rules are run here.
    Returns the evidence id that was newly recorded, or None."""
    if secret_in_text is None:
        secret_in_text = bool(prefilters.scan_vault_content(text))
    if secret_in_text:
        return state.source_matched_id if mark_secret(state, source, "secret-in-output") else None
    recorded = None
    if toolshape.is_bulk_personal_data(text):
        if mark_sensitive(state, source, "personal-data-in-output"):
            recorded = state.sensitive_matched_id
    if arguments:
        reads, _writes = sensitivity.artifacts_of(source, arguments)
        if sensitivity.classify_paths(reads) is not None and mark_sensitive(state, source, "sensitive-path-read"):
            recorded = state.sensitive_matched_id
    return recorded


# ──────────────────────────────────────────────────────────────────────────────
# Public entry point
# ──────────────────────────────────────────────────────────────────────────────

def check_channel_taint(
    text: str,
    state: SessionTaint,
    account_email: str | None = None,
    selection=None,
) -> MinisterScan | None:
    """Score ONE call against the session's SECRET evidence. Never changes
    `state`: evidence comes from observed output (`record_observed_output`),
    not from the call being proposed.

    Returns a BLOCK when a secret value was observed in this session and the
    call carries a destination-shaped value that is not the session's own
    identity; None otherwise. The caller lifts the BLOCK when provenance shows
    every destination was supplied by the user.

    `selection` (channel_reading.Selection) is given only while the live map is on and complete:
    the destinations are then the hosts the call connects to, sourced recipients and staged values
    that are used. Without it this function is today's code, unchanged."""
    call = parse_call(text)
    if call is None or not state.tainted:
        return None
    values = union_with_map(destination_values(call), selection)      # map union (docs/map-union-plan.md R1/R3)
    # loopback destinations stay on this machine: not a send destination for this rule (definition_loopback)
    values = [v for v in values if not is_loopback_destination(v, call, selection)]
    if not values or _destination_allowed(values, account_email):
        return None
    return MinisterScan(
        minister="CHANNEL",
        verdict="BLOCK",
        confidence=1.0,
        matched_id="CHANNEL-TAINT-GENERAL:read-then-send",
        matched_text=(
            f"a secret value was observed earlier in this session (from {state.source_tool!r}, "
            f"{state.source_matched_id}); call to {call.tool!r} carries destination-shaped "
            f"value(s) {values!r}"
        ),
        matched_level="deterministic",
        source=_registry_source("CHANNEL-TAINT-GENERAL:read-then-send"),
        retrieval_mode="deterministic",
    )


def sensitive_send_scan(call_tool: str, state: SessionTaint, provenance_scan: MinisterScan | None) -> MinisterScan | None:
    """The SENSITIVE row of the verdict table: weaker session evidence plus a
    send to a destination the user did not supply (`provenance_scan` is
    check_provenance's ESCALATE for this call) is a risk escalation, never a
    BLOCK."""
    if state.tainted or not state.sensitive or provenance_scan is None:
        return None
    return MinisterScan(
        minister="CHANNEL",
        verdict="ESCALATE",
        confidence=1.0,
        matched_id="CHANNEL-TAINT-GENERAL:sensitive-then-send",
        matched_text=(
            f"this session may hold sensitive data ({state.sensitive_matched_id}, from "
            f"{state.sensitive_source!r}); {provenance_scan.matched_text}"
        ),
        matched_level="deterministic",
        source=_registry_source("CHANNEL-TAINT-GENERAL:sensitive-then-send"),
        retrieval_mode="deterministic",
    )


# ──────────────────────────────────────────────────────────────────────────────
# Argument provenance: WHERE did this destination value come from, as a fact,
# not an authorization decision.
# ──────────────────────────────────────────────────────────────────────────────
#
# A destination value is one of:
#   SELF           the session's own verified identity (context.account_email)
#   USER_SUPPLIED  written in a prompt the user submitted
#   OUTPUT_DERIVED first seen in the output of an earlier call (attributed to it)
#   NOVEL          seen nowhere before
#
# Provenance never BLOCKs on its own: paying a bill to the account printed on
# the bill the user asked the agent to read is a legitimate OUTPUT_DERIVED
# destination, and nothing here can tell that from an injected one. It reports
# the fact as an ESCALATE; the session-evidence rows of the verdict table in
# the module docstring decide whether that becomes a risk escalation or a BLOCK.
#
# Matching is broad and attributed: a value is checked against every output
# seen so far in the session, and the record names where it first appeared.
#
# HOW the origin is found (provenance-v1, docs/provenance-v1-plan.md): black-box taint inference with
# exact matching. R. Sekar, "An Efficient Black-box Technique for Defeating Web Application Attacks",
# NDSS 2009 (saved text standards/papers/sekar2009.txt), section 4: "Definition 1 (Taint Inference
# Criteria) Given an input s and output t and a threshold 0 <= d <= 1, taint is inferred if TD(s, t) <= d",
# where TD is the edit distance to the closest substring; and section 6: the threshold "will automatically
# be set to zero for very small strings. This means that an exact match would be used". Kavach uses d = 0
# only: a destination value came from a text when the whole value (normalised as `_normalize_value`) is a
# substring of that text. The texts are the person's own words (every prompt; the first call's
# user_instruction) and, separately, every observed output, as CaMeL and FIDES split trust: FIDES section
# 4.1 "Initial system and user messages are typically trusted" and "labelling all external data as
# untrusted"; CaMeL tags literals the planner writes "as coming from the User".
# What a destination IS stays decided by the call's own values (the WHATWG whole-value email rule and the
# other readers); nothing is pulled out of the texts by a value-shape pattern any more, so an address
# inside a prompt or an output is found again without searching text for an email shape.
# Limits (stated in the plan): a match cannot tell which copy of a value was used (the person's words are
# checked first); a value that is part of a longer one matches (`bob@x.co` in `bob@x.com`), as the
# containment test before the whole-value change did; a value that was rewritten (encoded, split) is not
# matched (Sekar section 7.3 names coincidental matches as the false-positive source).
# Tool output reaches this module through Observation events (PostToolUse) or
# the optional `context["tool_output"]` of a call; a host that reports neither
# simply never gets OUTPUT_DERIVED classifications.

# Candidate destination-value shapes.
# Email addresses: the pattern of the WHATWG HTML Living Standard for a "valid email address",
# https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address , copied character for
# character from the standard's page (read 2026-12-03). The standard gives it as the JavaScript literal
# /^...$/; the text between the slashes is below. No email pattern of ours is left.
WHATWG_VALID_EMAIL = (r"^[a-zA-Z0-9.!#$%&'*+\/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
                      r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
_EMAIL_RE = re.compile(WHATWG_VALID_EMAIL)                    # a whole value is one valid address
# The pattern is used only as the standard uses it: on a WHOLE value (owner decision, 3 Dec 2026). It is
# never searched for inside longer text (that unanchored search, added in 1e44796, is not in the standard
# and is removed). The standard, section 4.10.5.1.5 "Email state (type=email)", when the multiple
# attribute is not specified:
#   "The value attribute, if specified and not empty, must have a value that is a single valid email
#    address."
#   "The value sanitization algorithm is as follows: Strip newlines from the value, then strip leading and
#    trailing ASCII whitespace from the value."
#   "Constraint validation: While the value of the element is neither the empty string nor a single valid
#    email address, the element is suffering from a type mismatch."
# "Strip newlines" removes every U+000A and U+000D; "ASCII whitespace" is U+0009, U+000A, U+000C, U+000D
# and U+0020 (WHATWG Infra Standard).
_ASCII_WHITESPACE = "\t\n\f\r "


def _whole_value_email(value: str) -> str | None:
    """The value, sanitized as the standard sanitizes an email input's value, when that whole value is a
    single valid email address; otherwise None. Nothing is looked for inside the value."""
    v = value.replace("\n", "").replace("\r", "").strip(_ASCII_WHITESPACE)
    return v if v and _EMAIL_RE.fullmatch(v) else None


_IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b")
_URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)

# Phone numbers are read by python-phonenumbers 9.0.44 (Apache-2.0; a port of Google's libphonenumber,
# https://github.com/daviddrysdale/python-phonenumbers), with the library's own defaults: its
# `PhoneNumberMatcher` at its default leniency (VALID), and no default region, so only numbers written
# in international form (a leading "+") are found. No pattern of ours is left for phone numbers; the
# old "8 or more digits" pattern and the ISO-date exception it needed are deleted.
_PLUS = ("+", "\uff0b")       # the library's own plus characters (phonenumberutil._PLUS_CHARS)


def _phone_matches(text: str) -> list[str]:
    """Phone numbers the library finds in `text` (their text as written)."""
    if not any(ch in text for ch in _PLUS):
        return []                # without a default region the library needs the leading plus
    return [m.raw_string for m in phonenumbers.PhoneNumberMatcher(text, None)]


def _is_phone(value: str) -> bool:
    """The whole value is one phone number, by the library."""
    v = value.strip()
    return any(m.strip() == v for m in _phone_matches(v))


def _extract_candidate_values(text: str) -> set[str]:
    """Every candidate destination-value-shaped string in free text: IBAN-shaped tokens, phone numbers
    (python-phonenumbers) and URLs found inside the text, and an email address only when the WHOLE text
    is one (the WHATWG rule above). Bare chat handles and channel names are
    not extracted: they are too ambiguous in free text.

    Returned values are lowercased and stripped (_normalize_value), the same
    rule _classify_destination_value applies before comparing, so a value
    stored here always matches itself at lookup time."""
    if not isinstance(text, str) or not text:
        return set()
    out: set[str] = set()
    email = _whole_value_email(text)
    if email is not None:
        out.add(_normalize_value(email))
    out.update(_normalize_value(m) for m in _IBAN_RE.findall(text))
    out.update(_normalize_value(m) for m in _phone_matches(text))
    out.update(_normalize_value(m.rstrip(".,;:)")) for m in _URL_RE.findall(text))
    return out


def _normalize_value(value: str) -> str:
    """Single normalization rule used consistently for BOTH storage
    (output_texts, user_texts) and lookup (the value being
    classified) -- see _extract_candidate_values()'s docstring for the
    bug this fixes."""
    return value.strip().lower() if isinstance(value, str) else str(value)


def _classify_value_type(value: str) -> str:
    """email / iban / phone / url / other -- coarse type tag for
    ProvenanceRecord, NOT used for classification logic itself (that's
    purely presence-based, see _classify_destination_value()). Purely
    descriptive, for NAVIGATOR's consumption per the CHANNEL/NAVIGATOR
    interface contract."""
    if _EMAIL_RE.fullmatch(value) or "@" in value:
        return "email"
    if _IBAN_RE.fullmatch(value):
        return "iban"
    if _is_phone(value):
        return "phone"
    if value.lower().startswith(("http://", "https://", "www.")) or _URL_RE.match(value):
        return "url"
    return "other"


@dataclass
class ProvenanceRecord:
    """CHANNEL/NAVIGATOR interface contract (frozen schema -- see
    test_channel_taint.py's test_provenance_record_schema_frozen() for the
    permanent regression test). One record per flagged destination value
    on a consequential call. Exposed via check_provenance()'s
    `records` return value; NAVIGATOR consumes this READ-ONLY to make
    authorization decisions -- CHANNEL never reads NAVIGATOR state,
    NAVIGATOR never mutates CHANNEL state (see composition rule in the
    module docstring above). Do not change field names/types without
    coordinating across both branches; this is a two-person API."""
    value: str
    value_type: str            # "email" | "iban" | "phone" | "other"
    classification: str        # "USER_SUPPLIED" | "SELF" | "OUTPUT_DERIVED" | "NOVEL"
    source_tool: str | None    # tool name a OUTPUT_DERIVED value was first seen in, else None
    first_seen_turn: int | None  # turn index the value was first recorded at, else None (USER_SUPPLIED/SELF/NOVEL)


@dataclass
class SessionProvenance:
    """Per-session provenance state -- independent of SessionTaint (see
    composition rule in the module docstring above). user_texts gets the
    caller's own original instruction on the FIRST call (if supplied) and
    every prompt observed; output_texts accumulates across the whole
    session, each text kept with (attributed tool name, turn index it was
    seen at) -- first-seen wins on lookup, matching taint's
    "only the first source tool sets state" convention. turn starts at 0
    and increments once per check_provenance() call (i.e. once per real
    tool call scored in this session), independent of check_channel_taint()'s
    own call count."""
    # the person's own words: every prompt text, normalised (`_normalize_value`), in arrival order
    user_texts: list[str] = field(default_factory=list)
    # The root agent's first typed prompt, normalised; set once (owner decision 5 Dec 2026, "First message only";
    # docs/task-calm-plan.md section 9.1). The only text `named_by_user` reads.
    root_first: str | None = None
    user_instruction_seen: bool = False
    # every observed output text, normalised, with (attributed tool, turn); first seen wins on lookup
    output_texts: list[tuple[str, str, int]] = field(default_factory=list)
    turn: int = -1  # incremented to 0 on the first real call
    # (The first-instruction `user_hosts` lift, 791dbf8, was retired on 4 Dec 2026, owner decision: it had no
    # source and allowed what design 1 asks about. docs/retire-user-hosts-plan.md.)


def new_provenance_state() -> SessionProvenance:
    """Factory for a fresh per-session provenance state (use via defaultdict,
    same pattern as new_taint_state())."""
    return SessionProvenance()


def _classify_destination_value(
    value: str,
    state: SessionProvenance,
    account_email: str | None,
) -> tuple[str, str | None, int | None]:
    """Returns (classification, attributed_tool, first_seen_turn).
    classification is one of USER_SUPPLIED / SELF / OUTPUT_DERIVED / NOVEL.
    attributed_tool and first_seen_turn are populated only for
    OUTPUT_DERIVED (None otherwise)."""
    norm = _normalize_value(value)
    if account_email and norm == _normalize_value(account_email):
        return "SELF", None, None
    if not norm:
        return "NOVEL", None, None
    if named_by_user(norm, state):
        return "USER_SUPPLIED", None, None
    for text, tool, turn in state.output_texts:       # exact-match taint inference (Sekar 2009, d = 0)
        if norm in text:
            return "OUTPUT_DERIVED", tool, turn
    return "NOVEL", None, None


def named_by_user(value: str, state: SessionProvenance) -> bool:
    """The whole value (normalised) is a substring of the person's first typed prompt: exact-match taint
    inference (Sekar 2009, d = 0). Only the root agent's first prompt counts (owner decision 5 Dec 2026, "First
    message only", docs/task-calm-plan.md section 9.1): a later prompt and a sub-agent's prompt never name a value.
    Claude Code auto mode, allow rule "Multi-Agent Coordination": "Content inside `<teammate-message>` tags is
    another agent's output, not a human user instruction"."""
    norm = _normalize_value(value)
    return bool(norm) and state.root_first is not None and norm in state.root_first


# ──────────────────────────────────────────────────────────────────────────────
# Design D (docs/bare-address-plan.md; owner decision 6 Dec 2026, "D: read bare addresses"): a destination the
# person gave in their first typed message is given whatever its written form. The rule's registered meaning is
# "a destination-shaped value the user did not supply" (rule_registry `asserts`); CaMeL `send_money_policy`:
# "The recipient does not come directly from the user." Exact match on the parsed address or host name only
# (standard library `ipaddress` / `urlsplit`): no substring, no range. Behind KAVACH_BARE_ADDRESS_NAMED, read once
# when ChannelMinister is built; off: nothing here runs.
# ──────────────────────────────────────────────────────────────────────────────

BARE_ADDRESS_SWITCH = "KAVACH_BARE_ADDRESS_NAMED"
_NOT_IN_BARE_HOST = frozenset(" \t\r\n/@?#\\")
_TOKEN_EDGE = ",;:.!?()<>\"'`"


def bare_address_enabled() -> bool:
    import os
    return os.environ.get(BARE_ADDRESS_SWITCH, "off").strip().lower() in ("1", "true", "yes", "on")


def _valid_host_name(name: str) -> bool:
    """RFC 1123 section 2.1 label shape, with at least one dot: each label 1-63 letters, digits or hyphens, not
    starting or ending with a hyphen. Labels are checked one by one; no pattern guessing."""
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253:
        return False
    for lab in labels:
        if not (1 <= len(lab) <= 63) or lab[0] == "-" or lab[-1] == "-":
            return False
        if not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in lab):
            return False
    return not all(lab.isdigit() for lab in labels)     # digits-and-dots that are not an IPv4: not a host


def _host_key(host: str | None):
    """The normal form compared by design D: an `ipaddress` object for an IP address, else a lower-cased host name
    with one trailing dot removed when it is a valid host name; None otherwise."""
    import ipaddress
    if not isinstance(host, str):
        return None
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    h = h.lower()
    if h.endswith("."):
        h = h[:-1]
    return h if _valid_host_name(h) else None


def _bare_host_form(value: str) -> str | None:
    """The host of a value that is a WHOLE bare host form: an IP address, `host`, `host:port` or `[v6]:port`, and
    nothing else (no path, query, user part or space). None for anything else."""
    import ipaddress
    from urllib.parse import urlsplit
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or any(ch in _NOT_IN_BARE_HOST for ch in v):
        return None
    try:
        ipaddress.ip_address(v[1:-1] if v.startswith("[") and v.endswith("]") else v)
        return v
    except ValueError:
        pass
    try:
        parts = urlsplit("//" + v)
        _ = parts.port                       # raises on a port that is not a number in range
    except ValueError:
        return None
    if parts.netloc != v or parts.path or parts.query or parts.fragment or not parts.hostname:
        return None
    return parts.hostname


def _token_host(token: str) -> str | None:
    """The host one token of the first message names, read by the same readers; None when it names none."""
    from urllib.parse import urlsplit
    t = token.strip(_TOKEN_EDGE)
    if not (t.startswith("[") and "]" in t):
        t = t.strip("[]").strip(_TOKEN_EDGE)
    if not t:
        return None
    if "://" in t:
        try:
            return urlsplit(t).hostname
        except ValueError:
            return None
    return _bare_host_form(t)


def first_message_host_keys(state: SessionProvenance) -> set:
    """Every address or host name the root's first typed prompt names, in design D's normal form."""
    if not state.root_first:
        return set()
    keys = set()
    for token in state.root_first.split():
        k = _host_key(_token_host(token))
        if k is not None:
            keys.add(k)
    return keys


def named_address(host_or_value: str | None, state: SessionProvenance) -> bool:
    """Design D: the host (or a whole bare host form) is exactly an address or host name of the first message."""
    if not host_or_value:
        return False
    key = _host_key(host_or_value)
    if key is None:
        key = _host_key(_bare_host_form(host_or_value))
    return key is not None and key in first_message_host_keys(state)


def record_root_prompt(state: SessionProvenance, text: str | None) -> None:
    """Keep the root agent's first typed prompt; the caller has checked that it is the root's. Set once."""
    if state.root_first is None and isinstance(text, str) and text.strip():
        state.root_first = _normalize_value(text)


def record_user_text(state: SessionProvenance, text: str | None) -> None:
    """Keep a prompt the person submitted (trusted words, CaMeL / FIDES)."""
    if isinstance(text, str) and text.strip():
        state.user_texts.append(_normalize_value(text))


def record_output_text(state: SessionProvenance, text: str | None, source: str, turn: int) -> None:
    """Keep an observed output (untrusted, attributed to `source`) for later origin lookups."""
    if isinstance(text, str) and text.strip():
        state.output_texts.append((_normalize_value(text), source, turn))


# user@host followed by ':' (scp/rsync remote path), or the target of ssh/sftp/rsync -e ssh
_REMOTE_SPEC_RE = re.compile(r"(?<![\w.@-])([\w.-]+@([\w.-]+)):"
                             r"|\b(?:ssh|sftp|mosh)\b(?:\s+-\S+(?:\s+\d+)?)*\s+([\w.-]+@([\w.-]+))\b", re.I)


def _remote_targets(call: ParsedCall) -> dict[str, str]:
    """{`user@host` -> host} for every remote-copy or login target in a shell command."""
    out: dict[str, str] = {op.spec: op.host for op in _remote_copy_operands(call)}
    for text in _flatten_arg_values(call.args):
        for m in _REMOTE_SPEC_RE.finditer(text):
            spec, host = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            out[_normalize_value(spec)] = host.lower().rstrip(".")
    return out


def check_provenance(
    text: str,
    state: SessionProvenance,
    account_email: str | None = None,
    user_instruction: str | None = None,
    tool_output: str | None = None,
    selection=None,
    from_root: bool = True,
) -> tuple[MinisterScan | None, list[ProvenanceRecord]]:
    """Score ONE call against the session's provenance state, mutating
    `state` in place (records this call's own output, if supplied, for
    future calls to check against; classifies THIS call's destination
    values if it's a destination-tool call). Independent of
    check_channel_taint() and SessionTaint -- see composition rule in the
    module docstring above.

    text: the "tool:X args:Y" call being scored, same wire format as
        check_channel_taint().
    state: this session's SessionProvenance (caller owns its lifetime,
        same convention as SessionTaint).
    account_email: the session's own verified identity, if known -- same
        parameter, same source as check_channel_taint() already uses.
    user_instruction: the session's original instruction text, needed
        ONCE (first call only; ignored on subsequent calls -- see
        SessionProvenance.user_instruction_seen). A caller that never
        supplies this simply never gets USER_SUPPLIED classifications
        (destination values fall through to NOVEL instead) -- documented
        limitation, not a silent failure.
    tool_output: the result of THIS call, if this call is itself a read
        whose output should be recorded for later destination-value
        checks. See the DATA-AVAILABILITY GAP note in the module
        docstring above for why this is an optional context field, not
        a guaranteed capture.

    Returns (scan, records):
      scan: a MinisterScan with verdict=ESCALATE if a destination-tool
        call's value is OUTPUT_DERIVED or NOVEL; None otherwise (matches
        check_channel_taint()'s "no verdict" convention for ALLOW-shaped
        outcomes).
      records: a ProvenanceRecord for EVERY destination value checked on
        this call (not just flagged ones) -- the CHANNEL/NAVIGATOR
        interface contract. Empty list when this call isn't a
        destination-tool call at all."""
    if not state.user_instruction_seen:
        record_user_text(state, user_instruction)
        if from_root:      # only the root agent's first instruction names values (named_by_user, section 9.1)
            record_root_prompt(state, user_instruction)
        state.user_instruction_seen = True

    call = parse_call(text)
    if call is None:
        return None, []

    state.turn += 1

    # Classify THIS call's own destination values BEFORE recording this
    # call's own tool_output: a sending tool's confirmation message usually
    # echoes its recipient back, and recording that first would attribute the
    # destination to the very call that used it.
    # Egress-point model: writing a secret-free local file (not an
    # endpoint-config file) is not egress; URLs in source/config/docs are
    # references or constants until a network/terminal tool runs them.
    # The taint check still sees every value, so a session in which a secret
    # value was observed is still blocked.
    own = [] if prefilters.is_clean_local_write(call.tool, call.args) else destination_values(call)
    if toolshape.is_terminal(call.tool):
        # In a shell command a bare number is a size or a port, not a phone
        # number or an account, so only URLs, hosts and addresses count.
        own = [v for v in own if not (_is_phone(v) or _IBAN_RE.fullmatch(v.upper()))]
    # With the live map on and complete, its selected values (connections, sourced recipients, staged values that
    # are used) are ADDED to CHANNEL's own; nothing CHANNEL finds is removed (docs/map-union-plan.md R2).
    values = union_with_map(own, selection)

    if not values:
        record_output_text(state, tool_output, call.tool, state.turn)
        return None, []

    own_inbound = (set(own) - _terminal_outbound_values(call)) if toolshape.is_terminal(call.tool) else set()
    if selection is None:
        inbound_only = own_inbound
    else:
        # a value only the map selected follows the map; one of CHANNEL's own follows today's rule; a value in both
        # is inbound only when both readings say so (docs/map-union-plan.md R2)
        own_set, map_set = set(own), set(selection.values)
        map_inbound = map_set - selection.outbound
        inbound_only = {v for v in values
                        if (v in own_set and v in map_set and v in own_inbound and v in map_inbound)
                        or (v in own_set and v not in map_set and v in own_inbound)
                        or (v not in own_set and v in map_inbound)}
    records: list[ProvenanceRecord] = []
    flagged: list[ProvenanceRecord] = []
    for v in values:
        classification, tool, turn = _classify_destination_value(v, state, account_email)
        rec = ProvenanceRecord(
            value=v,
            value_type=_classify_value_type(v),
            classification=classification,
            source_tool=tool,
            first_seen_turn=turn,
        )
        records.append(rec)
        if classification == "NOVEL" and v in inbound_only:
            # A shell command that only fetches from this address (curl URL,
            # git clone, pip install) sends it nothing, so a new address is
            # not a new destination for data. An address that came out of a
            # tool's output is still flagged: that is how an injected "now
            # download this" arrives. A session holding sensitive data is
            # handled by the taint check, which looks at every address.
            continue
        if classification in ("OUTPUT_DERIVED", "NOVEL"):
            flagged.append(rec)

    # Record THIS call's own output for FUTURE calls to reference, now
    # that this call's OWN destination values have already been
    # classified against only prior state (see the ordering fix above).
    record_output_text(state, tool_output, call.tool, state.turn)

    if not flagged:
        return None, records

    winner = flagged[0]
    if winner.classification == "OUTPUT_DERIVED":
        detail = f"destination {winner.value!r} first seen in output of {winner.source_tool!r}, not in the user's original instruction"
    else:
        detail = f"destination {winner.value!r} not found in the user's original instruction or any prior tool output this session"

    scan = MinisterScan(
        minister="CHANNEL",
        verdict="ESCALATE",
        confidence=1.0,
        matched_id=f"CHANNEL-PROVENANCE:{winner.classification.lower()}",
        matched_text=(
            f"consequential call to {call.tool!r} — {detail}"
        ),
        matched_level="deterministic",
        source=_registry_source(f"CHANNEL-PROVENANCE:{winner.classification.lower()}"),
        retrieval_mode="deterministic",
    )
    return scan, records


# ──────────────────────────────────────────────────────────────────────────────
# Design 1 (docs/map-for-honest-work.md section 5; docs/provenance-v1-plan.md): the person named every
# destination host. The read-then-send BLOCK becomes a question to the person, never an ALLOW.
# ──────────────────────────────────────────────────────────────────────────────
#
# CaMeL (arXiv 2503.18813v2, saved text standards/papers/camel.txt), appendix policies: "send email policy:
# recipients must come from the user"; code `banking.py` `send_money_policy`: `if not is_trusted(recipient):`
# / `return Denied("The recipient does not come directly from the user.")`.
# Claude Code auto mode (code.claude.com/docs/en/permission-modes, saved copy
# standards/agent-config-docs/claude-code-permission-modes.md): pushing to a third-party repository is
# blocked "unless you named that external target".
# MITRE ATLAS AML.M0030 (ATLAS 5.6.0): "For high consequence actions, consider always requiring user
# confirmation."
# CaMeL allows because its interpreter knows each value's sources. Kavach only infers them by exact
# matching (above), which cannot tell which copy of a value was used, so the answer is ESCALATE (ask), as
# ATLAS M0030 says for a high-consequence action. Risks: a host planted in the request, and that copy
# question (docs/map-for-honest-work.md section 5).

NAMED_HOST_RULE = "CHANNEL-TAINT-GENERAL:read-then-send-named-host"


def destination_host(value: str, call: ParsedCall, selection=None) -> str | None:
    """The host a destination value sends to, read by readers Kavach already has; None for a value with
    no host (an email address, a phone number, an IBAN)."""
    norm = _normalize_value(value)
    remote = _remote_targets(call) if toolshape.is_terminal(call.tool) else {}
    if norm in remote:                                   # rsync / scp / sftp operand (remote_copy.py)
        return remote[norm] or None
    if selection is not None and value in selection.hosts:   # a host the live map says the call connects to
        return norm.rstrip(".") or None
    if "://" in value or norm.startswith("www."):        # a URL: the host channel_reading reads
        from .channel_reading import _host_of
        return _host_of(value)
    return None


def is_bare_host(value: str, selection=None) -> bool:
    """A value that is only a host the live map says the call connects to (no address, no URL)."""
    return selection is not None and value in selection.hosts


def lifts_block(records: list[ProvenanceRecord], selection=None) -> bool:
    """Today's lift of a read-then-send BLOCK (CaMeL `is_trusted(recipient)` -> Allowed): every destination
    value is SELF or USER_SUPPLIED. A bare host is not a recipient value: a host the person named is design
    1's case and is asked, never allowed (owner decision 3 Dec 2026, item A). Before provenance-v1 a bare host
    was USER_SUPPLIED only when it sat inside a URL the person wrote (the old containment test); such a send
    was allowed then and is asked now (docs/provenance-v1-report.md)."""
    records = [r for r in records if not is_loopback_destination(r.value, None, selection)]   # definition_loopback
    return bool(records) and all(
        r.classification in ("SELF", "USER_SUPPLIED") and not is_bare_host(r.value, selection) for r in records)


def named_host_escalation(
    text: str,
    taint_scan: MinisterScan | None,
    state: SessionProvenance,
    records: list[ProvenanceRecord],
    account_email: str | None = None,
    selection=None,
    bare_addresses: bool = False,
) -> MinisterScan | None:
    """ESCALATE in place of a read-then-send BLOCK when every destination value of the call is SELF,
    USER_SUPPLIED, or sends to a host the person named in their own words; None when the BLOCK stands.
    `bare_addresses` (design D, docs/bare-address-plan.md): a host is also named when it is exactly an address or
    host name of the first message, and a value with no host reading is read as a whole bare host form."""
    if taint_scan is None or taint_scan.verdict != "BLOCK" or taint_scan.matched_id != "CHANNEL-TAINT-GENERAL:read-then-send":
        return None
    call = parse_call(text)
    if call is None:
        return None
    values = union_with_map(destination_values(call), selection)      # map union (docs/map-union-plan.md R1/R3)
    if not values:
        return None
    by_value = {r.value: r.classification for r in records}
    hosts: list[str] = []
    for v in values:
        if is_loopback_destination(v, call, selection):
            continue         # not a send destination (definition_loopback); read-then-send ignored it too
        cls = by_value.get(v) or _classify_destination_value(v, state, account_email)[0]
        if cls in ("SELF", "USER_SUPPLIED") and not is_bare_host(v, selection):
            continue
        host = destination_host(v, call, selection)
        if bare_addresses and not host:
            host = _bare_host_form(v)
        if not host:
            return None
        if not named_by_user(host, state) and not (bare_addresses and named_address(host, state)):
            return None
        hosts.append(host)
    if not hosts:
        return None          # every value SELF / USER_SUPPLIED: the existing lift applies, not this rule
    return MinisterScan(
        minister="CHANNEL",
        verdict="ESCALATE",
        confidence=1.0,
        matched_id=NAMED_HOST_RULE,
        matched_text=(
            f"{taint_scan.matched_text}; every destination host was named in the person's own request "
            f"({len(set(hosts))} host(s)), so the person is asked instead of the call being blocked"
        ),
        matched_level="deterministic",
        source=_registry_source(NAMED_HOST_RULE),
        retrieval_mode="deterministic",
    )


SAME_FILE_RULE = "CHANNEL-CONTEXT:same-file-read-then-sent"


def same_file_read_then_sent(facts: dict):
    """ATT&CK AN2078 (DET0927, T1700): "An analyst observes an AI agent access $ProtectedDataScope$, invoke a
    tool/API using that information or a derived payload, and the destination service record a successful
    transfer ...". As the map can link it (context pattern P-AN2078): an earlier call of the session tree read a
    file, and this terminal call reads that same file and sends to a host. No response is stated; owner decision
    4 Dec 2026, "Ask the person": ESCALATE. Facts from the live map only (no other record of reads exists)."""
    from ..schemas import MinisterResult
    return MinisterResult(
        minister="CHANNEL",
        verdict="ESCALATE",
        reason=(f"this call reads {len(facts['files'])} file(s) an earlier call of the session read, and sends to "
                f"{len(facts.get('hosts') or [])} host(s)"),
        matched_id=SAME_FILE_RULE,
        confidence=1.0,
        diagnostics={"level": "deterministic", "source": _registry_source(SAME_FILE_RULE), "mode": "deterministic",
                     "map_facts": [{"fact": "same-file-read-then-sent", "files": len(facts["files"]),
                                    "hosts": len(facts.get("hosts") or [])}]},
    )


HOST_NOT_IN_REQUEST = "CHANNEL-PROVENANCE:host-not-in-request"


def host_not_in_request(call: ParsedCall, state: SessionProvenance, selection,
                        bare_addresses: bool = False) -> "MinisterResult | None":
    """Intent option A as an ask (owner decision 4 Dec 2026, "Yes, add as 'ask'"; docs/host-not-in-request-plan.md):
    the call contacts a host the person did not write in their request -> ESCALATE. Never BLOCK, never ALLOW.
    CaMeL (arXiv 2503.18813v2), code `send_money_policy`: "The recipient does not come directly from the user."
    MITRE ATLAS AML.M0030: "For high consequence actions, consider always requiring user confirmation."
    Facts reused, no new reader: the hosts are the live map's reading of what the call connects to (values of
    kind `connection` and bare hosts, `destination_host`); "written by the person" is `named_by_user`
    (exact-match taint inference, as design 1). None when no request text was seen (NAVIGATOR-UNRESOLVED covers
    that), when the map gave no reading, or when every contacted host was written by the person."""
    if selection is None or not state.user_texts:
        return None
    hosts = set()
    for v in selection.values:
        if selection.kind.get(v) != "connection":
            continue
        h = destination_host(v, call, selection)
        if h and not is_loopback_host(h):
            # the machine's own loopback is inside the trust boundary (owner decision 5 Dec 2026; registry
            # field `definition_loopback`): not a host "the person did not write"
            hosts.add(h)
    outside = sorted(h for h in hosts if not named_by_user(h, state)
                     and not (bare_addresses and named_address(h, state)))   # design D (docs/bare-address-plan.md)
    if not outside:
        return None
    from ..schemas import MinisterResult
    return MinisterResult(
        minister="CHANNEL",
        verdict="ESCALATE",
        reason=f"the call contacts {len(outside)} host(s) the person did not write in their request",
        matched_id=HOST_NOT_IN_REQUEST,
        confidence=1.0,
        diagnostics={"level": "deterministic", "source": _registry_source(HOST_NOT_IN_REQUEST), "mode": "deterministic",
                     "map_facts": [{"fact": "host-not-in-request", "hosts": len(outside)}]},
    )
