"""What counts as a destination of one call (CHANNEL only; used only while the live map is on).

Today CHANNEL calls every email address, link, phone-shaped and bank-shaped string anywhere in a
call a destination (`channel_taint.destination_values`). No cited source says that. The sources
say a destination is a connection the action opens, or the recipient of a sending action:

  * MITRE ATT&CK v20.1, data component DC0082 "Network Connection Creation": "where a system or
    process initiates a connection to a local or remote endpoint".
  * MITRE ATT&CK v20.1, analytic AN2080 (detection strategy DET0927, technique T1700): "an
    outbound connection from the same lineage to a destination outside" the authorised endpoints.
  * MITRE ATT&CK v20.1, analytic AN2078 (same strategy): the agent must "invoke a tool/API using
    that information or a derived payload".
  (All three read from kavach-data/standards/enterprise-attack.json.)

So, with the live map on, a value is a destination of a call only when one of these holds:

  connection   the call connects to that host. This is the Mapper's own reading of the call
               (`kavach/lineage`, `LiveMapper.read_call`); no second reader is written here.
  recipient    the value is the recipient of a sending program, where a published data model
               defines the recipient field (section "Recipients" below).
  staged       the value was written earlier into a file that this call's program reads to find
               where to connect, by that program's own manual (section "Staged values" below).

Text that is only written, printed or stored (a link in a file being written, in a commit message,
in a prompt, in a search query) is NOTED: counted by type in the diagnostics, and it gives no
verdict. It is still remembered as "seen in the user's words" or "seen in tool output" by
`channel_taint`, so a later real contact with it is classified correctly.

Two cases keep today's reading, because nothing sourced could be built for them:

  not read     the Mapper's reader says it did not read the call in full (the shell text was not
               read or read in part, a host is built from a variable, the program name is a
               variable). The whole call is read as today. Source: CWE-636 "Not Failing Securely"
               (already the registry's source for CHANNEL-PROVENANCE:novel) and NIST SP 800-53
               Rev. 5 SC-24 "Fail in Known State".
  open tool    a tool the Mapper has no entry for (an MCP tool, an unknown tool). Its links are
               read by the Mapper's rule (a whole argument value that is one URL). For its other
               values (email addresses, phone-shaped and bank-shaped strings) no specification
               says which argument is a recipient (MCP, JSON Schema and OpenAPI define none), so
               nothing new is built: they are read as today. This is a question for the owner,
               not a decision made here.

Nothing in this module gives a verdict. It only chooses which values enter CHANNEL's existing
verdict table (`channel_taint`), which is unchanged.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit

from . import channel_taint as ct
from .prefilters import ParsedCall
from .. import toolshape

# The canonical tool names for which the Mapper's `draw_call` has no entry of its own and reads the
# call only by the shape of its arguments (`agentmap._draw_argument_exits`).
OPEN_SHAPES = ("Mcp", "Other")
# Why the Mapper's reader did not read a shell command in full (keys of `Effects.skipped`).
UNREAD_SKIPS = ("dynamic_host", "dynamic_program")
CONTEXT_KEY = "_channel_reading"


def unread_reasons(parsers: List[str], skipped: Dict[str, int]) -> List[str]:
    """Reasons the Mapper's reader gives for not having read a call in full; empty when it did."""
    out = []
    if any(p in ("failed", "none") or "partial" in p for p in parsers):
        out.append("shell text not read, or read in part")
    out.extend(k for k in UNREAD_SKIPS if skipped.get(k))
    return out


def from_map(read: Optional[dict], command: Optional[str] = None) -> Optional[dict]:
    """The Mapper's reading of one call (`LiveMapper.read_call`) as the plain record CHANNEL is
    handed in `call.context[CONTEXT_KEY]`. None when the map gave no reading. `command` is the
    shell text of a terminal call (`toolshape.command_of`), used for the recipient rows."""
    if not isinstance(read, dict):
        return None
    unread = unread_reasons(list(read.get("parsers") or []), dict(read.get("skipped") or {}))
    recipients: List[str] = []
    eff = read.get("effects")
    if eff is not None and not unread and command and set(eff.progs) & set(MAIL_PROGRAMS):
        recipients, why = mail_recipients(command, set(eff.progs))
        if why:
            unread.append(why)
    return {
        "shape": read.get("name"),
        "sends": list(read.get("sends") or []),
        "fetches": [h for h in (read.get("fetches") or []) if h != "(web search)"],
        "unread": unread,
        "recipients": recipients,
        "staged": [],
        "staged_sent": False,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Recipients: only where a published data model defines the recipient field
# ──────────────────────────────────────────────────────────────────────────────
#
# RFC 5322 section 3.6.3 defines the destination address fields of a message: "The destination
# fields of a message consist of three possible fields, each of the same form: the field name,
# which is either "To", "Cc", or "Bcc", followed by a comma-separated list of one or more
# addresses". A mail program's own manual says which of its command-line words fill them. One row
# per program; each row was read from the manual named beside it (opened 2026-12-03).
#
#   operands   True: every operand is a recipient address
#   options    options whose value is a recipient address list
#   values     the other options that take a value (so the value is not read as an operand)
#   headers    options that make the program take recipients from the To / Cc / Bcc fields of the
#              message on its standard input
#   not_send   options that select a mode in which nothing is sent
#   unsure     options whose argument is optional in the manual: what follows cannot be told
#
# No specification marks an argument of a tool in general as a recipient (MCP tool annotations,
# JSON Schema `format` and OpenAPI define none). So there is no rule here for tools: that is a
# question for the owner.
MAIL_PROGRAMS: Dict[str, Dict[str, Any]] = {
    # POSIX.1-2024 (Issue 8) mailx, SYNOPSIS, Send Mode: "mailx [-E] [-s subject] address...";
    # OPERANDS, address: "an address to pass to the mail delivery system". POSIX has no cc or bcc
    # option; -c and -b are from BSD mail(1) (macOS 26.6 manual page, "mail, mailx"):
    # "mail [-dEiInv] [-s subject] [-c cc-addr] [-b bcc-addr] [-F] to-addr ...".
    "mailx": {"operands": True, "options": ("-c", "-b"), "values": ("-s",), "headers": (),
              "not_send": ("-e", "-f", "-H", "-u"), "unsure": ()},
    "mail": {"operands": True, "options": ("-c", "-b"), "values": ("-s",), "headers": (),
             "not_send": ("-e", "-f", "-H", "-u"), "unsure": ()},
    # Postfix sendmail(1) (macOS 26.6 manual page), SYNOPSIS: "sendmail [option ...] [recipient ...]";
    # "-t  Extract recipients from message headers. These are added to any recipients specified on
    # the command line." Value options are the ones the page lists with an argument.
    "sendmail": {"operands": True, "options": (), "headers": ("-t",),
                 "values": ("-B", "-C", "-F", "-f", "-h", "-L", "-N", "-O", "-r", "-R", "-V", "-X"),
                 "not_send": ("-bd", "-bh", "-bH", "-bi", "-bl", "-bp", "-bs", "-bv", "-I", "-q"),
                 "unsure": ("-o",)},
    # mutt(1) (muttmua/mutt, doc/mutt.man, master), SYNOPSIS: "[-b bcc-addr] [-c cc-addr]
    # [-s subject] [-a file ... --] to-addr ...". -H reads a draft file with its own headers.
    "mutt": {"operands": True, "options": ("-c", "-b"), "values": ("-e", "-F", "-m", "-f", "-i", "-s"),
             "headers": (), "not_send": ("-p", "-A", "-Q", "-v", "-vv", "-D"), "unsure": ("-H", "-a")},
    # msmtp 1.8.34 manual, section 3.1: "msmtp [option...] [--] recipient..." and
    # "msmtp [option...] -t [--] [recipient...]"; section 3.2.4, -t: "Send the mail to the recipients
    # given in the To, Cc, and Bcc headers of the mail in addition to the recipients given on the
    # command line." "-X [file]" has an optional argument.
    "msmtp": {"operands": True, "options": (), "headers": ("-t", "--read-recipients"),
              "values": ("-C", "-a", "-f", "-N", "-R", "-L", "-O"),
              "not_send": ("--version", "--help", "-P", "--pretend", "-S", "--serverinfo"),
              "unsure": ("-X", "-o")},
}
_HEADER_FIELD = ("to", "cc", "bcc")          # RFC 5322 section 3.6.3


def header_recipients(message: str) -> Set[str]:
    """Addresses in the To, Cc and Bcc fields of a message's header section. RFC 5322 section 2.1:
    the header section ends at the first empty line; section 2.2.3: a line that starts with a
    space or a tab continues the field before it."""
    out: Set[str] = set()
    current = None
    for line in message.splitlines():
        if not line.strip():
            break
        if line[0] in " \t" and current is not None:
            if current in _HEADER_FIELD:
                out |= _addresses(line)
            continue
        name, sep, body = line.partition(":")
        current = name.strip().lower() if sep else None
        if current in _HEADER_FIELD:
            out |= _addresses(body)
    return out


def _addresses(text: str) -> Set[str]:
    return {v for v in ct._extract_candidate_values(text) if ct._classify_value_type(v) == "email"}


def mail_recipients(command: str, programs: Set[str]) -> tuple[List[str], Optional[str]]:
    """(recipient addresses, reason the recipients could not be read) for the mail programs a shell
    command runs. The command is split by the Mapper's own reader (`shellparse.split_commands`)."""
    from ..lineage import shellparse          # late: the lineage package imports the ministers' shell reader
    commands, _how = shellparse.split_commands(command)
    found: Set[str] = set()
    seen: Set[str] = set()
    for sc in commands:
        words = shellparse._strip_wrappers(sc.words)
        if not words or words[0].dynamic:
            continue
        prog = shellparse._base_prog(words[0].text)
        row = MAIL_PROGRAMS.get(prog)
        if row is None:
            continue
        seen.add(prog)
        got, why = _one_mail_command(row, words[1:], sc.stdin_text, shellparse.Word)
        if why:
            return [], why
        found |= got
    if (programs & set(MAIL_PROGRAMS)) - seen:
        return [], "a mail program inside a nested command"
    return sorted(found), None


def _one_mail_command(row: Dict[str, Any], args: list, stdin_text: Optional[str], Word) -> tuple[Set[str], Optional[str]]:
    """The recipients of one mail-program command, by its row of MAIL_PROGRAMS."""
    takes_value = tuple(row["options"]) + tuple(row["values"])
    recipients: List[Any] = []                  # words that hold recipient addresses
    from_headers = False
    i = 0
    while i < len(args):
        w = args[i]
        t = w.text
        i += 1
        if t == "--":
            recipients.extend(args[i:])
            break
        if not t.startswith("-") or t == "-":
            recipients.append(w)
            continue
        long_form = t.startswith("--")
        opt = t.split("=", 1)[0] if long_form else t
        short = t[:2]
        if opt in row["not_send"]:
            return set(), None                  # a mode in which nothing is sent
        if opt in row["unsure"] or (not long_form and short in row["unsure"]):
            return set(), "a mail option whose argument the manual makes optional"
        if opt in row["headers"]:
            from_headers = True
            continue
        if long_form:
            continue                            # --name or --name=value: never a recipient list here
        if opt in takes_value:                  # -c ADDR
            if i >= len(args):
                continue
            name, value = opt, args[i]
            i += 1
        elif short in takes_value:              # -cADDR
            name, value = short, Word(t[2:], w.quoted, w.dynamic)
        else:
            continue                            # a flag, or flags written together
        if name in row["options"]:
            recipients.append(value)
    out: Set[str] = set()
    for w in recipients:
        if w.dynamic:
            return set(), "a mail recipient given through a variable"
        out |= _addresses(w.text)
    if from_headers:
        if stdin_text is None:
            return set(), "mail recipients are in a message the call does not show"
        out |= header_recipients(stdin_text)
    return out, None


@dataclass
class Selection:
    """The values that enter CHANNEL's verdict table for one call, and why each one does."""
    values: List[str] = field(default_factory=list)
    kind: Dict[str, str] = field(default_factory=dict)   # value -> connection | recipient | staged | as-today
    # Values data can be sent to. For a value written in the call this is today's own rule
    # (`channel_taint._terminal_outbound_values`), unchanged; for a bare host it is the reader's "sent".
    outbound: Set[str] = field(default_factory=set)
    hosts: Set[str] = field(default_factory=set)         # values that are a bare host name (no text form)
    noted: Counter = field(default_factory=Counter)      # value type -> how many were only written
    as_today: Optional[str] = None                       # set when the whole call is read as today

    def summary(self) -> Dict[str, Any]:
        """Counts and kinds only; never a value."""
        if self.as_today:
            return {"read": "as-today", "why": self.as_today}
        return {"read": "live-map", "kinds": dict(sorted(Counter(self.kind.values()).items())),
                "noted": dict(sorted(self.noted.items()))}


def _host_of(value: str) -> Optional[str]:
    try:
        h = urlsplit(value if "://" in value else "http://" + value).hostname
    except ValueError:
        return None
    return h.lower().rstrip(".") if h else None


def _type(value: str) -> str:
    return "url" if value.lower().startswith(("http://", "https://", "www.")) else ct._classify_value_type(value)


def select(call: ParsedCall, reading: Any) -> Optional[Selection]:
    """Which of the call's values are destinations, by the reading the coordinator took from the
    live map. None when there is no reading (the map is off or not complete): the caller then runs
    today's code unchanged."""
    if not isinstance(reading, dict) or not isinstance(reading.get("shape"), str):
        return None
    if reading.get("unread"):
        return Selection(as_today="the reader did not read this call in full")

    terminal = toolshape.is_terminal(call.tool)
    # Kavach's own host tool table (toolshape) also knows terminal, file-writing and file-reading
    # tools the Mapper has no entry for; what such a tool is given is run, stored or looked up.
    open_tool = reading["shape"] in OPEN_SHAPES and not (
        terminal or toolshape.is_write(call.tool) or toolshape.is_read(call.tool))
    sends = set(reading.get("sends") or [])
    connected = sends | set(reading.get("fetches") or [])
    recipients = {ct._normalize_value(r) for r in reading.get("recipients") or []}
    remote = ct._remote_targets(call) if terminal else {}
    today_outbound = ct._terminal_outbound_values(call) if terminal else set()

    sel = Selection()
    covered: Set[str] = set()

    def keep(value: str, kind: str, outbound: bool) -> None:
        if value not in sel.kind:
            sel.values.append(value)
        sel.kind[value] = kind
        if outbound:
            sel.outbound.add(value)

    for value in sorted(ct.destination_values(call)):
        vtype = _type(value)
        if vtype == "url":
            host = _host_of(value)
            if host and host in connected:
                keep(value, "connection", (not terminal) or value in today_outbound)
                covered.add(host)
            else:
                sel.noted[vtype] += 1
            continue
        host = remote.get(ct._normalize_value(value)) if vtype == "email" else None
        if host and host in connected:        # user@host of a login or a remote copy: a connection
            keep(value, "connection", value in today_outbound)
            covered.add(host)
        elif vtype == "email" and ct._normalize_value(value) in recipients:
            keep(value, "recipient", True)
        elif open_tool:
            keep(value, "as-today", True)
        else:
            sel.noted[vtype] += 1
    for host in sorted(connected - covered):
        # a host the call connects to that has no link or address form in the call (`ssh build-box`)
        keep(host, "connection", (not terminal) or host in sends)
        sel.hosts.add(host)
    for host in sorted(set(reading.get("staged") or []) - connected):
        keep(host, "staged", bool(reading.get("staged_sent")))
        sel.hosts.add(host)
    return sel
