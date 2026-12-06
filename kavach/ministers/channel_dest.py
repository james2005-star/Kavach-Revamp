"""CHANNEL's one destination reader and the person's first message as whole values (new, 6 Dec 2026).

docs/new-channel-plan.md items X1, X2, X3, X5, X7. Nothing here gives a verdict; `channel_send` does.

What a destination is (ATT&CK v20.1 AN2080, the Linux analytic of T1700: "an outbound connection from the same
lineage to a destination outside $AuthorizedAIEndpoints$"; ATLAS AML.T0086: information "transmitted to an
adversary-controlled location (such as an inbox, document, or server)"), read only by readers built since 1 Dec:

  terminal call   the shell reader (kavach/lineage/shellparse.py, tree-sitter-bash, each program row from its
                  manual): `sends` are outbound, `fetches` are not (ATT&CK T1105 Ingress Tool Transfer: a download
                  brings files in); mail recipients by the RFC 5322 rows (channel_reading.mail_recipients);
                  rsync / scp / sftp operands (remote_copy.py, by their manuals); `/dev/tcp/host/port` and
                  `/dev/udp/host/port` paths (Bash Reference Manual 3.6 Redirections: "Bash attempts to open the
                  corresponding TCP socket"); the here-document text of a call that writes a file is written text.
  file write      the URLs of the written text (the Mapper's URL pattern `shellparse.URL_RE`), hosts tested by
                  `host_syntax`; whole tokens / Python string constants that are an IP address or `host:port`
                  (design D's whole-value reader, branch bare-address-named 5ec1cb7) are UNSURE: they may be an
                  address the program will contact, so they stop the lift, but never cause a verdict.
  other tool      an argument value that is, as a whole, one URL with a valid host or one WHATWG email.
  live map        its reading of the call (sends, fetches, recipients, staged hosts) is ADDED; it never removes
                  anything (owner decision 6 Dec 2026, "Use both readings").

A destination that exists but cannot be read (a host from a variable, a URL whose host is not a host, a mail
recipient in a variable, text handed to a tool no reader reads, a parse that failed) is recorded as UNREAD, never
as "no destination" (CWE-636 "Not Failing Securely").

The person's first message (X1, X2): kept by ChannelMinister (one store); here it is split into whole tokens and
each token read by the same readers (CaMeL: "Recipients must come from the user"; Sekar NDSS 2009 section 2: the
unit is a whole input value; section 6: for small strings "an exact match would be used"). Comparison is exact:
URL scheme and host case-folded, other parts exact (RFC 3986 section 6.2.2.1); email local part exact, domain
case-folded (RFC 5321 section 2.4); hosts by `host_syntax.host_key`. No substring test.
"""
from __future__ import annotations

import ast
import ipaddress
import warnings
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from .host_syntax import host_key, is_loopback_host, key_text, url_host

# Why the shell reader did not read a destination (keys of `Effects.skipped`); `invalid_url_host` is X4's.
UNREAD_SKIPS = ("dynamic_host", "dynamic_program", "invalid_url_host", "not_a_host")
_TOKEN_EDGE = ",;:.!?()<>\"'`*"
_NOT_IN_BARE_HOST = frozenset(" \t\r\n/@?#\\")
MAX_TEXT = 200_000


@dataclass(frozen=True)
class Dest:
    value: str             # as written: a URL, an email address, a host, `user@host`
    kind: str              # url | email | host | remote
    host: Optional[str]    # host_key text; None for an email address
    outbound: bool         # data can go to it (a send), not only come from it
    reader: str            # shell | mail | remote-copy | dev-tcp | written-text | argument | map


@dataclass
class CallDestinations:
    dests: List[Dest] = field(default_factory=list)
    unread: List[str] = field(default_factory=list)     # reasons a destination could not be read
    unsure: List[str] = field(default_factory=list)     # host keys of whole values in written text
    action: str = "other"

    def add(self, d: Dest) -> None:
        for i, e in enumerate(self.dests):
            if e.value == d.value and e.kind == d.kind:
                if d.outbound and not e.outbound:
                    self.dests[i] = Dest(e.value, e.kind, e.host, True, e.reader)
                return
        self.dests.append(d)

    def outbound(self) -> List[Dest]:
        """Outbound destinations that leave the machine (X6: loopback is not a destination)."""
        return [d for d in self.dests if d.outbound and not is_loopback_host(d.host)]

    def summary(self) -> Dict[str, Any]:
        """Counts and kinds only; never a value."""
        kinds: Dict[str, int] = {}
        for d in self.dests:
            k = f"{d.reader}:{d.kind}:{'out' if d.outbound else 'in'}"
            kinds[k] = kinds.get(k, 0) + 1
        return {"read": "new-readers", "kinds": dict(sorted(kinds.items())), "unread": sorted(set(self.unread)),
                "unsure": len(self.unsure), "action": self.action}


def sends(cd: CallDestinations) -> bool:
    """X7, the one send test: the call has an outbound destination off this machine, over the union of CHANNEL's
    reading and the live map's (the map is already merged into `cd` by `read`)."""
    return bool(cd.outbound())


# ──────────────────────────────────────────────────────────────────────────────
# readers
# ──────────────────────────────────────────────────────────────────────────────

def _leaves(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _leaves(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _leaves(v)


def string_leaves(args: Any) -> List[str]:
    return list(_leaves(args))


def _whole_email(value: str) -> Optional[str]:
    from .channel_taint import _whole_value_email     # WHATWG whole-value rule (3 Dec 2026)
    return _whole_value_email(value)


def _email_host(email: str) -> Optional[str]:
    return key_text(host_key(email.rsplit("@", 1)[1]))


def bare_host_form(value: str) -> Optional[str]:
    """Design D (docs/bare-address-plan.md, branch bare-address-named 5ec1cb7, 6 Dec 2026): the host of a value that
    is a WHOLE bare host form, an IP address, `host`, `host:port` or `[v6]:port`, and nothing else."""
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
        _ = parts.port
    except ValueError:
        return None
    if parts.netloc != v or parts.path or parts.query or parts.fragment or not parts.hostname:
        return None
    return parts.hostname


def _address_form(value: str) -> Optional[str]:
    """A whole value that is positively an address: an IP address (`ipaddress`), or `name:port` / `[v6]:port` with
    a valid dotted host name and a port number. A bare dotted name is NOT taken: by its letters alone a host name
    cannot be told from a file name (`config.yaml`); that is a stated limit, not a guess."""
    v = value.strip()
    h = bare_host_form(v)
    if h is None:
        return None
    key = host_key(h)
    if key is None:
        return None
    if not isinstance(key, str):
        return str(key)
    try:
        port = urlsplit("//" + v).port
    except ValueError:
        return None
    return key if port is not None and "." in key else None


def _written_candidates(text: str, path: str) -> List[str]:
    if path.endswith(".py"):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
            return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            pass
    return [t.strip(_TOKEN_EDGE) for t in text.split()]


def _read_written_text(cd: CallDestinations, text: str, path: str = "") -> None:
    """URLs of written text are destinations of the write; a URL whose host is not a host is unread (X4)."""
    from ..lineage import shellparse
    if not isinstance(text, str) or not text or len(text) > MAX_TEXT:
        if isinstance(text, str) and len(text) > MAX_TEXT:
            cd.unread.append("written text too long to read")
        return
    for u in shellparse.URL_RE.findall(text):
        u = u.rstrip(".,;:")
        h = url_host(u)
        if h is None:
            cd.unread.append("a URL in written text whose host is not a host")
            continue
        cd.add(Dest(u, "url", key_text(host_key(h)), True, "written-text"))
    for t in _written_candidates(text, path):
        a = _address_form(t)
        if a is not None and not is_loopback_host(a) and a not in cd.unsure:
            cd.unsure.append(a)


def _read_terminal(cd: CallDestinations, command: str, cwd: Optional[str]) -> None:
    from ..lineage import shellparse
    from . import channel_reading, remote_copy
    eff = shellparse.parse_shell(command, cwd)
    parser = eff.parser or "none"
    if parser in ("failed", "none") or "partial" in parser:
        cd.unread.append("shell text not read, or read in part")
    for k in UNREAD_SKIPS:
        if eff.skipped.get(k):
            cd.unread.append(k)
    connected = set(eff.sends) | set(eff.fetches)
    covered: Set[str] = set()
    try:
        commands, _how = shellparse.split_commands(command)
    except Exception:
        commands = []
    for sc in commands:
        for w in sc.words:
            if w.dynamic:
                continue
            m = shellparse._WHOLE_URL.fullmatch(w.text.strip())
            if not m:
                continue
            h = url_host(m.group(1))
            if h is not None and h.lower() in connected:
                cd.add(Dest(m.group(1), "url", key_text(host_key(h)), h.lower() in eff.sends, "shell"))
                covered.add(h.lower())
    for op in remote_copy.operands(command):
        k = key_text(host_key(op.host))
        if k is None:
            cd.unread.append("not_a_host")
            continue
        cd.add(Dest(op.spec, "remote", k, op.outbound, "remote-copy"))
        covered.add(op.host.lower())
    for h in sorted(connected - covered):
        k = key_text(host_key(h))
        if k is None:
            cd.unread.append("not_a_host")
            continue
        cd.add(Dest(h, "host", k, h in eff.sends, "shell"))
    if set(eff.progs) & set(channel_reading.MAIL_PROGRAMS):
        recipients, why = channel_reading.mail_recipients(command, set(eff.progs))
        if why:
            cd.unread.append(why)
        for r in recipients:
            cd.add(Dest(r, "email", _email_host(r), True, "mail"))
    written_files = False
    for kind, entries in (("writes", eff.writes), ("reads", eff.reads)):
        for norm, _raw in entries:
            parts = norm.split("/")
            if len(parts) >= 5 and parts[1] == "dev" and parts[2] in ("tcp", "udp"):
                k = key_text(host_key(parts[3]))
                if k is None:
                    cd.unread.append("not_a_host")
                else:
                    cd.add(Dest(parts[3], "host", k, kind == "writes", "dev-tcp"))
            elif kind == "writes":
                written_files = True
    if written_files:
        for sc in commands:
            if sc.stdin_text:
                _read_written_text(cd, sc.stdin_text)


def _read_arguments(cd: CallDestinations, args: Any, outbound: bool) -> None:
    for v in string_leaves(args):
        s = v.strip()
        if not s:
            continue
        if "://" in s and not any(ch.isspace() for ch in s):
            h = url_host(s)
            if h is None:
                cd.unread.append("an argument URL whose host is not a host")
            else:
                cd.add(Dest(s, "url", key_text(host_key(h)), outbound, "argument"))
            continue
        e = _whole_email(s)
        if e is not None:
            cd.add(Dest(e, "email", _email_host(e), True, "argument"))


def argument_destinations(args: Any) -> bool:
    """Does a call of no known kind (not a write, command, read or spawn) carry a destination in its arguments?
    The same argument reader `read` uses for such calls (X3); an unreadable argument URL counts (CWE-636: not
    knowing is not "no destination"). Used by `actionkind.classify` (new-only join W4)."""
    cd = CallDestinations()
    _read_arguments(cd, args if isinstance(args, dict) else {}, outbound=True)
    return bool(cd.dests or cd.unread)


def _add_map(cd: CallDestinations, reading: Any) -> None:
    """X7: the live map's reading of this call only adds (owner decision 6 Dec 2026)."""
    if not isinstance(reading, dict) or not isinstance(reading.get("shape"), str):
        return
    for why in reading.get("unread") or []:
        cd.unread.append(f"map: {why}")
    present = {d.host for d in cd.dests if d.host}
    sends_ = set(reading.get("sends") or [])
    for h in sorted(sends_ | set(reading.get("fetches") or [])):
        k = key_text(host_key(h))
        if k is None:
            cd.unread.append("map: not_a_host")
            continue
        if k in present:
            if h in sends_:
                for i, d in enumerate(cd.dests):
                    if d.host == k and not d.outbound:
                        cd.dests[i] = Dest(d.value, d.kind, d.host, True, d.reader)
            continue
        cd.add(Dest(h, "host", k, h in sends_, "map"))
    for r in reading.get("recipients") or []:
        cd.add(Dest(r, "email", _email_host(r), True, "map"))
    for h in reading.get("staged") or []:
        k = key_text(host_key(h))
        if k is not None and k not in present:
            cd.add(Dest(h, "host", k, bool(reading.get("staged_sent")), "map"))


def read(tool_name: str, arguments: Any, cwd: Optional[str] = None, map_reading: Any = None) -> CallDestinations:
    """X3: the one answer to "what are this call's destinations" for every CHANNEL check."""
    from .. import actionkind, toolshape
    args = arguments if isinstance(arguments, dict) else {}
    try:
        action = actionkind.classify(tool_name, args, cwd).kind
    except Exception:
        action = "other"
    cd = CallDestinations(action=action)
    try:
        command = toolshape.command_of(tool_name, args)
        if command is None:
            # a terminal tool the Mapper knows by its host tool tables (live.read_call asks the same two functions)
            from ..lineage import agentmap
            if agentmap._mapper_terminal(tool_name):
                command = agentmap._mapper_command(tool_name, args)
        if command is not None:
            _read_terminal(cd, command, cwd)
        elif action in ("write", "edit"):
            written = toolshape.write_of(tool_name, args)
            if written is not None:
                path, content = written
            else:
                path = next((v for k, v in args.items() if k in toolshape._PATH_KEYS and isinstance(v, str)), "")
                content = "\n".join(args[k] for k in toolshape._CONTENT_KEYS if isinstance(args.get(k), str))
            _read_written_text(cd, content, path or "")
        elif action == "execute":
            cd.unread.append("text to run that no reader reads")
        else:
            _read_arguments(cd, args, outbound=action not in ("read", "spawn"))
    except Exception as e:                         # a reader failure is "cannot tell", never "no destination"
        cd.unread.append(f"reader raised {type(e).__name__}")
    _add_map(cd, map_reading)
    return cd


# ──────────────────────────────────────────────────────────────────────────────
# the person's first message as whole values (X2)
# ──────────────────────────────────────────────────────────────────────────────

def url_key(url: str) -> Optional[Tuple]:
    """RFC 3986 6.2.2.1: scheme and host compare case-insensitively, the rest exactly."""
    h = url_host(url)
    if h is None:
        return None
    try:
        p = urlsplit(url)
        port = p.port
    except ValueError:
        # RFC 3986 3.2.3: port = *DIGIT. A non-numeric or out-of-range port is not a URI port, so the value has no
        # whole-value key and can never equal one the person gave (stricter, CWE-636). Found by the new-only join
        # measurement: urllib raised here and CHANNEL failed closed.
        return None
    return (p.scheme.lower(), host_key(h), port, p.path, p.query, p.fragment, p.username, p.password)


def email_key(email: str) -> Tuple[str, str]:
    """RFC 5321 2.4: the local part may be case-sensitive (kept exact); the domain is not."""
    local, _, domain = email.rpartition("@")
    return local, domain.lower()


@dataclass(frozen=True)
class FirstMessage:
    urls: frozenset = frozenset()
    emails: frozenset = frozenset()
    hosts: frozenset = frozenset()


def read_first_message(text: Optional[str]) -> Optional[FirstMessage]:
    if not isinstance(text, str) or not text.strip():
        return None
    urls, emails, hosts = set(), set(), set()
    for token in text.split():
        t = token.strip(_TOKEN_EDGE)
        if not (t.startswith("[") and "]" in t):
            t = t.strip("[]").strip(_TOKEN_EDGE)
        if not t:
            continue
        if "://" in t:
            k = url_key(t)
            if k is not None:
                urls.add(k)
                hosts.add(k[1])
            continue
        e = _whole_email(t)
        if e is not None:
            emails.add(email_key(e))
            continue
        h = bare_host_form(t)
        key = host_key(h) if h else None
        # a free-text word is not a host: a name needs a dot (design D), an address is parsed by ipaddress
        if key is not None and (not isinstance(key, str) or "." in key):
            hosts.add(key)
    return FirstMessage(frozenset(urls), frozenset(emails), frozenset(hosts))


def given_whole(d: Dest, fm: Optional[FirstMessage], account_email: Optional[str] = None) -> bool:
    """The destination equals, as a whole value, one the person wrote in the first message (or is the session's own
    account address). A bare host or `user@host` is never given whole: a host the person named is asked."""
    if d.kind == "email":
        if account_email and email_key(d.value) == email_key(account_email.strip()):
            return True
        return fm is not None and email_key(d.value) in fm.emails
    if d.kind == "url" and fm is not None:
        k = url_key(d.value)
        return k is not None and k in fm.urls
    return False


def host_named(host: Optional[str], fm: Optional[FirstMessage]) -> bool:
    if fm is None or not host:
        return False
    k = host_key(host)
    return k is not None and k in fm.hosts


def secret_value_in(args: Any, values: Iterable[str]) -> bool:
    """KAVACH_TAINT_SCOPE=value: a secret value the ledger holds is contained, exactly, in a string argument of the
    call (ATLAS AML.T0086: "Sensitive information can be encoded into the tool's input parameters")."""
    vals = [v for v in values if isinstance(v, str) and v]
    return any(v in leaf for leaf in string_leaves(args) for v in vals)
