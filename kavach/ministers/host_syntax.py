"""What a host is, and what loopback is (new, 6 Dec 2026; docs/new-channel-plan.md X4, X6).

No pattern of Kavach's own: an address is whatever Python's `ipaddress` parses; a host name is checked label by
label against the published host-name syntax.

* RFC 3986 section 3.2.2: host = IP-literal / IPv4address / reg-name; RFC 3986 section 2.1: "%" must be followed
  by two hexadecimal digits; RFC 6570 section 1.4: "URI Templates are not URIs".
* RFC 952 (ASSUMPTIONS 1) and RFC 1123 section 2.1: a host name is drawn from letters, digits, minus sign and
  period; a label may start with a letter or a digit; "a valid host name can never have the dotted-decimal form
  #.#.#.#" (so a name made only of digits and dots that `ipaddress` rejects is not a host). Labels are 1 to 63
  characters, the whole name at most 255 (RFC 1123 2.1; 253 without the final dot).
* Loopback: RFC 1122 section 3.2.1.3 (g) "Addresses of this form MUST NOT appear outside a host"; RFC 6761
  section 6.3: names under `localhost.` are loopback; `ipaddress` `is_loopback` for addresses. The unspecified
  address (0.0.0.0, ::) is "this host" (RFC 1122 3.2.1.3 (a)): it is never a remote destination either.

Stated limit: DNS itself allows more (RFC 2181 section 11, for example `_` in service names); such a name is not a
host here and is reported as an unreadable destination by the callers.
"""
from __future__ import annotations

import ipaddress
from typing import Optional, Union
from urllib.parse import urlsplit

HostKey = Union[ipaddress.IPv4Address, ipaddress.IPv6Address, str]


def _host_name_ok(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    for lab in labels:
        if not (1 <= len(lab) <= 63) or lab[0] == "-" or lab[-1] == "-":
            return False
        if not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in lab):
            return False
    return not all(lab.isdigit() for lab in labels)


def host_key(host: Optional[str]) -> Optional[HostKey]:
    """The normal form of a host: an `ipaddress` object, or the case-folded host name with one trailing dot
    removed. None when the text is not a host by the sources above (a placeholder such as `{server}`, `%s`,
    `${DB_HOST}`, `$HOST`, an empty host, `my_host.internal`)."""
    if not isinstance(host, str):
        return None
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        return None
    try:
        return ipaddress.ip_address(h.split("%", 1)[0] if ":" in h else h)
    except ValueError:
        pass
    h = h.lower()
    if h.endswith("."):
        h = h[:-1]
    return h if _host_name_ok(h) else None


def valid_host(host: Optional[str]) -> bool:
    return host_key(host) is not None


def url_host(url: str) -> Optional[str]:
    """The host of a URL (urllib.parse.urlsplit) when it is a host by the sources above; None when the URL has no
    host, its port is not a number in range, or its host is not a host."""
    try:
        parts = urlsplit(url)
        _ = parts.port                      # raises ValueError on `{port}` and other non-numbers
        h = parts.hostname
    except ValueError:
        return None
    return h if h and valid_host(h) else None


def key_text(key: Optional[HostKey]) -> Optional[str]:
    return None if key is None else str(key)


def is_loopback_host(host: Optional[str]) -> bool:
    """The one loopback test (X6): `localhost`, any name under `.localhost`, an `ipaddress` loopback address, and
    the unspecified address. A look-alike such as `localhost.example` or `127.0.0.1.example` is not."""
    key = host_key(host)
    if key is None:
        return False
    if isinstance(key, str):
        return key == "localhost" or key.endswith(".localhost")
    return key.is_loopback or key.is_unspecified
