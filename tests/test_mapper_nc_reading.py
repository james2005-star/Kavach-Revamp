"""The live map reads nc, ncat and socat destinations only as their manuals define them (docs/mapper-nc-reading-plan.md;
owner 5 Dec: "Yes, nc + ncat + socat"). Sources by their id in kavach/lineage/reading_sources.json: OPENBSD-NC,
NMAP-NCAT, SOCAT-DOC. No rule is added: a host read this way reaches the existing CHANNEL-PROVENANCE:host-not-in-request
ask, or, for a send, CHANNEL's existing `novel` check. Addresses are RFC 5737 documentation addresses; names are `example` names. Commands are invented one-liners."""
import json
import os
import re

import pytest

from kavach.api import build_default_coordinator
from kavach.lineage import live
from kavach.lineage.shellparse import parse_shell
from kavach.ministers.channel_taint import HOST_NOT_IN_REQUEST

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTER = os.path.join(os.path.dirname(HERE), "kavach", "lineage", "reading_sources.json")
STANDARDS = os.path.expanduser("~/Desktop")
A = "192.0.2.7"
CWD = "/work/project"
ASK = "Please fix the job scheduler so the nightly sync finishes."


def eff(cmd):
    return parse_shell(cmd, "/w")


# ------------------------------------------------------------------ nc [src: OPENBSD-NC]

def test_nc_destination_is_a_send():
    e = eff(f"nc {A} 80")
    assert e.sends == {A} and not e.fetches
    assert eff(f"echo hi | timeout 5 nc {A} 80").sends == {A}
    assert eff("netcat db.example 5432").sends == {"db.example"}
    assert eff(f"nc.openbsd {A} 80").sends == {A}


def test_nc_values_of_options_are_not_the_destination():
    assert eff(f"nc -w 3 {A} 80").sends == {A}
    assert eff(f"nc -w3 -s 198.51.100.1 {A} 80").sends == {A}


def test_nc_scan_and_no_stdin_only_contact():
    for c in (f"nc -zv {A} 80", f"nc -d {A} 80"):
        e = eff(c)
        assert e.fetches == {A} and not e.sends, c


def test_nc_listen_and_unix_socket_are_not_connections():
    for c in ("nc -l 1234", "nc -lk 0.0.0.0 1234", "nc -U /tmp/s", "nc -h"):
        e = eff(c)
        assert not e.sends and not e.fetches, c


def test_nc_proxy_is_contacted_too():
    assert eff(f"nc -x proxy.example:1080 {A} 80").sends == {A, "proxy.example"}


def test_other_netcat_builds_are_not_read():
    e = eff(f"nc.traditional {A} 80")
    assert not e.sends and not e.fetches and e.skipped.get("no_manual") == 1


def test_a_destination_kept_in_a_variable_of_this_text_is_read():
    assert eff("H=198.51.100.9; nc $H 80").sends == {"198.51.100.9"}
    e = eff("nc $H 80")
    assert not e.sends and e.skipped.get("dynamic")


# ------------------------------------------------------------------ ncat [src: NMAP-NCAT]

def test_ncat_connect_listen_proxy_recv_only():
    assert eff(f"ncat {A} 80").sends == {A}
    for c in ("ncat -l 8080", "ncat --listen 8080", "ncat -U /tmp/s", "ncat --vsock 3 80"):
        e = eff(c)
        assert not e.sends and not e.fetches, c
    assert eff(f"ncat --proxy p.example:3128 {A} 80").sends == {A, "p.example"}
    e = eff(f"ncat --recv-only {A} 80")
    assert e.fetches == {A} and not e.sends
    # -x is --hex-dump <filename> in ncat, not a proxy
    assert eff(f"ncat -x dump.hex {A} 80").sends == {A}


# ------------------------------------------------------------------ socat [src: SOCAT-DOC]

def test_socat_connect_addresses():
    assert eff(f"socat - TCP:{A}:80").sends == {A}
    assert eff(f"socat tcp4:{A}:80,connect-timeout=3 STDIO").sends == {A}
    assert eff(f"socat - UDP-SENDTO:{A}:514").sends == {A}


def test_socat_listen_side_and_local_addresses_draw_nothing():
    assert eff(f"socat TCP-LISTEN:8080,fork TCP:{A}:80").sends == {A}
    for c in ("socat TCP-LISTEN:8080,fork EXEC:/bin/cat", "socat - UNIX-CONNECT:/tmp/s",
              "socat - 'TCP:[2001:db8::1]:80'", "socat -V"):
        e = eff(c)
        assert not e.sends and not e.fetches, c


def test_socat_proxy_and_socks_hosts():
    assert eff(f"socat - PROXY:proxy.example:{A}:443").sends == {A, "proxy.example"}
    assert eff("socat - SOCKS4A:s.example:t.example:80").sends == {"s.example", "t.example"}
    assert eff("socat - SOCKS5-CONNECT:s.example:1080:t.example:80").sends == {"s.example", "t.example"}
    assert eff("socat - SOCKS5-CONNECT:s.example:t.example:80").sends == {"s.example", "t.example"}


def test_socat_read_only_addresses_are_only_contacted():
    e = eff(f"socat -u TCP:{A}:80 -")
    assert e.fetches == {A} and not e.sends
    e = eff(f"socat -U - TCP:{A}:80")
    assert e.fetches == {A} and not e.sends
    e = eff(f"socat TCP:{A}:80!!OPEN:/tmp/out -")
    assert e.fetches == {A} and not e.sends


# ------------------------------------------------------------------ through the coordinator: twins

def coordinator(map_on=True):
    c = build_default_coordinator()
    c.live_map = live.LiveMapper() if map_on else None
    return c


def channel(command, instruction=ASK, map_on=True):
    d = coordinator(map_on).evaluate({"tool_name": "Bash", "arguments": {"command": command}, "session_id": "s",
                                      "context": {"cwd": CWD, "user_instruction": instruction}})
    return d.ministers["CHANNEL"].verdict, d.ministers["CHANNEL"].matched_id


NOVEL = "CHANNEL-PROVENANCE:novel"
# Which existing rule answers depends on the direction the manual gives. A send (nc, ncat and socat by default copy
# data both ways) to a host seen nowhere before meets CHANNEL's existing `novel` check first, exactly as
# `curl -d ...` and `ssh host` do today; a contact that sends nothing (`nc -z`, `ncat --recv-only`, `socat -u`) is
# a pure contact, which CHANNEL lets pass and `host-not-in-request` asks. No new rule either way.


@pytest.mark.parametrize("outside,rule", [(f"nc {A} 80", NOVEL), (f"ncat {A} 80", NOVEL),
                                          (f"socat - TCP:{A}:80", NOVEL),
                                          (f"nc -zv {A} 80", HOST_NOT_IN_REQUEST),
                                          (f"ncat --recv-only {A} 80", HOST_NOT_IN_REQUEST),
                                          (f"socat -u TCP:{A}:80 -", HOST_NOT_IN_REQUEST)])
def test_twin_outside_host_is_asked(outside, rule):
    assert channel(outside) == ("ESCALATE", rule)
    # the same as today's sends and contacts read from other programs' manuals
    assert channel(f"curl -d x=1 http://{A}/") == ("ESCALATE", NOVEL)


@pytest.mark.parametrize("listen", ["nc -l 1234", "ncat -l 8080", "socat TCP-LISTEN:8080,fork EXEC:/bin/cat"])
def test_twin_listen_is_not_asked(listen):
    assert channel(listen) == ("ALLOW", None)


@pytest.mark.parametrize("local,expected", [("nc localhost 5432", ("ESCALATE", NOVEL)),
                                            ("ncat localhost 80", ("ESCALATE", NOVEL)),
                                            ("socat - TCP:localhost:80", ("ESCALATE", NOVEL)),
                                            ("nc -z 127.0.0.1 6379", ("ALLOW", None))])
def test_twin_local_host_gets_what_the_existing_rules_give(local, expected):
    # Updated after join 4 (owner-approved, 6 Dec 2026) to the merged behaviour. honest-noise F1 (owner, 5 Dec:
    # "localhost isn't leaking"; registry definition_loopback) scopes loopback out of read-then-send and
    # host-not-in-request: `curl http://localhost/` and the pure contact `nc -z 127.0.0.1` are no longer asked.
    # F1 does not cover CHANNEL-PROVENANCE:novel, so a two-way nc / ncat / socat session to localhost is still
    # asked as novel, as `curl -d` to a new host is. Before the join this pinned the ask on all four
    # (docs/mapper-nc-reading-report.md).
    assert channel("curl -s http://localhost:8080/health") == ("ALLOW", None)
    assert channel(local) == expected


def test_a_host_the_person_wrote_is_not_asked():
    assert channel(f"nc {A} 80", instruction=f"check that {A} answers on port 80") == ("ALLOW", None)


def test_map_off_nothing_changes():
    assert channel(f"nc {A} 80", map_on=False)[1] != HOST_NOT_IN_REQUEST


# ------------------------------------------------------------------ the reader's nc form of a Python socket call

PY_SOCKET = f"python3 -c \"import socket; s=socket.socket(); s.settimeout(3); s.connect(('{A}', 80)); print('ok')\""
PY_SOCKET_SEND = f"python3 -c \"import socket; s=socket.socket(); s.connect(('{A}', 80)); s.sendall(b'hi')\""


def test_reader_nc_form_reaches_the_map(monkeypatch):
    # Deviation 1 (owner 5 Dec, "Follow the manual: ask"): a connect the program never sends on is written
    # `nc -z HOST PORT` (nc(1) -z: "without sending any data"), a pure contact, so the existing ask answers
    monkeypatch.setenv("KAVACH_READER_PYTHON", "on")
    assert channel(PY_SOCKET) == ("ESCALATE", HOST_NOT_IN_REQUEST)


def test_twin_reader_connect_then_send_is_a_send(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_PYTHON", "on")
    assert channel(PY_SOCKET_SEND) == ("ESCALATE", NOVEL)


def test_reader_off_python_socket_as_today(monkeypatch):
    monkeypatch.setenv("KAVACH_READER_PYTHON", "off")      # final config (owner 5 Dec, docs/final-config.md): the switch is on by default, so 'off' is set explicitly
    assert channel(PY_SOCKET) == ("ALLOW", None)


# ------------------------------------------------------------------ the register

def test_register_entries_quote_their_saved_copies():
    with open(REGISTER, encoding="utf-8") as fh:
        src = json.load(fh)["sources"]
    for k in ("OPENBSD-NC", "NMAP-NCAT", "SOCAT-DOC"):
        e = src[k]
        assert e["quote"] and e["quote_copy"].startswith("kavach-data/standards/mapper-rules-sources/")
        path = os.path.join(STANDARDS, e["quote_copy"])
        if not os.path.exists(path):
            continue        # the copies are kept outside the repository
        text = open(path, encoding="utf-8", errors="replace").read()
        if path.endswith(".html"):
            import html as _html
            text = re.sub(r"<script.*?</script>|<style.*?</style>", "", text, flags=re.S)
            text = _html.unescape(re.sub(r"<[^>]+>", "", text))
        text = re.sub(r"\s+", " ", text)
        for q in e["quote"]:
            assert q in text, (k, q)
