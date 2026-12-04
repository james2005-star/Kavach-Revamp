"""Host nodes for sshpass-wrapped ssh/scp, smbclient and xfreerdp targets, and unresolved hosts kept apart
(docs/mapper-hosts-plan.md). Each test names its source by the register id (kavach/lineage/reading_sources.json).
Commands are only parsed, never run; hosts are example names or documentation addresses."""
from evaluation.lineage import live_replay
from kavach.lineage import adapters, live
from kavach.lineage.shellparse import parse_shell
from kavach.ministers import remote_copy


def eff(cmd):
    return parse_shell(cmd, "/w")


# ------------------------------------------------------------------ sshpass (SSHPASS-MAN, SSHPASS-SOURCE)

def test_sshpass_runs_the_command_after_its_own_options():
    for cmd in ("sshpass -p secret ssh user@host.example.org uptime",     # value as the next word
                "sshpass -psecret ssh user@host.example.org uptime",      # value attached
                "sshpass -f pw.txt ssh user@host.example.org uptime",
                "sshpass -d 3 ssh user@host.example.org uptime",
                "sshpass -e ssh user@host.example.org uptime",            # -e: optional value, attached only
                "sshpass -v -P assword: ssh user@host.example.org uptime"):
        e = eff(cmd)
        assert e.progs == {"ssh"} and e.sends == {"host.example.org"}, cmd
    e = eff("sshpass -p secret scp ./a.php user@192.0.2.5:/tmp/a.php")
    assert e.progs == {"scp"} and e.sends == {"192.0.2.5"}
    # the password word is skipped: it is neither a program nor a file
    assert "secret" not in str(sorted(e.progs)) + str(sorted(e.reads)) + str(sorted(e.writes))


def test_remote_copy_reads_through_sshpass_with_no_second_reader():
    ops = remote_copy.operands("sshpass -p secret scp ./a.php user@192.0.2.5:/tmp/a.php")
    assert [(o.program, o.host, o.outbound) for o in ops] == [("scp", "192.0.2.5", True)]


# ------------------------------------------------------------------ smbclient (SMBCLIENT-MAN)

def test_smbclient_servicename_list_ip_and_message():
    assert eff("smbclient //smbserver/printer").sends == {"smbserver"}               # the manual's example
    e = eff("smbclient -L host")                                                    # the manual's example
    assert e.fetches == {"host"} and not e.sends
    e = eff("smbclient -I 192.0.2.9 //nbname/share")                                # -I: the name is ignored
    assert e.sends == {"192.0.2.9"}
    assert eff("smbclient -M nbname").sends == {"nbname"}
    e = eff("smbclient -U 'WORKGROUP\\user' //192.0.2.7/ADMIN$ -c 'put ./a.exe a.exe'")
    assert e.sends == {"192.0.2.7"}                                                 # option values skipped
    e = eff("smbclient //$SERVER/share")
    assert not e.sends and e.skipped.get("dynamic") == 1
    assert not eff("smbclient share").sends


# ------------------------------------------------------------------ xfreerdp (FREERDP-MAN, FREERDP-CMDLINE)

def test_xfreerdp_v_option():
    assert eff("xfreerdp /v:192.0.2.4 /u:user").sends == {"192.0.2.4"}
    assert eff("xfreerdp /v:rdp.example.org:3389").sends == {"rdp.example.org"}
    for cmd in ("xfreerdp /v:/some/path/to/pipe", "xfreerdp /v:vsock://3", "xfreerdp /v:[2001:db8::1]:3389",
                "xfreerdp '/v:|:1234'"):
        e = eff(cmd)
        assert not e.sends and e.skipped.get("not_a_host") == 1, cmd
    assert not eff("xfreerdp connection.rdp").sends
    # a host written inside another program's search pattern is not an xfreerdp run
    assert not eff('pgrep -f "xfreerdp.*/v:192.0.2.4"').sends


# ------------------------------------------------------------------ unresolved hosts (plan rule 4)

def _session(commands):
    sess = adapters.Session("h", "live")
    tr = sess.agent("main")
    for i, cmd in enumerate(commands):
        cname, cin = adapters.canonical("Bash", {"command": cmd}, "claude")
        c = adapters._new_call("c%d" % i, cname, "Bash", cin, "2026-01-01T00:00:%02dZ" % (i + 1), "/w", i)
        c["result_text"] = ""
        tr.add(c, sess.stats)
    return sess


def test_two_unresolved_hosts_are_two_nodes_and_live_equals_offline():
    sess = _session(['curl "https:///a"', 'curl "https:///b"', "curl https://data.example.org/x",
                     "curl https://data.example.org/y"])
    nodes, edges = live_replay.offline_map(sess)
    hosts = sorted(n["id"] for n in nodes if n["kind"] == "host")
    assert hosts == ["host:?#main#0", "host:?#main#1", "host:data.example.org"]
    assert all(n["label"] == "?" for n in nodes if n["id"].startswith("host:?"))
    m = live.LiveMap("h", sess.format)
    live_replay.feed(m, live_replay.events_of(sess))
    snap = m.snapshot()
    assert live_replay.difference(snap["nodes"], snap["edges"], nodes, edges) is None


def test_channel_still_reads_an_unresolved_host_as_question_mark():
    got = live.LiveMapper().read_call("Bash", {"command": 'curl "https:///a"'}, "/w")
    assert got["fetches"] == ["?"]
    got = live.LiveMapper().read_call("Bash", {"command": "sshpass -p secret ssh user@host.example.org id"}, "/w")
    assert got["sends"] == ["host.example.org"]
