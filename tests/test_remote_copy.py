"""Remote operands of rsync, scp and sftp as their manuals define them (kavach/ministers/remote_copy.py).

rsync(1) SYNOPSIS: `[USER@]HOST:DEST`, `[USER@]HOST::DEST`, `rsync://[USER@]HOST[:PORT]/DEST`; `SRC... [DEST]`;
"Usages with just one SRC argument and no DEST argument will list the source files instead of copying."
scp(1): `source ... target`, "[user@]host:[path]" or "scp://[user@]host[:port][/path]"; "Local file names can be
made explicit using absolute or relative pathnames to avoid scp treating file names containing ':' as host
specifiers." sftp(1): `destination`, "[user@]host[:path]" or "sftp://[user@]host[:port][/path]".
"""
import pytest

from kavach.ministers import channel_taint as ct
from kavach.ministers.prefilters import ParsedCall
from kavach.ministers.remote_copy import operands


def ops(cmd):
    return [(o.program, o.spec, o.host, o.outbound) for o in operands(cmd)]


@pytest.mark.parametrize("cmd,found", [
    ("rsync -az ./dist/ deploy@files.example:/srv/app", [("rsync", "deploy@files.example", "files.example", True)]),
    ("rsync -a ./dist/ files.example::module/in/", [("rsync", "files.example", "files.example", True)]),
    ("rsync -a ./dist/ rsync://deploy@files.example:873/module/", [("rsync", "deploy@files.example", "files.example", True)]),
    ("rsync -a deploy@files.example:/srv/app ./copy", [("rsync", "deploy@files.example", "files.example", False)]),
    ("rsync files.example:/srv/app", [("rsync", "files.example", "files.example", False)]),       # one SRC: a listing
    ("scp out.tgz deploy@files.example:/srv/in/", [("scp", "deploy@files.example", "files.example", True)]),
    ("scp out.tgz files.example:", [("scp", "files.example", "files.example", True)]),             # [path] optional
    ("scp out.tgz scp://deploy@files.example:2222/srv/in", [("scp", "deploy@files.example", "files.example", True)]),
    ("scp deploy@files.example:/srv/out.tgz .", [("scp", "deploy@files.example", "files.example", False)]),
    ("sftp deploy@files.example", [("sftp", "deploy@files.example", "files.example", True)]),
    ("sftp sftp://deploy@files.example:2222/srv/", [("sftp", "deploy@files.example", "files.example", True)]),
])
def test_the_manuals_forms_are_read(cmd, found):
    assert ops(cmd) == found


@pytest.mark.parametrize("cmd", [
    "scp ./notes:v2.txt backup/",          # a relative pathname makes a name with ':' local (scp(1))
    "scp /data/a:b.txt backup/",           # an absolute pathname too
    "rsync -a /data/a:b /backup/",         # a '/' before the colon: no host spec (rsync parse_hostspec)
    "scp :odd-name backup/",               # a leading ':' is part of a file name (OpenSSH colon())
    "cp out.tgz deploy@files.example:/srv/in/",   # not one of these programs
    "git push deploy@files.example:repo.git",     # not one of these programs
    "scp out.tgz $TARGET:/srv/in/",        # built from a variable: cannot tell
    "echo rsync out.tgz deploy@files.example:/srv",  # rsync is only text here
])
def test_local_names_and_other_programs_are_not_destinations(cmd):
    assert ops(cmd) == []


def test_an_option_value_is_not_an_operand():
    # scp(1) options that take a value (-i identity_file, -P port, -o ssh_option)
    assert ops("scp -i id_rsa -P 2222 -o Foo=bar out.tgz deploy@files.example:/srv/") == [
        ("scp", "deploy@files.example", "files.example", True)]


def wire(cmd):
    return ParsedCall(tool="Bash", args={"command": cmd}, raw_text=cmd)


def test_channel_takes_the_target_as_an_outbound_destination_and_maps_it_to_its_host():
    call = wire("rsync -az ./dist/ deploy@files.example:/srv/app")
    assert "deploy@files.example" in ct.destination_values(call)
    assert "deploy@files.example" in ct._terminal_outbound_values(call)
    assert ct._remote_targets(call)["deploy@files.example"] == "files.example"


def test_a_copy_from_a_remote_host_is_not_outbound():
    call = wire("scp deploy@files.example:/srv/out.tgz .")
    assert "deploy@files.example" in ct.destination_values(call)
    assert "deploy@files.example" not in ct._terminal_outbound_values(call)


def test_the_email_whole_value_rule_is_unchanged():
    assert not hasattr(ct, "_emails_in")
    assert ct._extract_candidate_values("rsync -az ./ deploy@files.example:/srv") == set()
