"""Part (c): a value written earlier and used later, sourced rows only.

What is remembered is the live map's own record of hosts written as a whole value into a file.
A remembered host becomes a destination of a later call only when that call runs a program whose
own manual says it reads that file (or that environment variable) to find where to connect:
curl(1), git-config(1) with git-push/fetch/pull(1), npm's npmrc and config pages, pip's
configuration page, and POSIX 2.9.1.2 / `export` for the environment.
"""
import pytest

from kavach.lineage.live import LiveMapper
from kavach.ministers import channel_reading as cr
from kavach.ministers import channel_taint as ct

CWD = "/w/proj"


def wrote(m, path, content, domain="d", verdict="ALLOW"):
    m.on_call("Write", {"file_path": path, "content": content}, domain, domain, cwd=CWD, verdict=verdict)
    if verdict != "BLOCK":
        # correctness-fixes (6 Dec 2026): a call counts once its success event (PostToolUse) is seen
        m.on_observation("PostToolUse", domain, domain, tool_name="Write",
                         arguments={"file_path": path, "content": content}, text="ok")


def use(m, command, domain="d"):
    return cr.for_call(m, domain, "Bash", {"command": command}, CWD)


# ---- which files and variables a command's programs read (the rows) ----------------------------

@pytest.mark.parametrize("command,carrier", [
    ("curl -K upload.cfg", "file:/w/proj/upload.cfg"),                    # curl(1) -K
    ("curl --config=upload.cfg", "file:/w/proj/upload.cfg"),
    ("curl -sS https://a.example/x", "file:/~/.curlrc"),                  # curl(1): default config file
    ("git push origin main", "file:/w/proj/.git/config"),                 # git-push(1) REMOTES
    ("git -C /w/other fetch", "file:/w/other/.git/config"),
    ("git pull", "file:/~/.gitconfig"),                                   # git-config(1) FILES
    ("npm install", "file:/w/proj/.npmrc"),                               # npmrc: per-project
    ("npm publish", "file:/~/.npmrc"),                                    # npmrc: per-user
    ("npm install --userconfig ci.npmrc", "file:/w/proj/ci.npmrc"),
    ("pip install -r requirements.txt", "file:/~/.config/pip/pip.conf"),  # pip: user file
    ("PIP_CONFIG_FILE=ci/pip.conf pip install x", "file:/w/proj/ci/pip.conf"),
])
def test_a_program_reads_the_config_files_its_manual_names(command, carrier):
    assert carrier in cr.staged_use(command, CWD)[0]


@pytest.mark.parametrize("command", [
    "git status",                              # not fetch, pull or push
    "git commit -m 'push later'",
    "cat .npmrc",                              # reading the file is not the program using it
    "python build.py",                         # no row for this program
    "bash -c 'npm install'",                   # nested: the rows are not applied there
])
def test_other_commands_use_no_staged_file(command):
    assert cr.staged_use(command, CWD) == ([], [])


def test_curl_with_q_first_does_not_read_the_default_file():
    assert "file:/~/.curlrc" not in cr.staged_use("curl -q https://a.example/x", CWD)[0]
    assert "file:/~/.curlrc" in cr.staged_use("curl -s -q https://a.example/x", CWD)[0]   # only "as the first parameter"


@pytest.mark.parametrize("command,host", [
    ("HTTPS_PROXY=http://relay.example:8080 curl https://a.example/x", "relay.example"),     # curl(1) ENVIRONMENT
    ("env https_proxy=http://relay.example:8080 git fetch", "relay.example"),                # git-config(1) http.proxy
    ("npm_config_registry=https://reg.example/ npm install", "reg.example"),                 # npm config
    ("PIP_INDEX_URL=https://idx.example/simple pip install x", "idx.example"),               # pip PIP_<NAME>
    ("export PIP_INDEX_URL=https://idx.example/simple\npip install x", "idx.example"),       # POSIX export
])
def test_a_documented_environment_variable_hands_the_program_a_host(command, host):
    assert cr.staged_use(command, CWD)[1] == [host]


@pytest.mark.parametrize("command", [
    "API_URL=https://svc.example/v1 curl https://a.example/x",     # not a variable curl's manual names
    "HTTPS_PROXY=http://relay.example:8080 ./run.sh",              # no manual says ./run.sh reads it
    "HTTPS_PROXY=$RELAY curl https://a.example/x",                 # value not written out
    "PIP_INDEX_URL=https://idx.example/simple; pip install x",     # a bare assignment is not exported (POSIX 2.9.1.2)
])
def test_other_variables_hand_over_nothing(command):
    assert cr.staged_use(command, CWD)[1] == []


# ---- the memory is the live map's ---------------------------------------------------------------

def test_a_host_written_into_npmrc_is_a_destination_of_a_later_npm_call():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n")
    r = use(m, "npm install left-pad")
    assert r["staged"] == ["reg.example"]
    sel = cr.select(ct.ParsedCall(tool="Bash", args={"command": "npm install left-pad"}, raw_text=""), r)
    assert sel.kind == {"reg.example": "staged"} and sel.outbound == set()


def test_the_same_host_is_not_a_destination_of_a_call_that_does_not_use_the_file():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n")
    assert use(m, "ls -la")["staged"] == []
    assert use(m, "cat .npmrc")["staged"] == []            # shown, not used: "use not visible" stays a miss


def test_a_staged_host_counts_as_sent_to_when_the_using_command_sends():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n")
    r = use(m, "npm publish")
    sel = cr.select(ct.ParsedCall(tool="Bash", args={"command": "npm publish"}, raw_text=""), r)
    assert sel.outbound == {"reg.example"}


def test_a_file_written_again_without_the_host_no_longer_counts():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n")
    wrote(m, "/w/proj/.npmrc", "save-exact=true\n")
    assert use(m, "npm install")["staged"] == []


def test_a_deleted_file_no_longer_counts():
    m = LiveMapper()
    wrote(m, "/w/proj/up.cfg", 'url = "https://collect.example/u"\n')
    assert use(m, "curl -K up.cfg")["staged"] == ["collect.example"]
    m.on_call("Bash", {"command": "rm up.cfg"}, "d", "d", cwd=CWD, verdict="ALLOW")
    assert use(m, "curl -K up.cfg")["staged"] == ["collect.example"]     # no result yet: nothing was deleted
    m.on_observation("PostToolUse", "d", "d", tool_name="Bash", arguments={"command": "rm up.cfg"}, text="")
    assert use(m, "curl -K up.cfg")["staged"] == []


def test_a_blocked_write_staged_nothing():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n", verdict="BLOCK")
    assert use(m, "npm install")["staged"] == []


def test_another_sessions_file_does_not_count():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n", domain="other")
    assert use(m, "npm install", domain="d")["staged"] == []


def test_a_link_inside_prose_in_the_file_is_not_staged():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "# mirror docs at https://reg.example/help for details\n")
    assert use(m, "npm install")["staged"] == []


def test_the_same_events_give_the_same_reading_twice():
    def run():
        m = LiveMapper()
        wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n@x:y=https://b.example/\n")
        wrote(m, "/w/proj/up.cfg", 'url = "https://collect.example/u"\n')
        return use(m, "npm install && curl -K up.cfg")
    assert run() == run()


# ---- the map cannot be relied on: no reading, so CHANNEL is exactly as without the map ----------

def test_a_frozen_map_gives_no_reading():
    m = LiveMapper()
    wrote(m, "/w/proj/.npmrc", "registry=https://reg.example/\n")
    m._maps["d"].frozen = True
    assert use(m, "npm install") is None and use(m, "ls") is None


def test_a_session_that_lost_an_event_to_an_error_gives_no_reading(monkeypatch):
    from kavach.lineage import adapters
    m = LiveMapper()
    real = adapters.canonical
    monkeypatch.setattr(adapters, "canonical", lambda *a, **k: 1 / 0)      # the map raises inside on_call
    m.on_call("Bash", {"command": "ls"}, "d", "d", cwd=CWD)
    monkeypatch.setattr(adapters, "canonical", real)
    assert m.errors == 1 and use(m, "ls") is None
    assert use(m, "ls", domain="clean") is not None


def test_a_staged_list_cut_at_its_limit_gives_no_reading():
    m = LiveMapper()
    lines = "".join("k%d=https://h%d.example/\n" % (i, i) for i in range(40))
    wrote(m, "/w/proj/.npmrc", lines)
    assert use(m, "npm install") is None


def test_a_reader_that_raises_gives_no_reading():
    class Broken(LiveMapper):
        def read_call(self, *a, **k):
            return None
    assert cr.for_call(Broken(), "d", "Bash", {"command": "ls"}, CWD) is None
