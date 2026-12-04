"""Reading rules after docs/mapper-rules-fix-plan.md: the no-source rules that were removed, the rules that now
cite a manual, and live map = offline map for both. Each test names its source by its id in
kavach/lineage/reading_sources.json (or the plan item for a removal). Where a manual has an example of its own it
is used; the other commands are invented one-liners. Nothing here is run: every command is only parsed.
"""
import json
import os

from evaluation.lineage import live_replay
from kavach.lineage import adapters, agentmap, live
from kavach.lineage.shellparse import norm_path, parse_shell

HERE = os.path.dirname(os.path.abspath(__file__))
REGISTER = os.path.join(os.path.dirname(HERE), "kavach", "lineage", "reading_sources.json")


def eff(cmd):
    return parse_shell(cmd, "/w")


def raws(pairs):
    return sorted(raw for _, raw in pairs)


# ------------------------------------------------------------------ the register

def test_quoted_entries_and_removed_list_are_complete():
    with open(REGISTER, encoding="utf-8") as fh:
        reg = json.load(fh)
    quoted = {k: e for k, e in reg["sources"].items() if "quote" in e}
    assert quoted
    for k, e in quoted.items():
        assert isinstance(e["quote"], list) and all(isinstance(q, str) and q for q in e["quote"]), k
        assert e["quote_copy"].startswith("kavach-data/standards/mapper-rules-sources/"), k
        assert len(e["quote_copy_sha256"]) == 64 and e["quote_date_read"], k
    for r in reg["removed"]:
        assert all(r.get(k) for k in ("rule", "where", "looked_at", "date"))


def test_every_rule_changed_to_its_manual_has_a_quote():
    # the sources the contradicted rules were fixed to (docs/mapper-manual-fixes-report.md, Job 1)
    ids = ("HTTPIE-MAN HTTPIE-DOCS-USAGE HTTPIE-DOCS-METHOD HTTPIE-DOCS-ITEMS HTTPIE-DOCS-RAW HTTPIE-DOCS-URL "
           "HTTPIE-DOCS-OFFLINE XH-MAN OPENSSH-SSH OPENSSH-SFTP OPENSSH-SCP RSYNC-MAN GIT-MAN BASH-HERE-STRING "
           "POSIX-SH-2.7.4 POSIX-SH-2.6.3 BASH-COMPOUND-ARITH POSIX-SH-2.6.2 POSIX-SH-2.2.3 POSIX-SH-EVAL BASH-COPROC "
           "FD-MAN ACK-MAN AG-MAN GNU-LS GNU-STAT STAT-MACOS POSIX-TEE POSIX-CP GNU-INSTALL POSIX-UNIQ XXD-MAN "
           "COLUMN-UTIL-LINUX COLUMN-MACOS GNU-DIFF GNU-SHRED POSIX-AWK GNU-CMP CLAUDE-TOOLS CLAUDE-SDK-TS "
           "CODEX-SHELL-SPEC CODEX-MULTI-AGENT-SPEC COPILOT-CLI-REFERENCE GEMINI-FS-DOCS GEMINI-GLOB-TS GEMINI-GREP-TS "
           "GEMINI-SHELL-DOCS GEMINI-WEB-FETCH-DOCS").split()
    with open(REGISTER, encoding="utf-8") as fh:
        src = json.load(fh)["sources"]
    assert [i for i in ids if "quote" not in src[i]] == []


# ------------------------------------------------------------------ removed: no source (plan 3.2)

def test_url_handed_to_a_script_is_not_drawn():                                   # 3.2 #4
    e = eff('python3 tools/fetch.py "https://video.example.org/v/1"')
    assert raws(e.executed) == ["tools/fetch.py"] and not e.fetches


def test_wrappers_are_peeled_with_no_round_limit():                              # 3.2 #5
    e = eff("sudo " * 9 + "curl https://x.example.org/a")
    assert e.progs == {"curl"} and e.fetches == {"x.example.org"}


def test_only_python_program_text_is_read_for_urls():                            # 3.2 #6 (IN18 kept)
    assert eff("python3 -c 'import urllib.request as u; u.urlopen(\"https://p.example.org/x\")'").fetches == {
        "p.example.org"}
    for cmd in ("node -e 'fetch(\"https://n.example.org/x\")'", "ruby -e 'open(\"https://r.example.org\")'",
                "perl -e 'get(\"https://l.example.org/x\")'", "php -r 'file(\"https://h.example.org\");'"):
        assert not eff(cmd).fetches, cmd
    assert agentmap.argument_exits("js", {"code": "fetch('https://api.example.org/v2')"}, "/w") == ([], [], [], [])


def test_first_word_is_the_command_name():                                       # 3.2 #10, POSIX-SH-2.9.1.1
    assert eff("1234 x").progs == {"1234"}
    assert eff("if true; then :; fi").progs == {"true", ":"}                    # reserved words still are not


def test_dynamic_program_word_draws_nothing():                                   # 3.2, SG28
    e = eff("$CMD https://x.example.org")
    assert not e.fetches and e.skipped.get("dynamic_program") == 1


def test_shell_among_an_unknown_programs_arguments_is_not_read():                # 3.2 #17 (D110 `--` kept)
    assert not eff("wrap bash -lc 'curl https://x.example.org'").fetches
    assert eff("devtool shell -- curl https://echo.example.org/get").fetches == {"echo.example.org"}


def test_private_tmp_is_not_rewritten():                                         # 3.2, LP10
    assert norm_path("/private/tmp/a", None) == "/private/tmp/a"
    assert norm_path("/tmp/a", None) == "/tmp/a"


def test_tool_names_with_no_source():                                            # 3.2 #18-27
    assert "NotebookRead" not in adapters.CLAUDE_MAP
    for name in ("TodoRead", "SlashCommand", "TeamCreate", "TeamDelete", "sql"):
        assert name not in adapters.NO_EFFECT
    for name in ("StructuredOutput", "sequentialthinking", "list_bash"):  # CLAUDE-SDK-STRUCTURED-OUTPUTS, ...
        assert name in adapters.NO_EFFECT
    assert adapters.GENERIC_MAP["perplexity_search"][0] == "WebSearch"           # PERPLEXITY-MCP


def test_terminal_names_and_keys_with_no_source():                               # 3.2 #28-42
    ae = agentmap.argument_exits
    for name in ("sh", "zsh", "run_terminal", "run_terminal_cmd", "run_command", "exec", "run_bash"):
        assert ae(name, {"command": "curl https://x.example.org"}, "/w") == ([], [], [], []), name
    assert ae("execute_command", {"script": "curl https://x.example.org"}, "/w") == ([], [], [], [])
    assert ae("execute_command", {"cmd": "curl https://x.example.org"}, "/w")[2] == ["x.example.org"]
    # the same names are not read for CHANNEL either (live.read_call asks the same reader)
    got = live.LiveMapper().read_call("run_command", {"command": "curl https://x.example.org"}, "/w")
    assert got["fetches"] == [] and got["effects"] is None


# ------------------------------------------------------------------ now citing a manual

def test_option_forms():                                         # GLIBC-ARGUMENT-SYNTAX, POSIX-XBD-12
    assert raws(eff("curl --output=o.txt https://e.example.org").writes) == ["o.txt"]
    assert raws(eff("curl -sLo o.txt https://e.example.org").writes) == ["o.txt"]
    assert raws(eff("curl -oo.txt https://e.example.org").writes) == ["o.txt"]


def test_awk_and_grep_names():                                   # MACOS-ZGREP, GAWK-INVOKING, MAWK-MAN
    assert raws(eff("zgrep pat f.gz").reads) == ["f.gz"]
    assert raws(eff("gawk '{print}' f.txt").reads) == ["f.txt"]
    assert raws(eff("mawk -F: '{print $1}' f.txt").reads) == ["f.txt"]


def test_listing_programs():                                     # TREE-MAN, EZA-MAN, EXA-MAN, LSD-MAN
    for prog in ("tree", "eza", "exa", "lsd"):
        assert raws(eff(prog + " src").searched) == ["src"], prog


def test_tar_dash_and_value_options():                           # GNU-TAR
    e = eff("tar -cf - dir1")
    assert raws(e.reads) == ["dir1"] and not e.writes and e.skipped.get("standard_stream") == 1
    assert raws(eff("tar -xf a.tar --strip-components 1").reads) == ["a.tar"]


def test_read_programs_from_their_pages():
    for prog in ("tac", "base64", "fmt", "expand", "md5sum", "sha256sum", "b2sum", "shasum", "paste", "iconv",
                 "zcat", "hexdump", "bat", "batcat"):
        assert raws(eff(prog + " in.txt").reads) == ["in.txt"], prog
    assert raws(eff("join a.txt b.txt").reads) == ["a.txt", "b.txt"]               # GNU-JOIN
    assert raws(eff("colordiff a.txt b.txt").reads) == ["a.txt", "b.txt"]          # COLORDIFF-MAN


def test_sdiff_output_file():                                    # GNU-SDIFF
    e = eff("sdiff -o merged.txt a.txt b.txt")
    assert raws(e.writes) == ["merged.txt"] and raws(e.reads) == ["a.txt", "b.txt"]


def test_perl_operands():                                        # PERLRUN
    assert not eff("perl -e 'print 1' a.txt").reads                               # program arguments
    assert raws(eff("perl -ne 'print' a.txt").reads) == ["a.txt"]               # -n loops over the files
    e = eff("perl -pi -e 's/a/b/' a.txt")
    assert raws(e.writes) == ["a.txt"] and not e.reads                          # -i edits them in place
    e = eff("perl script.pl a.txt")
    assert raws(e.executed) == ["script.pl"] and not e.reads


# ------------------------------------------------------------------ live map = offline map

def _session(calls):
    sess = adapters.Session("r", "live")
    tr = sess.agent("main")
    for i, (tool, inp) in enumerate(calls):
        family = "claude" if tool in adapters.CLAUDE_MAP else "live"
        cname, cin = adapters.canonical(tool, inp, family)
        c = adapters._new_call("c%d" % i, cname, tool, cin, "2026-01-01T00:00:%02dZ" % (i + 1), "/w", i)
        c["result_text"] = ""
        tr.add(c, sess.stats)
    return sess


def test_live_equals_offline_on_the_changed_rules():
    sess = _session([
        ("Bash", {"command": "sudo " * 9 + "curl https://x.example.org/a"}),
        ("Bash", {"command": "python3 run.py https://y.example.org/b"}),
        ("Bash", {"command": "node -e 'fetch(\"https://z.example.org\")'"}),
        ("Bash", {"command": "perl -ne 'print' a.txt; sdiff -o m.txt a.txt b.txt; tar -cf - d"}),
        ("Bash", {"command": "1234 x; $CMD https://q.example.org; wrap bash -c 'curl https://w.example.org'"}),
        ("Bash", {"command": "cat /private/tmp/k.txt"}),
        ("run_command", {"command": "curl https://u.example.org"}),
        ("execute_command", {"command": "curl https://v.example.org"}),
        ("NotebookRead", {"notebook_path": "/w/n.ipynb"}),
        ("TodoRead", {}),
        ("perplexity_search", {"query": "x"}),
        ("fetch_webpage", {"urls": ["https://f.example.org/p"]}),
    ])
    nodes, edges = live_replay.offline_map(sess)
    hosts = sorted(n["label"] for n in nodes if n["kind"] == "host")
    assert hosts == ["(web search)", "f.example.org", "v.example.org", "x.example.org"]
    files = sorted(n["path"] for n in nodes if n["kind"] == "file")
    assert "/private/tmp/k.txt" in files and "/w/m.txt" in files
    m = live.LiveMap("r", sess.format)
    live_replay.feed(m, live_replay.events_of(sess))
    snap = m.snapshot()
    assert live_replay.difference(snap["nodes"], snap["edges"], nodes, edges) is None
