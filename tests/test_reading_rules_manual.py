"""Reading rules changed to what the programs' own manuals say (docs/audit-sources-D-reading-rules.md,
the CONTRADICTED list). Each test names its source by the id used in kavach/lineage/reading_sources.json.
Where the manual has an example of its own, the test uses it (marked "manual's example"); the other
commands are invented one-liners. Nothing here is run: every command is only parsed.
"""
import json
import os
import re

from kavach.lineage import adapters, agentmap
from kavach.lineage.shellparse import parse_shell

HERE = os.path.dirname(os.path.abspath(__file__))
LINEAGE = os.path.join(os.path.dirname(HERE), "kavach", "lineage")


def eff(cmd):
    return parse_shell(cmd, "/w")


def raws(pairs):
    return sorted(raw for _, raw in pairs)


# ------------------------------------------------------------------ the register itself

def test_every_cited_source_is_in_the_register():
    with open(os.path.join(LINEAGE, "reading_sources.json"), encoding="utf-8") as fh:
        sources = json.load(fh)["sources"]
    cited = set()
    for name in os.listdir(LINEAGE):
        if name.endswith(".py"):
            with open(os.path.join(LINEAGE, name), encoding="utf-8") as fh:
                cited.update(re.findall(r"\[src: ([A-Za-z0-9.\-]+)\]", fh.read()))
    assert cited and cited <= set(sources)
    for entry in sources.values():
        assert all(entry.get(k) for k in ("name", "section", "url", "date_read", "copy_sha256", "states"))


# ------------------------------------------------------------------ HTTPie / xh

def test_httpie_request_items_decide_the_method():
    # HTTPIE-DOCS-METHOD, manual's examples: no data -> GET; a data field -> POST
    e = eff("http pie.dev/get")
    assert e.fetches == {"pie.dev"} and not e.sends
    e = eff("http pie.dev/post hello=world")
    assert e.sends == {"pie.dev"} and not e.fetches
    # HTTPIE-DOCS-ITEMS, manual's example: header, query parameter, data field, raw JSON field
    e = eff("http PUT pie.dev/put X-Date:today token==secret name=John age:=29")
    assert e.sends == {"pie.dev"}
    # a header and a query parameter are not request data
    e = eff("http -I pie.dev/get X-Date:today token==secret")
    assert e.fetches == {"pie.dev"} and e.fetched_known == {"pie.dev"}


def test_httpie_d_is_download_and_json_only_sets_the_encoding():
    # HTTPIE-MAN: --download, -d saves the body; --json, -j is about serialisation
    e = eff("http --download https://dl.example.org/archive/master.tar.gz -o out.tgz")
    assert e.fetches == {"dl.example.org"} and not e.sends and raws(e.writes) == ["out.tgz"]
    e = eff("http -I --json pie.dev/get")
    assert e.fetches == {"pie.dev"} and not e.sends


def test_httpie_url_forms_and_offline():
    # HTTPIE-DOCS-URL, manual's examples
    assert eff("https httpie.io/hello").fetches == {"httpie.io"}
    assert eff("http :3000/x").fetches == {"localhost"}
    # HTTPIE-DOCS-OFFLINE, manual's example: nothing is contacted
    e = eff("http --offline POST server.chess/api/games API-Key:ZZZ w=magnus b=hikaru t=180 i=2")
    assert not e.sends and not e.fetches
    # HTTPIE-DOCS-METHOD, manual's example of a method name of one's own
    assert eff("http AHOY pie.dev/post").fetches == {"pie.dev"}


def test_httpie_file_items_and_raw_body():
    # HTTPIE-DOCS-RAW, manual's example
    e = eff("http PUT pie.dev/put @files/data.xml")
    assert e.sends == {"pie.dev"} and raws(e.reads) == ["files/data.xml"]
    # HTTPIE-DOCS-ITEMS: a value taken from a file
    e = eff("http POST pie.dev/post name=@files/text.txt")
    assert raws(e.reads) == ["files/text.txt"]
    # HTTPIE-DOCS-RAW: a here-document is redirected input
    assert eff("http pie.dev/post <<'EOF'\n{}\nEOF").sends == {"pie.dev"}


def test_xh_reads_like_httpie():
    # XH-MAN, manual's examples
    e = eff("xh -d httpbin.org/json -o res.json")
    assert e.fetches == {"httpbin.org"} and raws(e.writes) == ["res.json"]
    assert eff("xh httpbin.org/post name=ahmed age:=24").sends == {"httpbin.org"}
    assert eff("xh get httpbin.org/json id==5 sort==true").fetches == {"httpbin.org"}


def test_curl_is_read_as_before():
    assert eff("curl -d a=b https://c.example.org/x").sends == {"c.example.org"}
    assert eff("curl -o f.html https://c.example.org/x").fetched_known == {"c.example.org"}


# ------------------------------------------------------------------ ssh, sftp, scp, rsync

def test_ssh_G_prints_the_configuration_and_logs_in_nowhere():
    e = eff("ssh -G host.example.org")           # OPENSSH-SSH
    assert not e.sends and not e.fetches
    assert eff("ssh host.example.org uptime").sends == {"host.example.org"}


def test_sftp_with_a_file_path_is_not_a_login():
    e = eff("sftp user@host.example.org:/srv/file.txt")      # OPENSSH-SFTP
    assert e.fetches == {"host.example.org"} and not e.sends
    assert eff("sftp user@host.example.org").sends == {"host.example.org"}
    assert eff("sftp user@host.example.org:/srv/dir/").sends == {"host.example.org"}
    assert eff("sftp sftp://user@host.example.org:2222/srv/file.txt").fetches == {"host.example.org"}


def test_scp_and_rsync_uri_forms_are_remote():
    e = eff("scp scp://user@h1.example.org:2222/srv/a.txt local.txt")    # OPENSSH-SCP
    assert e.fetched_known == {"h1.example.org"} and raws(e.writes) == ["local.txt"] and not e.reads
    e = eff("rsync -av src/ rsync://u@h2.example.org:873/module/dir")    # RSYNC-MAN (push)
    assert e.sends == {"h2.example.org"} and raws(e.reads) == ["src/"] and not e.writes
    e = eff("rsync -av h3.example.org::module/dir dest/")                # RSYNC-MAN (pull, daemon)
    assert e.fetched_known == {"h3.example.org"} and raws(e.writes) == ["dest/"]
    assert eff("rsync h3.example.org:dir/").fetches == {"h3.example.org"}   # one SRC: a listing
    assert raws(eff("scp ./a:b.txt /tmp/x").reads) == ["./a:b.txt"]     # an explicit local name


# ------------------------------------------------------------------ git

def test_git_exec_path_takes_no_separate_word():
    # GIT-MAN: `--exec-path` alone prints and exits; with `=<path>` the sub-command follows
    assert not eff("git --exec-path clone https://h.example.org/r.git").fetches
    assert eff("git --exec-path=/opt/git clone https://h.example.org/r.git").fetches == {"h.example.org"}
    assert eff("git -C /repo -c http.proxy=x fetch https://h.example.org/r.git").fetches == {"h.example.org"}
    # a form the manual does not write: not read
    e = eff("git --git-dir /repo/.git fetch https://h.example.org/r.git")
    assert not e.fetches and e.skipped.get("option_form_not_in_manual") == 1


# ------------------------------------------------------------------ shell grammar

def test_a_here_string_is_the_standard_input():
    # BASH-HERE-STRING
    assert eff("bash <<< 'curl https://s.example.org/a'").fetches == {"s.example.org"}
    assert eff("python3 - <<< 'import requests; requests.get(\"https://p.example.org/x\")'").fetches == \
        {"p.example.org"}


def test_an_unquoted_here_document_body_is_expanded():
    # POSIX-SH-2.7.4, POSIX-SH-2.6.3
    e = eff("cat <<EOF\nload $(curl https://a.example.org/x) and `wget https://b.example.org/y`\nEOF")
    assert e.fetches == {"a.example.org", "b.example.org"} and {"curl", "wget"} <= e.progs
    for quoted in ("'EOF'", '"EOF"', "\\EOF"):
        e = eff("cat <<" + quoted + "\nload $(curl https://a.example.org/x)\nEOF")
        assert not e.fetches and e.progs == {"cat"}


def test_substitutions_in_an_arithmetic_for_and_in_a_default_value():
    # BASH-COMPOUND-ARITH
    e = eff("for ((i=$(curl https://h.example.org/n); i<3; i++)); do echo $i; done")
    assert e.fetches == {"h.example.org"}
    # POSIX-SH-2.6.2
    assert eff("echo ${x:-$(curl https://d.example.org/q)}").fetches == {"d.example.org"}
    assert eff('echo "${x:=$(curl https://d.example.org/q)}"').fetches == {"d.example.org"}


def test_backslash_inside_double_quotes():
    # POSIX-SH-2.2.3: kept, except before $ ` " \ newline
    from kavach.lineage.shellread import read_commands
    words = read_commands(r'''prog "a\b" "c\\d" "e\"f" "g\$h"''')[0][0].words
    assert [w.text for w in words] == ["prog", r"a\b", r"c\d", 'e"f', "g$h"]


def test_eval_runs_its_arguments_as_a_command():
    # POSIX-SH-EVAL
    e = eff("eval 'curl https://e.example.org/x'")
    assert e.fetches == {"e.example.org"} and {"eval", "curl"} <= e.progs
    e = eff("eval curl -d a=b https://e.example.org/x")
    assert e.sends == {"e.example.org"}
    assert eff("eval eval eval eval eval eval 'curl https://e.example.org/x'").progs == {"eval"}


def test_coproc_is_a_reserved_word_in_front_of_a_command():
    # BASH-COPROC
    for cmd in ("coproc curl https://x.example.org/a", "coproc NM { curl https://x.example.org/a; }",
                "coproc { curl https://x.example.org/a; }"):
        e = eff(cmd)
        assert e.progs == {"curl"} and e.fetches == {"x.example.org"}, cmd


# ------------------------------------------------------------------ file utilities

def test_fd_first_operand_is_the_pattern():
    # FD-MAN
    assert raws(eff("fd pattern src lib").searched) == ["lib", "src"]
    assert raws(eff("fd -g '*.py' src").searched) == ["src"]
    assert raws(eff("fd --search-path src --search-path lib pattern").searched) == ["lib", "src"]
    e = eff("fd -e py pattern dir -x wc -l")
    assert raws(e.searched) == ["dir"] and {"fd", "wc"} <= e.progs


def test_ack_and_ag_file_listing_modes():
    assert raws(eff("ack -f lib").searched) == ["lib"]               # ACK-MAN
    assert raws(eff("ack -g pattern lib").searched) == ["lib"]
    assert raws(eff("ack pattern lib").searched) == ["lib"]
    e = eff("ag -g pattern lib")                                     # AG-MAN: not stated, not drawn
    assert not e.searched and e.skipped.get("operands_not_in_manual") == 1


def test_options_that_do_not_take_the_next_word():
    assert raws(eff("ls --color /etc").searched) == ["/etc"]                 # GNU-LS
    assert raws(eff("column -t data.csv").reads) == ["data.csv"]             # COLUMN-*
    assert raws(eff("diff --unified a.txt b.txt").reads) == ["a.txt", "b.txt"]   # GNU-DIFF
    # GNU-STAT / STAT-MACOS: the editions differ, so the word after -f is not read as anything
    e = eff("stat -f word f.txt")
    assert raws(e.searched) == ["f.txt"] and e.skipped.get("option_differs_by_edition") == 1


def test_operands_that_are_written_not_read():
    e = eff("uniq in.txt out.txt")                                   # POSIX-UNIQ
    assert raws(e.reads) == ["in.txt"] and raws(e.writes) == ["out.txt"]
    e = eff("xxd in.bin out.hex")                                    # XXD-MAN
    assert raws(e.reads) == ["in.bin"] and raws(e.writes) == ["out.hex"]
    e = eff("install -d a/b c/d")                                    # GNU-INSTALL
    assert raws(e.writes) == ["a/b", "c/d"] and not e.reads
    e = eff("shred f.txt")                                           # GNU-SHRED
    assert raws(e.writes) == ["f.txt"] and not e.deleted
    assert raws(eff("shred -u f.txt").deleted) == ["f.txt"]


def test_dash_is_a_file_name_for_tee_and_cp():
    assert raws(eff("tee - out.txt").writes) == ["-", "out.txt"]     # POSIX-TEE
    e = eff("cp - dest.txt")                                         # POSIX-CP
    assert raws(e.reads) == ["-"] and raws(e.writes) == ["dest.txt"]
    assert not eff("cat -").reads                                    # elsewhere `-` is still not drawn


def test_operands_that_are_not_files():
    assert raws(eff("awk -f p.awk v=1 data.txt").reads) == ["data.txt", "p.awk"]     # POSIX-AWK
    assert raws(eff("cmp a.bin b.bin 10 20").reads) == ["a.bin", "b.bin"]            # GNU-CMP


def test_xargs_arg_file_is_read():
    # GNU-XARGS, manual's example form: xargs --null --arg-file=list munge
    e = eff("xargs --null --arg-file=list.txt munge")
    assert raws(e.reads) == ["list.txt"] and e.progs == {"munge"}
    assert raws(eff("xargs -a list.txt rm").reads) == ["list.txt"]


# ------------------------------------------------------------------ agent tools

def test_tools_with_an_effect_are_not_no_effect():
    for name in ("EnterWorktree", "ExitWorktree", "Monitor"):
        assert adapters.canonical(name, {}, "claude")[0] != "NoEffect"
    for name in ("write_stdin", "close_agent", "followup_task"):
        assert adapters.canonical(name, {}, "codex")[0] == "Other"
    assert adapters.canonical("write_bash", {}, "copilot")[0] == "Other"
    # CLAUDE-SDK-TS: Monitor's command is read as a command
    assert adapters.canonical("Monitor", {"command": "tail -f log.txt", "description": "d"}, "claude") == \
        ("Bash", {"command": "tail -f log.txt"})


def test_gemini_argument_names():
    # GEMINI-FS-DOCS, GEMINI-GLOB-TS, GEMINI-GREP-TS, GEMINI-SHELL-DOCS
    assert adapters.canonical("list_directory", {"dir_path": "src"}, "gemini") == ("Search", {"path": "src"})
    assert adapters.canonical("glob", {"pattern": "*.py", "dir_path": "src"}, "gemini") == ("Search", {"path": "src"})
    assert adapters.canonical("grep_search", {"pattern": "x", "path": "lib"}, "gemini") == ("Search", {"path": "lib"})
    assert adapters.canonical("run_shell_command", {"command": "ls", "dir_path": "sub"}, "gemini") == \
        ("Bash", {"command": "ls", "workdir": "sub"})


def _draw(name, inp):
    g, st = agentmap.Graph(), agentmap.MapState()
    g.node("agent:main", "agent", "main", agent_type="main")
    call = adapters._new_call("c1", name, name, inp, "2026-01-01T00:00:00Z", "/w", 0)
    agentmap.draw_call(g, st, "main", call, 0)
    return g


def test_gemini_web_fetch_urls_are_inside_the_prompt():
    # GEMINI-WEB-FETCH-DOCS
    cname, cin = adapters.canonical(
        "web_fetch", {"prompt": "Summarise https://docs.example.org/a and http://b.example.org/c please"}, "gemini")
    assert cname == "WebFetch"
    g = _draw(cname, cin)
    assert {n for n in g.nodes if n.startswith("host:")} == {"host:docs.example.org", "host:b.example.org"}
    cname, cin = adapters.canonical("web_fetch", {"url": "https://u.example.org/x"}, "copilot")
    assert {n for n in _draw(cname, cin).nodes if n.startswith("host:")} == {"host:u.example.org"}


# ====================================================================== Job 2: source or remove

def test_inline_code_flags_are_per_interpreter():
    # PYTHON-CMDLINE: -c is code; -E is "ignore environment", the script still runs
    assert eff("python3 -c 'import requests; requests.get(\"https://p.example.org/x\")'").fetches == {"p.example.org"}
    assert raws(eff("python3 -E run.py").executed) == ["run.py"]
    assert not eff("python3 -m http.server").executed
    # NODE-CLI: -e / -p are code (no script runs; its text is not read for URLs: docs/mapper-rules-fix-plan.md
    # 3.2 #6); -c only checks the script
    e = eff("node -e 'fetch(\"https://n.example.org/x\")' app.js")
    assert not e.executed and not e.fetches
    # mapper-fixes (6 Dec 2026): a syntax check reads the script and runs nothing (NODE-CHECK: "Syntax check the
    # script without executing."; RUBY-CHECK: "check the syntax of the script and exit without executing"). The
    # two lines below used to say the script was executed, against the comment above them.
    assert not eff("node -c app.js").executed and raws(eff("node -c app.js").reads) == ["app.js"]
    # RUBY-MAN: -c checks, -e is code
    assert not eff("ruby -c s.rb").executed and raws(eff("ruby -c s.rb").reads) == ["s.rb"]
    # PHP-CLI-OPTIONS: -r is code, -c takes the ini path, -f names the file
    e = eff("php -c /etc/php.ini -f page.php")
    assert raws(e.executed) == ["page.php"]
    e = eff("php -r 'file_get_contents(\"https://h.example.org/x\");'")
    assert not e.executed and not e.fetches
    # JULIA-CLI: -p takes a number; the script still runs
    assert raws(eff("julia -p 4 sim.jl").executed) == ["sim.jl"]
    # only the value of the inline option is program text, not the later arguments (they are argv)
    assert eff("python3 -c 'print(1)' 'https://not.example.org/x'").fetches == set()


def test_deno_and_bun_sub_commands():
    assert raws(eff("deno run main.ts").executed) == ["main.ts"]                 # DENO-RUN-DOCS
    e = eff("deno eval 'fetch(\"https://d.example.org/x\")'")                  # DENO-EVAL-DOCS
    assert not e.executed and not e.fetches        # inline code; not read for URLs (plan 3.2 #6)
    assert raws(eff("bun run index.js").executed) == ["index.js"]                # BUN-RUN-DOCS
    assert raws(eff("bun index.tsx").executed) == ["index.tsx"]


def test_wrappers_and_runners_from_their_synopses():
    assert eff("sudo -u bob -h h1 cat f.txt").progs == {"cat"}                   # SUDO-MAN
    assert eff("timeout -k 5 10 curl https://t.example.org/x").fetches == {"t.example.org"}   # POSIX-TIMEOUT
    assert eff("doas -u www ls /srv").progs == {"ls"}                            # DOAS-MAN
    assert eff("caffeinate -t 60 make").progs == {"make"}                        # CAFFEINATE-MACOS
    # UV-RUN-DOCS, manual's example
    assert eff("uv run --with httpx==0.26.0 python -c 'import httpx'").progs == {"python"}
    assert raws(eff("uv run example.py").executed) == ["example.py"]            # UV-SCRIPTS-DOCS, manual's example
    assert eff("conda run -n env1 pytest").progs == {"pytest"}                   # CONDA-RUN
    assert eff("poetry run pytest tests/").progs == {"pytest"}                   # POETRY-CLI, manual's example
    # NPX-MAN, manual's example form: the string of -c is a command line
    assert eff("npx -c 'curl https://n.example.org/x'").fetches == {"n.example.org"}
    assert eff("command -v git").progs == set()                                  # POSIX-COMMAND


def test_programs_that_do_not_read_file_content():
    for cmd in ("stat f.txt", "readlink f.txt", "realpath f.txt"):
        e = eff(cmd)                                                             # GNU-STAT, POSIX-READLINK, POSIX-REALPATH
        assert raws(e.searched) == ["f.txt"] and not e.reads, cmd
    assert not eff("vimdiff a.txt b.txt").reads                                  # VIMDIFF-MAN: an editor, not a reader


def test_jq_from_file_and_sftp_single_destination():
    e = eff("jq -f prog.jq data.json")                                           # JQ-MAN
    assert raws(e.reads) == ["data.json", "prog.jq"]
    e = eff("sftp host.example.org extra")                                       # OPENSSH-SFTP: one destination
    assert e.sends == {"host.example.org"} and not e.writes


def test_names_without_a_source_are_not_in_the_tables():
    for name in ("AwaitShell", "ReadLints", "report_intent", "callmcptool", "StrReplace", "rg"):
        assert adapters.canonical(name, {"path": "x"}, "cursor")[0] == "Other", name
    for name in ("TaskStop", "KillShell", "SendMessage", "Skill", "ReadMcpResourceTool"):
        assert adapters.canonical(name, {}, "claude")[0] == "Other", name


# ====================================================================== Job 5: programs the map did not read

def test_dd_mkdir_chmod_chown_test():
    e = eff("dd if=in.img of=out.img bs=1M")                                     # POSIX-DD
    assert raws(e.reads) == ["in.img"] and raws(e.writes) == ["out.img"]
    assert raws(eff("mkdir -p -m 755 a/b c").writes) == ["a/b", "c"]            # POSIX-MKDIR
    assert raws(eff("chmod -R 755 bin/run.sh").writes) == ["bin/run.sh"]        # POSIX-CHMOD
    assert raws(eff("chown user:grp f.txt").writes) == ["f.txt"]                # POSIX-CHOWN
    assert raws(eff("test -f conf.yml && [ -d out ]").searched) == ["conf.yml", "out"]   # POSIX-TEST


def test_mv_and_ln():
    e = eff("mv a.txt b.txt")                                                    # POSIX-MV
    assert raws(e.reads) == ["a.txt"] and raws(e.deleted) == ["a.txt"] and raws(e.writes) == ["b.txt"]
    e = eff("ln -s target.txt link.txt")                                         # POSIX-LN
    assert raws(e.writes) == ["link.txt"] and not e.reads


def test_find_actions():
    e = eff("find src -name '*.tmp' -exec rm {} ';'")                            # POSIX-FIND
    assert raws(e.searched) == ["src"] and {"find", "rm"} <= e.progs
    e = eff("find . -type f -fprint list.txt")                                   # GNU-FIND
    assert raws(e.writes) == ["list.txt"]
    # GNU-FIND, manual's example: the files removed are not named in the command
    assert eff("find . -depth -name '.#*' -delete").skipped.get("find_delete_files_not_named") == 1


def test_tar_members_and_old_style_options():
    e = eff("tar czf out.tgz src docs")                                          # GNU-TAR, old option style
    assert raws(e.writes) == ["out.tgz"] and raws(e.reads) == ["docs", "src"]
    e = eff("tar -xzf in.tgz -C dest")
    assert raws(e.reads) == ["in.tgz"] and raws(e.writes) == ["dest"]
    assert raws(eff("tar tf in.tar").reads) == ["in.tar"]


def test_docker_cp_kubectl_and_aria2c():
    # DOCKER-CP, manual's examples
    assert raws(eff("docker cp ./some_file CONTAINER:/work").reads) == ["./some_file"]
    assert raws(eff("docker cp CONTAINER:/var/logs/ /tmp/app_logs").writes) == ["/tmp/app_logs"]
    # KUBECTL-CP, manual's example
    assert raws(eff("kubectl cp /tmp/foo some-namespace/some-pod:/tmp/bar").reads) == ["/tmp/foo"]
    assert raws(eff("kubectl apply -f deploy.yaml").reads) == ["deploy.yaml"]   # KUBECTL-APPLY
    assert eff("kubectl apply -f https://k.example.org/m.yaml").fetches == {"k.example.org"}
    e = eff("aria2c -o f.iso https://dl.example.org/f.iso")                     # ARIA2C-MAN
    assert e.fetched_known == {"dl.example.org"} and raws(e.writes) == ["f.iso"]


# ====================================================================== needs of other parts of Kavach

def test_git_remote_and_npm_config_stage_a_value_and_contact_nothing():
    e = eff("git remote add origin https://g.example.org/r.git")                 # GIT-REMOTE, GIT-CONFIG-FILE
    assert not e.fetches and not e.sends
    assert e.staged_writes == [("/w/.git/config", ".git/config", "add", ("g.example.org",))]
    e = eff("git remote set-url origin git@g2.example.org:team/r.git")
    assert e.staged_writes[0][3] == ("g2.example.org",)
    for cmd in ("npm config set registry https://reg.example.org/", "npm config set registry=https://reg.example.org/"):
        e = eff(cmd)                                                             # NPM-CONFIG, NPMRC
        assert e.staged_writes == [("/~/.npmrc", "~/.npmrc", "add", ("reg.example.org",))] and not e.fetches, cmd


def test_config_lines_with_spaces_are_read_for_the_files_whose_manual_says_so():
    from kavach.lineage.shellparse import staged_hosts
    text = '[remote "origin"]\n\turl = https://g.example.org/r.git\n'
    assert staged_hosts(text, "/w/.git/config") == ("g.example.org",)            # GIT-CONFIG-FILE
    assert staged_hosts("registry = https://reg.example.org/\n", "/home/u/.npmrc") == ("reg.example.org",)   # NPMRC
    assert staged_hosts("url = https://g.example.org/r.git\n", "/w/notes.txt") == ()


def test_the_write_and_delete_queries():
    from kavach.lineage.shellparse import deleted_paths, deletes_path, written_paths, writes_path
    assert writes_path("echo x > .github/workflows/ci.yml", ".github/workflows/ci.yml", "/w") is True
    assert writes_path("cat > .github/workflows/ci.yml <<'EOF'\non: push\nEOF", "/w/.github/workflows/ci.yml", "/w") is True
    assert writes_path("cat .github/workflows/ci.yml", ".github/workflows/ci.yml", "/w") is False
    assert writes_path("sed -i 's/a/b/' ci.yml", "ci.yml", "/w") is True
    # PYTHON-OPEN: a one-line Python program that opens the file for writing
    assert writes_path("python3 -c \"open('ci.yml', 'w').write('x')\"", "ci.yml", "/w") is True
    assert writes_path("python3 -c \"print(open('ci.yml').read())\"", "ci.yml", "/w") is False
    # deletions are reported apart from writes
    assert writes_path("rm ci.yml", "ci.yml", "/w") is False and deletes_path("rm ci.yml", "ci.yml", "/w") is True
    assert deleted_paths("mv a.txt b.txt", "/w") == {"/w/a.txt"} and written_paths("mv a.txt b.txt", "/w") == {"/w/b.txt"}
    assert writes_path("if then fi ((", "x", "/w") in (None, False)
