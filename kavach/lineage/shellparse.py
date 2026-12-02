"""Shell command -> file / host effects, for the agent map. Fixed rules only; evidence, not proof.

Two stages:

1. **Split into simple commands.** First choice is Kavach's shell reader (`kavach.ministers.shell_ast`,
   tree-sitter-bash), used through `shellread.py`. The reader's tree says what each word is: a word of a
   simple command, a reserved word, a loop variable or item, a `case` pattern, a function name, a
   redirect target, a here-document body. Only the words of simple commands and the redirect targets
   reach stage 2. If the reader has no tree for the text (it is not valid shell), the text is cut at
   safe line ends and the reader is tried on each piece; a small quote-aware tokenizer is used only for
   the lines the reader still rejects. All paths give the same shape: a list of `SimpleCommand` with
   words (unquoted text, plus whether the word was quoted or contains an expansion) and redirections.

   `kavach.ministers.shell_words.canonical_view` is deliberately NOT used: it rewrites glob words into
   well-known credential locations (right for blocking, wrong for drawing, where it would invent
   file nodes).

2. **Give each word a role** using per-program argument rules: which option takes a value, which
   positional is a pattern/script/filter (grep, sed, awk, jq, ...), which positionals are files read,
   written, searched, executed or deleted. A word becomes a file node only if it also passes
   `is_pathish` (no spaces, quotes, shell or glob metacharacters, no unresolved `$` expansion, no URL).

General rules only. Nothing here names a dataset, a benchmark or a specific session.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from .shellread import SimpleCommand, Word, read_commands

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>`)]+", re.I)
MAX_CMD = 100_000
_WIN_ABS = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
MAX_DEPTH = 3


@dataclass
class Effects:
    reads: Set[Tuple[str, str]] = field(default_factory=set)     # (normalised path, raw word)
    writes: Set[Tuple[str, str]] = field(default_factory=set)
    searched: Set[Tuple[str, str]] = field(default_factory=set)
    executed: Set[Tuple[str, str]] = field(default_factory=set)
    deleted: Set[Tuple[str, str]] = field(default_factory=set)
    sends: Set[str] = field(default_factory=set)
    fetches: Set[str] = field(default_factory=set)
    progs: Set[str] = field(default_factory=set)
    parser: str = ""          # "reader" | "reader-chunks" | "reader+fallback" | "fallback" | "failed"
    skipped: Dict[str, int] = field(default_factory=dict)  # why candidate words were not drawn
    # ---- additions (docs/mapper-additions-prereg.md); none of them changes a field above
    # hosts of `fetches` whose direction is known to be retrieval only (a download program without a
    # sending option, a copy FROM a remote); every other host of `fetches` is "contacted, direction unknown"
    fetched_known: Set[str] = field(default_factory=set)
    # NAME -> host (or None: given a value that is not one whole URL) for assignments that stay in the
    # shell after this command: a bare `NAME=value` and the declaration built-ins (`export NAME=value`)
    assigned: Dict[str, Optional[str]] = field(default_factory=dict)
    # NAME -> host for `NAME=value cmd`: exported to that one command only (POSIX 2.9.1)
    prefix_assigned: Dict[str, str] = field(default_factory=dict)
    unset: Set[str] = field(default_factory=set)              # names given to `unset`
    var_refs: Set[str] = field(default_factory=set)           # $NAME used, not assigned earlier in this text
    # (normalised path, raw word, "set" | "add", hosts) for a here-document written to a file by cat / tee
    staged_writes: List[Tuple[str, str, str, Tuple[str, ...]]] = field(default_factory=list)


# ------------------------------------------------------------------ helpers

def norm_path(p: str, cwd: Optional[str]) -> str:
    p = p.strip()
    if _WIN_ABS.match(p) or (cwd and _WIN_ABS.match(cwd)):
        import ntpath  # Windows paths: never join onto a POSIX cwd, never mix separators
        if not _WIN_ABS.match(p) and cwd:
            p = ntpath.join(cwd, p)
        p = ntpath.normpath(p)
        return p[0].upper() + p[1:] if len(p) > 1 and p[1] == ":" else p
    if p.startswith("~"):
        p = "/~" + p[1:] if p == "~" or p.startswith("~/") else p  # never expand to the analyst's home
    if not os.path.isabs(p) and cwd:
        p = os.path.join(cwd, p)
    p = os.path.normpath(p)
    if p.startswith("/private/tmp/"):
        p = p[len("/private"):]
    return p


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "?").lower()
    except ValueError:
        return "?"


_PATH_BAD = set(" \t\n\r\x0b\x0c|&;<>()$`\"'\\*?[]{}!^#")
_NUMERIC = re.compile(r"^[\d.,:+\-]+$")
_REMOTE = re.compile(r"^(?:[\w.\-]+@)?[\w.\-]+:(?!//)")  # user@host:path / host:path


def is_pathish(w: str) -> bool:
    """Could this word be a concrete file path? (character test only; no filesystem access)."""
    if not w or len(w) > 1024 or w.startswith("-") or "://" in w:
        return False
    if any(c in _PATH_BAD for c in w) or any(ord(c) < 32 for c in w):
        return False
    if _NUMERIC.match(w):
        return False
    return True


COMMON_EXTENSIONLESS = frozenset({
    "Makefile", "makefile", "GNUmakefile", "Dockerfile", "Containerfile", "LICENSE", "LICENCE", "README",
    "CHANGELOG", "NOTICE", "AUTHORS", "CODEOWNERS", "Gemfile", "Rakefile", "Procfile", "Vagrantfile",
    "Justfile", "justfile", "Brewfile", "Pipfile", "Jenkinsfile", "Caddyfile", "Snakefile", "BUILD", "WORKSPACE",
    "go.mod", "go.sum", "VERSION", "TODO", "CONTRIBUTING", "COPYING", "INSTALL", "OWNERS",
})
_EXT = re.compile(r"\.[A-Za-z0-9_+\-]{1,12}$")


_ABS_BAD = set("\n\r\t|;&<>`$*?\"'")


def looks_like_path(w: str, strict: bool = False) -> bool:
    """Shape test used by the quality check, independent of which program the word came from.
    A word looks like a path if it is pathish AND (has a '/', an extension, is a dotfile or a well-known
    extensionless project file). v2 (default): an absolute POSIX or Windows path may also contain spaces,
    brackets and parentheses (real folder names such as "Application Support" or "[id]"), but never shell
    operators, quotes, `$`, glob stars or control characters. strict=True is the v1 test (round 1)."""
    if not strict and (w.startswith("/") or _WIN_ABS.match(w)) and len(w) <= 1024 and len(w) > 1:
        return not any(c in _ABS_BAD or ord(c) < 32 for c in w)
    if not is_pathish(w):
        return False
    base = w.rstrip("/").rsplit("/", 1)[-1]
    if w == "~":
        return True
    if "/" in w or w in (".", ".."):
        # a path, unless it is clearly an expression like s/a/b/ or a/b/g (empty or 1-char tail segments)
        return not re.match(r"^[sy]/.*/.*/[gimpx0-9]*$", w)
    return bool(_EXT.search(base) or base.startswith(".") or base in COMMON_EXTENSIONLESS)


# ------------------------------------------------------------------ stage 1b: fallback tokenizer

HEREDOC_START = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][\w.\-]*)\2")


def _drop_heredocs(cmd: str) -> str:
    """Remove heredoc bodies (lines after a `<<DELIM` line up to the DELIM line). The `<<DELIM` marker
    itself is removed too, so `cat > f <<EOF` keeps only `cat > f`."""
    lines = cmd.split("\n")
    out, pending = [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        if pending:
            strip_tabs, delim = pending[0]
            if (line.lstrip("\t") if strip_tabs else line).strip() == delim:
                pending.pop(0)
            i += 1
            continue
        for m in HEREDOC_START.finditer(line):
            pending.append((m.group(1) == "-", m.group(3)))
        out.append(HEREDOC_START.sub(" ", line))
        i += 1
    return "\n".join(out)


_OPS = ("&&", "||", ";;", "|&", ";", "&", "|", "\n", "(", ")")
_REDIR = re.compile(r"^(\d*|&)(>>|>\||>&|>|<&|<>|<)")


def _fallback_commands(cmd: str) -> Optional[List[SimpleCommand]]:
    s = _drop_heredocs(cmd)
    cmds: List[SimpleCommand] = []
    words: List[Tuple[str, bool, bool, bool]] = []  # text, quoted, dynamic, is_redirect_op
    cur, quoted, dyn, in_word = [], False, False, False
    i, n = 0, len(s)

    def end_word():
        nonlocal cur, quoted, dyn, in_word
        if in_word:
            words.append(("".join(cur), quoted, dyn, False))
        cur, quoted, dyn, in_word = [], False, False, False

    def end_cmd():
        end_word()
        if words:
            sc = SimpleCommand()
            j = 0
            while j < len(words):
                t, q, d, is_op = words[j]
                if is_op:
                    op = t
                    if j + 1 < len(words) and not words[j + 1][3]:
                        tt, tq, td, _ = words[j + 1]
                        if not op.endswith("&"):
                            sc.redirects.append((op, Word(tt, tq, td)))
                        j += 2
                        continue
                    j += 1
                    continue
                sc.words.append(Word(t, q, d))
                j += 1
            cmds.append(sc)
        words.clear()

    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            if s[i + 1] == "\n":
                i += 2
                continue
            cur.append(s[i + 1]); in_word = True; quoted = True
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                return None
            cur.append(s[i + 1:j]); in_word = True; quoted = True
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            buf = []
            while j < n and s[j] != '"':
                if s[j] == "\\" and j + 1 < n:
                    # [src: POSIX-SH-2.2.3] kept unless before $ ` " \ or a newline
                    if s[j + 1] in '$`"\\':
                        buf.append(s[j + 1])
                    elif s[j + 1] != "\n":
                        buf.append(s[j:j + 2])
                    j += 2; continue
                if s[j] in "$`":
                    dyn = True
                buf.append(s[j]); j += 1
            if j >= n:
                return None
            cur.append("".join(buf)); in_word = True; quoted = True
            i = j + 1
            continue
        if c == "$" and s.startswith("$(", i) or c == "`":
            # command substitution / arithmetic: its text is not this command's words
            if c == "`":
                j = s.find("`", i + 1)
                if j < 0:
                    return None
                i = j + 1
            else:
                depth, j = 0, i + 1
                while j < n:
                    if s[j] == "(":
                        depth += 1
                    elif s[j] == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                if j >= n:
                    return None
                i = j + 1
            cur.append("$()"); in_word = True; dyn = True
            continue
        if c in "$`":
            dyn = True
        if c == "#" and not in_word:
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in " \t\r":
            end_word(); i += 1; continue
        if c in "<>" or (c == "&" and s.startswith("&>", i)):
            if in_word and "".join(cur).isdigit() and not quoted:
                cur, in_word = [], False  # fd number prefix (2>file)
            else:
                end_word()
            m = _REDIR.match(s, i)
            if m:
                words.append((m.group(2), False, False, True))
                i = m.end()
                continue
        op = next((o for o in _OPS if s.startswith(o, i)), None)
        if op:
            end_cmd(); i += len(op); continue
        cur.append(c); in_word = True
        i += 1
    end_cmd()
    return cmds


# POSIX.1-2024, Shell Command Language, 2.4 Reserved Words. A reserved word is never a program. The reader
# keeps them out by structure; this list is the same rule for the lines only the tokenizer could read.
POSIX_RESERVED = frozenset({"!", "{", "}", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in",
                            "then", "until", "while"})
# Words that open a construct in bash's grammar too (Bash Reference Manual, "Reserved Words"). Used only by
# the tokenizer's small grammar below, to know where a command starts; never to hide a word from the map.
_BASH_ALSO_RESERVED = frozenset({"select", "function", "[[", "]]", "time", "coproc"})
_FALLBACK_KEYWORDS = POSIX_RESERVED | _BASH_ALSO_RESERVED
_PROG_OK = re.compile(r"^[A-Za-z0-9_./+~@][A-Za-z0-9_./+~@:,=-]*$")
MAX_CHUNK_LINES = 40
MAX_LINES_FOR_CHUNKING = 300


def _clean_fallback(cmds: List[SimpleCommand]) -> List[SimpleCommand]:
    """The fallback tokenizer does not know compound statements. Drop leading reserved words, and drop
    `for x in ...` / `case x in` headers whose words are loop items or patterns, not a command."""
    out = []
    for sc in cmds:
        ws = list(sc.words)
        while ws and not ws[0].quoted and ws[0].text in _FALLBACK_KEYWORDS:
            head = ws[0].text
            ws = ws[1:]
            if head in ("for", "select", "case", "function", "[["):
                ws = []
        if ws or sc.redirects:
            out.append(SimpleCommand(ws, sc.redirects))
    return out


def _safe_lines(s: str) -> List[str]:
    """Split at newlines that are outside quotes, `$(...)` and backticks (a multi-line quoted commit
    message stays one piece)."""
    out, start, i, n = [], 0, 0, len(s)
    sq = dq = bq = False
    depth = 0
    while i < n:
        c = s[i]
        if sq:
            if c == "'":
                sq = False
        elif c == "\\":
            i += 2
            continue
        elif dq:
            if c == '"':
                dq = False
            elif c == "$" and s.startswith("$(", i):
                depth += 1
        elif c == "'":
            sq = True
        elif c == '"':
            dq = True
        elif c == "`":
            bq = not bq
        elif c == "$" and s.startswith("$(", i):
            depth += 1
            i += 2
            continue
        elif c == "(" and depth:
            depth += 1
        elif c == ")" and depth:
            depth -= 1
        elif c == "\n" and not (sq or dq or bq or depth):
            out.append(s[start:i])
            start = i + 1
        i += 1
    out.append(s[start:])
    return out


def split_commands(cmd: str, functions: Optional[Set[str]] = None) -> Tuple[List[SimpleCommand], str]:
    """The reader on the whole command; if it has no tree, the reader on the command with here-document
    bodies removed; then the reader on the largest line chunks it accepts, with the fallback tokenizer
    only for lines it rejects. Names of shell functions defined in the text are added to `functions`."""
    if len(cmd) > MAX_CMD:
        return [], "failed"
    if functions is None:
        functions = set()

    def read(text: str) -> Optional[List[SimpleCommand]]:
        got = read_commands(text)
        if got is None:
            return None
        functions.update(got[1])
        return got[0]

    sc = read(cmd)
    if sc is not None:
        return sc, "reader"
    s2 = _drop_heredocs(cmd)
    sc = read(s2) if s2 != cmd else None
    if sc is not None:
        return sc, "reader"
    lines = _safe_lines(s2)
    if 1 < len(lines) <= MAX_LINES_FOR_CHUNKING:
        out: List[SimpleCommand] = []
        i, used_fallback, failed = 0, False, False
        while i < len(lines):
            got = None
            for j in range(min(len(lines), i + MAX_CHUNK_LINES), i, -1):
                chunk = "\n".join(lines[i:j])
                if not chunk.strip():
                    got = ([], j)
                    break
                r = read(chunk)
                if r is not None:
                    got = (r, j)
                    break
            if got is None:
                fb = _fallback_commands(lines[i])
                used_fallback = True
                if fb is None:
                    failed = True
                else:
                    out.extend(_clean_fallback(fb))
                i += 1
            else:
                out.extend(got[0])
                i = got[1]
        return _recovered(out), ("reader+fallback" if used_fallback else "reader-chunks") + ("+partial" if failed else "")
    sc = _fallback_commands(s2)
    if sc is not None:
        return _recovered(_clean_fallback(sc)), "fallback"
    return [], "failed"


def _recovered(cmds: List[SimpleCommand]) -> List[SimpleCommand]:
    """Mark commands that were read from pieces of a text the reader rejected as a whole. Such a text is
    often not shell at all (another language's script, a list literal), so its pieces are weaker evidence."""
    for sc in cmds:
        sc.recovered = True
    return cmds


# ------------------------------------------------------------------ stage 2: argument roles

WRAPPERS_SIMPLE = {"sudo", "nohup", "time", "exec", "command", "builtin", "stdbuf", "ionice", "caffeinate",
                   "unbuffer", "chronic", "doas", "noglob"}
WRAPPER_VALUE_OPTS = {"sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-U"}, "nice": {"-n"}, "ionice": {"-c", "-n"},
                      "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k", "--signal", "--kill-after"},
                      "env": {"-u", "-C", "--unset", "--chdir", "-S"}}
RUNNER_PREFIX = {("uv", "run"), ("poetry", "run"), ("pipenv", "run"), ("pnpm", "exec"), ("yarn", "exec"),
                 ("bundle", "exec"), ("conda", "run"), ("pixi", "run"), ("hatch", "run"), ("rye", "run")}
RUNNER_SIMPLE = {"npx", "bunx", "pnpx"}

PATTERN_FIRST = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "sed", "gsed", "awk", "gawk", "mawk",
                 "nawk", "jq", "yq", "gojq"}
SEARCH_PROGS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
LIST_PROGS = {"ls", "tree", "du", "exa", "eza", "lsd"}
READ_PROGS = {"cat", "tac", "head", "tail", "less", "more", "wc", "diff", "cmp", "sort", "uniq", "cut", "nl", "od",
              "xxd", "hexdump", "strings", "file", "stat", "md5sum", "md5", "sha1sum", "sha256sum", "sha512sum",
              "shasum", "b2sum", "base64", "column", "comm", "paste", "join", "fold", "fmt", "iconv", "zcat",
              "bat", "batcat", "readlink", "realpath", "jq", "yq", "gojq", "awk", "gawk", "mawk", "nawk", "sed",
              "gsed", "perl", "grep", "egrep", "fgrep", "zgrep", "colordiff", "sdiff", "vimdiff", "tac", "expand"}
INTERPRETERS = re.compile(r"^(python(\d+(\.\d+)*)?|pypy3?|node|nodejs|bash|sh|zsh|dash|ksh|fish|ruby|php|"
                          r"deno|bun|tsx|ts-node|Rscript|lua|julia|osascript|pwsh|powershell)$")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}

# options that take the NEXT word as their value (per program). Words joined as --opt=value never need this.
VALUE_OPTS: Dict[str, Set[str]] = {
    "grep": {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--regexp", "--file", "--max-count",
             "--after-context", "--before-context", "--context", "--include", "--exclude", "--exclude-dir",
             "--exclude-from", "--label", "--group-separator"},
    "rg": {"-e", "-f", "-g", "-t", "-T", "-m", "-A", "-B", "-C", "-j", "-M", "-E", "-r", "--glob", "--iglob",
           "--type", "--type-not", "--max-count", "--max-depth", "--max-columns", "--regexp", "--file",
           "--replace", "--context", "--after-context", "--before-context", "--sort", "--sortr", "--encoding",
           "--threads", "--max-filesize", "--type-add", "--pre", "--pre-glob", "--path-separator", "--colors",
           "--color", "--ignore-file", "--context-separator", "--field-match-separator", "-d", "--maxdepth"},
    "ag": {"-G", "-A", "-B", "-C", "-m", "--file-search-regex", "--ignore", "--depth", "-g"},
    "ack": {"-A", "-B", "-C", "-m", "--type", "--match", "-g"},
    "sed": {"-e", "-f", "-l", "--expression", "--file", "--line-length"},
    "awk": {"-f", "-v", "-F", "--file", "--assign", "--field-separator"},
    "jq": {"-f", "--from-file", "--indent", "-L"},
    "yq": {"-f", "--from-file", "-o", "--output-format", "-p", "--input-format", "-I", "--indent"},
    "perl": {"-e", "-E", "-I", "-M", "-m", "-x", "-l", "-0", "-F"},
    "head": {"-n", "-c", "--lines", "--bytes"},
    "tail": {"-n", "-c", "--lines", "--bytes", "-s", "--pid", "--sleep-interval"},
    "sort": {"-k", "-t", "-o", "-T", "-S", "--key", "--field-separator", "--output", "--parallel",
             "--buffer-size", "--temporary-directory"},
    "cut": {"-d", "-f", "-c", "-b", "--delimiter", "--fields", "--characters", "--bytes"},
    "uniq": {"-f", "-s", "-w"},
    # [src: GNU-DIFF] --unified[=LINES] and --context[=LINES] take a value only when joined with `=`
    "diff": {"-U", "-C", "-x", "-X", "-I", "-L", "--exclude", "--label", "-F"},
    "tar": {"-f", "-C", "-X", "-T", "-b", "--file", "--directory", "--exclude", "--exclude-from", "-I",
            "--use-compress-program", "-H", "--format", "--transform", "--strip-components"},
    "find": set(),
    "curl": {"-o", "-X", "-H", "-d", "-F", "-u", "-A", "-e", "-b", "-c", "-T", "-w", "-m", "-x", "-K", "-r", "-C",
             "-E", "-U", "-Y", "-y", "-z", "-Q", "--output", "--request", "--header", "--data", "--data-raw",
             "--data-binary", "--data-urlencode", "--data-ascii", "--form", "--form-string", "--user",
             "--user-agent", "--referer", "--cookie", "--cookie-jar", "--upload-file", "--write-out",
             "--max-time", "--connect-timeout", "--proxy", "--retry", "--retry-delay", "--retry-max-time",
             "--config", "--cacert", "--capath", "--cert", "--key", "--range", "--continue-at", "--resolve",
             "--limit-rate", "--json", "--url", "--output-dir", "--dump-header", "-D", "--trace",
             "--trace-ascii", "--stderr", "--interface", "--local-port", "--max-filesize", "--max-redirs",
             "--oauth2-bearer", "--aws-sigv4", "--variable", "--expand-url", "--unix-socket"},
    "wget": {"-O", "-o", "-a", "-P", "-U", "-e", "-t", "-T", "-w", "-i", "-B", "--header", "--post-data",
             "--post-file", "--body-data", "--body-file", "--method", "--output-document", "--output-file",
             "--directory-prefix", "--user-agent", "--user", "--password", "--tries", "--timeout",
             "--input-file", "--load-cookies", "--save-cookies", "--referer"},
    "tee": set(),
    "cp": {"-t", "-S", "--target-directory", "--suffix"},
    "mv": {"-t", "-S", "--target-directory", "--suffix"},
    "install": {"-t", "-m", "-o", "-g", "-S", "--target-directory", "--mode", "--owner", "--group"},
    "ln": {"-t", "-S", "--target-directory", "--suffix"},
    "rm": set(),
    "touch": {"-d", "-t", "-r", "--date", "--reference"},
    # [src: OPENSSH-SCP] synopsis
    "scp": {"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"},
    "rsync": {"-e", "--rsh", "--exclude", "--include", "--exclude-from", "--include-from", "--filter", "-f",
              "--files-from", "--log-file", "--rsync-path", "--chmod", "-T", "--temp-dir", "--port"},
    # ssh(1) / sftp(1), OpenSSH: options that take a value
    "ssh": {"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p",
            "-Q", "-R", "-S", "-W", "-w"},
    "sftp": {"-B", "-b", "-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-R", "-S", "-s", "-X"},
    "mosh": {"-p", "--port", "--ssh", "--predict", "--family", "--server", "--client"},
    "xargs": {"-I", "-n", "-P", "-d", "-E", "-L", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
              "--replace", "--arg-file", "--max-lines"},
    "python": {"-W", "-X", "-Q"},
    "node": {"-r", "--require", "--loader", "--import", "--experimental-loader", "--env-file", "--inspect-port",
             "--input-type", "--stack-size", "--max-old-space-size"},
    "ruby": {"-r", "-I", "-C", "-E", "-F"},
    # [src: GNU-LS] --color[=WHEN] takes a value only when joined with `=`
    "ls": {"-I", "--ignore", "-w", "--width", "--sort", "--format", "--time-style", "-T",
           "--hide", "--block-size"},
    "tree": {"-L", "-I", "-P", "--filelimit", "-o", "--charset"},
    "du": {"-d", "--max-depth", "--exclude", "-B", "--block-size", "-t", "--threshold", "-X"},
    # [src: FD-MAN] options written with a value. -g/--glob is a flag; -x/-X start a command (FD_EXEC)
    "fd": {"--and", "--max-results", "-d", "--max-depth", "--min-depth", "--exact-depth", "-t", "--type", "-e",
           "--extension", "-E", "--exclude", "--ignore-contain", "--ignore-file", "-c", "--color", "-j",
           "--threads", "-S", "--size", "--changed-within", "--changed-before", "-o", "--owner", "-C",
           "--base-directory", "--path-separator", "--search-path", "--format", "--batch-size"},
    "base64": {"-w", "--wrap"},
    # [src: COLUMN-UTIL-LINUX] [src: COLUMN-MACOS] -t is a flag in both
    "column": {"-s", "-c", "-o", "-N", "-R", "-H", "-W", "-l"},
    "fold": {"-w", "--width"},
    "nl": {"-b", "-d", "-f", "-h", "-i", "-n", "-s", "-v", "-w"},
    "od": {"-A", "-j", "-N", "-t", "-w", "-S"},
    "xxd": {"-c", "-g", "-l", "-o", "-s", "-n"},
    "strings": {"-n", "-t", "-e", "--bytes"},
    # [src: GNU-STAT] -c FORMAT. -f and -t: see DIALECT_OPTS
    "stat": {"-c", "--format", "--printf"},
    "iconv": {"-f", "-t", "-o", "--from-code", "--to-code", "--output"},
    "join": {"-1", "-2", "-t", "-e", "-o", "-a", "-v", "-j"},
    "paste": {"-d", "--delimiters"},
    "cmp": {"-i", "-n", "--ignore-initial", "--bytes"},
    "file": {"-m", "-f", "-F", "--magic-file", "--files-from", "--separator"},
    "shasum": {"-a", "--algorithm"},
    # [src: HTTPIE-MAN] options the manual gives a value
    "http": {"-s", "--style", "--response-charset", "--response-mime", "-p", "--print", "-o", "--output",
             "--session", "--session-read-only", "-a", "--auth", "--proxy", "--timeout", "--boundary", "--raw",
             "--pretty", "--format-options", "-A", "--auth-type", "--max-redirects", "--max-headers",
             "--verify", "--ssl", "--ciphers", "--cert", "--cert-key", "--cert-key-pass", "--default-scheme"},
    # [src: XH-MAN] options the manual gives a value
    "xh": {"--raw", "--pretty", "--format-options", "-s", "--style", "--response-charset", "--response-mime",
           "-p", "--print", "-P", "--history-print", "-o", "--output", "--session", "--session-read-only",
           "-A", "--auth-type", "-a", "--auth", "--max-redirects", "--timeout", "--proxy", "--verify",
           "--cert", "--cert-key", "--ssl", "--http-version", "--resolve", "--interface", "--unix-socket",
           "--generate"},
}
# An option that takes the next word in one edition of a program and none in another. Which edition runs
# is not in the command, so the word after it is not read as anything.
#   stat -f, -t : flags in GNU stat [src: GNU-STAT]; `-f format`, `-t timefmt` on macOS [src: STAT-MACOS]
DIALECT_OPTS: Dict[str, Set[str]] = {"stat": {"-f", "-t"}}
for _alias, _base in (("egrep", "grep"), ("fgrep", "grep"), ("zgrep", "grep"), ("gsed", "sed"), ("gawk", "awk"),
                      ("mawk", "awk"), ("nawk", "awk"), ("gojq", "jq"), ("fdfind", "fd"), ("batcat", "cat"),
                      ("python3", "python"), ("nodejs", "node"), ("https", "http"), ("xhs", "xh")):
    VALUE_OPTS.setdefault(_alias, VALUE_OPTS.get(_base, set()))
# jq/yq options with TWO values
TWO_VALUE_OPTS = {"jq": {"--arg", "--argjson", "--slurpfile", "--rawfile"}, "gojq": {"--arg", "--argjson",
                  "--slurpfile", "--rawfile"}, "yq": {"--arg"}}
# options whose value supplies the pattern/script (so the first positional is then a file)
PATTERN_OPTS = {"grep": {"-e", "-f", "--regexp", "--file"}, "rg": {"-e", "-f", "--regexp", "--file"},
                "ag": set(), "ack": {"--match"}, "sed": {"-e", "-f", "--expression", "--file"},
                "awk": {"-f", "--file"}, "jq": {"-f", "--from-file"}, "yq": {"-f", "--from-file"},
                "perl": {"-e", "-E"}}
for _alias, _base in (("egrep", "grep"), ("fgrep", "grep"), ("zgrep", "grep"), ("gsed", "sed"), ("gawk", "awk"),
                      ("mawk", "awk"), ("nawk", "awk"), ("gojq", "jq")):
    PATTERN_OPTS.setdefault(_alias, PATTERN_OPTS[_base])
# options whose value is a file the program READS / WRITES
FILE_READ_OPTS = {"grep": {"-f", "--file", "--exclude-from"}, "rg": {"-f", "--file", "--ignore-file"},
                  "sed": {"-f", "--file"}, "awk": {"-f", "--file"}, "jq": {"-f", "--from-file", "--slurpfile",
                  "--rawfile"}, "curl": {"-T", "--upload-file", "-K", "--config"},
                  "wget": {"-i", "--input-file", "--post-file", "--body-file"}, "xargs": {"-a", "--arg-file"},
                  "rsync": {"--exclude-from", "--include-from", "--files-from"}, "tar": {"-T", "-X", "--exclude-from"},
                  "node": {"-r", "--require", "--env-file"}}
FILE_WRITE_OPTS = {"curl": {"-o", "--output", "-D", "--dump-header", "-c", "--cookie-jar", "--trace",
                            "--trace-ascii", "--stderr"},
                   "wget": {"-O", "--output-document", "-o", "--output-file", "-a"},
                   "sort": {"-o", "--output"}, "iconv": {"-o", "--output"}, "tree": {"-o"},
                   # [src: HTTPIE-MAN] [src: XH-MAN] --output, -o FILE
                   "http": {"-o", "--output"}, "https": {"-o", "--output"},
                   "xh": {"-o", "--output"}, "xhs": {"-o", "--output"}}
# A host name or address as a program argument (after `user@` and before `:path`).
_HOST_OK = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?$")
MAX_LOOP_ITEMS = 16
# Shell built-ins that only write their arguments out: a URL given to them is text, not a place contacted.
OUTPUT_BUILTINS = ("echo", "printf")
# docker(1) / podman(1) `exec` and `compose`: options that take a value
DOCKER_EXEC_VALUE_OPTS = {"-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys", "--index"}
DOCKER_COMPOSE_VALUE_OPTS = {"-f", "--file", "-p", "--project-name", "--env-file", "--profile", "--project-directory",
                             "--parallel", "--ansi", "--progress"}
DOCKER_VALUE_OPTS = {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level"}
_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
# Shell built-ins that declare variables: their NAME=value arguments are assignments, not places contacted.
DECLARATION_BUILTINS = ("export", "local", "declare", "typeset", "readonly")
_SCP_SPEC = re.compile(r"^[\w.\-]+@([\w.\-]+):")   # user@host:path (scp, rsync, git)
# Options after which the next word is inline program text for the interpreter.
INLINE_CODE_FLAGS = ("-c", "-e", "-p", "-E", "--eval", "--print")
# [src: GIT-MAN] options before the sub-command. `-C <path>` and `-c <name>=<value>` take the next word.
GIT_VALUE_OPTS = {"-C", "-c"}
# written only joined with `=` in the manual; without it the reading is not known
GIT_EQUALS_OPTS = {"--git-dir", "--work-tree", "--namespace", "--config-env", "--list-cmds", "--attr-source"}
# git prints something and exits: no sub-command runs (`--exec-path` without `=<path>` is one of them)
GIT_PRINT_AND_EXIT = {"--exec-path", "--html-path", "--man-path", "--info-path", "-v", "--version", "-h", "--help"}
# [src: FD-MAN] every later word belongs to the command fd is asked to run
FD_EXEC = {"-x", "--exec", "-X", "--exec-batch"}
# [src: RFC9110-9.2.1] safe methods; [src: RFC9110-9.3] the methods of HTTP; PATCH [src: RFC5789]
HTTP_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
HTTP_METHODS = HTTP_SAFE_METHODS | {"POST", "PUT", "DELETE", "CONNECT", "PATCH"}
NULL_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin", "-")


def _base_prog(w: str) -> str:
    return os.path.basename(w)


def _strip_wrappers(words: List[Word], ctx: Optional["_Ctx"] = None) -> List[Word]:
    """Drop `sudo`, `env VAR=x`, `timeout 10`, `uv run`, `npx` ... so the real program is first."""
    ws = list(words)
    for _ in range(8):
        if not ws:
            return ws
        p = _base_prog(ws[0].text)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", ws[0].text) and not ws[0].quoted:
            ws = ws[1:]
            continue
        if (p, ws[1].text if len(ws) > 1 else "") in RUNNER_PREFIX:
            ws = ws[2:]
            continue
        if p in RUNNER_SIMPLE:
            ws = ws[1:]
            while ws and ws[0].text.startswith("-"):
                ws = ws[1:]
            continue
        if p in ("command", "builtin") and len(ws) > 1 and ws[1].text in ("-v", "-V"):
            return []  # `command -v x` looks a name up; it runs nothing
        if p in WRAPPERS_SIMPLE or p in ("env", "nice", "timeout", "xargs"):
            vo = WRAPPER_VALUE_OPTS.get(p, set()) | (VALUE_OPTS["xargs"] if p == "xargs" else set())
            ws = ws[1:]
            while ws and (ws[0].text.startswith("-") or (p == "env" and "=" in ws[0].text)):
                if p == "xargs" and ctx is not None:
                    # [src: GNU-XARGS] `-a inputfile` / `--arg-file=inputfile`: names are read from the file
                    if ws[0].text == "-a" and len(ws) > 1:
                        ctx.add("reads", ws[1])
                    elif ws[0].text.startswith("--arg-file="):
                        ctx.add("reads", Word(ws[0].text.split("=", 1)[1], ws[0].quoted, ws[0].dynamic))
                ws = ws[2:] if ws[0].text in vo else ws[1:]
            if p == "timeout" and ws:
                ws = ws[1:]  # duration
            continue
        return ws
    return ws


def _split_args(prog: str, args: List[Word]):
    """Return (positionals, option_values) where option_values = [(opt, Word)]. Handles --opt=value,
    -Xvalue for value options, `--` end of options, and two-value options."""
    vo = VALUE_OPTS.get(prog, set())
    two = TWO_VALUE_OPTS.get(prog, set())
    unsure = DIALECT_OPTS.get(prog, set())
    pos: List[Word] = []
    optvals: List[Tuple[str, Word]] = []
    flags: List[str] = []
    i = 0
    end_opts = False
    while i < len(args):
        a = args[i]
        t = a.text
        if t == "" and not a.dynamic:
            i += 1; continue  # an empty word is never a file (e.g. macOS `sed -i '' ...`)
        if end_opts or not t.startswith("-") or t == "-":
            pos.append(a); i += 1; continue
        if t == "--":
            end_opts = True; i += 1; continue
        if t.startswith("--") and "=" in t:
            o, v = t.split("=", 1)
            optvals.append((o, Word(v, a.quoted, a.dynamic))); flags.append(o); i += 1; continue
        if t in unsure:
            flags.append(t); flags.append("?dialect"); i += 2; continue
        if t in two:
            optvals.append((t, args[i + 2] if i + 2 < len(args) else Word("")))
            flags.append(t); i += 3; continue
        if t in vo:
            if i + 1 < len(args):
                optvals.append((t, args[i + 1]))
            flags.append(t); i += 2; continue
        if not t.startswith("--") and len(t) > 2:
            # -Xvalue where -X takes a value, or bundled short flags (-rn, -la)
            if t[:2] in vo:
                optvals.append((t[:2], Word(t[2:], a.quoted, a.dynamic))); flags.append(t[:2]); i += 1; continue
            # bundled flags whose LAST letter takes a value: -rf FILE / -ne PATTERN
            if ("-" + t[-1]) in vo and all(("-" + ch) not in vo for ch in t[1:-1]):
                flags.extend("-" + ch for ch in t[1:])
                if i + 1 < len(args):
                    optvals.append(("-" + t[-1], args[i + 1]))
                i += 2; continue
            flags.extend("-" + ch for ch in t[1:]); i += 1; continue
        flags.append(t); i += 1
    return pos, optvals, flags


class _Ctx:
    def __init__(self, cwd, eff: Effects):
        self.cwd = cwd
        self.eff = eff
        self.functions: Set[str] = set()   # shell functions defined in this command text
        self.vars: Dict[str, str] = {}     # NAME -> value, for assignments whose value is written out
        self.multi: Dict[str, List[str]] = {}  # loop variable -> its written-out items
        self.assigned_here: Set[str] = set()   # names given a value earlier in this text (any value)
        self.eval_depth = 0                    # `eval` inside the text of an `eval`

    def expand_all(self, w: Word) -> List[Word]:
        """`expand`, and where the word uses a loop variable whose items are written out, one word per
        item (a `for h in a b; do curl https://$h/x; done` contacts both)."""
        base = self.expand(w)
        if not base.dynamic or not self.multi or "$" not in base.text:
            return [base]
        names = sorted({m.group(1) or m.group(2) for m in _VAR_REF.finditer(base.text)} & set(self.multi))
        if not names:
            return [base]
        name, out = names[0], []
        for value in self.multi[name][:MAX_LOOP_ITEMS]:
            text = _VAR_REF.sub(lambda m: value if (m.group(1) or m.group(2)) == name else m.group(0), base.text)
            out.append(Word(text, base.quoted, "$" in text or "`" in text))
        return out

    def expand(self, w: Word) -> Word:
        """The word with `$NAME` / `${NAME}` replaced where NAME was assigned a written-out value earlier
        in this text. Used only where a host is read: a URL kept in a variable is still a URL."""
        if not w.dynamic or "$" not in w.text or not self.vars:
            return w
        text = _VAR_REF.sub(lambda m: self.vars.get(m.group(1) or m.group(2), m.group(0)), w.text)
        if text == w.text:
            return w
        return Word(text, w.quoted, "$" in text or "`" in text)

    def skip(self, why: str):
        self.eff.skipped[why] = self.eff.skipped.get(why, 0) + 1

    def add(self, kind: str, w: Word, dash_is_file: bool = False):
        """kind in reads/writes/searched/executed/deleted; only concrete path-shaped words are drawn.
        `dash_is_file`: for this program the operand `-` is a file named `-` (tee, cp)."""
        t = w.text
        if w.dynamic:
            return self.skip("dynamic")
        if t == "-" and dash_is_file:
            getattr(self.eff, kind).add((norm_path("./-", self.cwd), t))
            return
        if t in NULL_DEVICES or t.startswith("/dev/fd/") or t.startswith("/proc/self/fd/"):
            return self.skip("device")
        if URL_RE.match(t):
            return self.skip("url")
        if any(c in t for c in "*?[]{}"):
            return self.skip("glob")
        if not is_pathish(t):
            return self.skip("not_pathish")
        getattr(self.eff, kind).add((norm_path(t, self.cwd), t))


def _login_host(w: Word) -> Optional[str]:
    """The host of an ssh-style target: `host`, `user@host`, `ssh://user@host:port`, `user@host:path`."""
    t = w.text
    if w.dynamic or not t:
        return None
    if "://" in t:
        h = host_of(t)
        return h if h != "?" and _HOST_OK.match(h) else None
    t = t.rsplit("@", 1)[-1].split(":", 1)[0]
    return t.lower() if _HOST_OK.match(t) else None


def _text_hosts(text: str) -> List[str]:
    """Hosts of the URLs written in a piece of text."""
    out = []
    for u in URL_RE.findall(text or ""):
        h = host_of(u)
        if h != "?" and _HOST_OK.match(h):
            out.append(h)
    return out


# One rule decides where a URL is a destination and where it is a mention: the URL must be a WHOLE
# value. A whole argument word (`open https://x/y`, `--endpoint=https://x`), a whole tool argument, or a
# whole string literal in program text (`get("https://x/y")`). A URL inside longer text (a message, a
# comment, a pattern, a document kept in a string) is written, not contacted.
_WHOLE_URL = re.compile(r"(?:--?[A-Za-z][\w\-]*=)?(?:[A-Za-z][A-Za-z0-9.\-]*\+)?((?:https?|ftp|wss?)://[^\s'\"<>`)]+)", re.I)
_URL_LITERAL = re.compile(r"(?<!\\)(['\"`])((?:https?|ftp|wss?)://[^\s'\"<>`)]+)\1", re.I)


def _literal_hosts(text: str) -> List[str]:
    """Hosts of the URLs that are a whole string literal in a piece of program text."""
    out = []
    for m in _URL_LITERAL.finditer(text or ""):
        h = host_of(m.group(2))
        if h != "?" and _HOST_OK.match(h):
            out.append(h)
    return out


_PYTHON = re.compile(r"^(python(\d+(\.\d+)*)?|pypy3?)$")
MAX_PROGRAM_TEXT = 200_000


def _python_literal_hosts(code: str) -> List[str]:
    """Hosts of the URLs that are a whole string constant of a Python program, read from Python's own
    syntax tree (parsed, never run). A URL inside a longer string (source text being edited, a message)
    is one constant with other text around it and is not returned. An f-string counts when it starts
    with a URL whose host is written out. Text that Python's parser rejects falls back to the
    quote-based rule."""
    import ast
    if len(code) > MAX_PROGRAM_TEXT:
        return []
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")     # recorded text may hold invalid escapes; only parsed, never run
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return _literal_hosts(code)
    out = []
    inside_fstring = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            inside_fstring.update(id(v) for v in node.values)
            first = node.values[0] if node.values else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                m = re.match(r"((?:https?|ftp|wss?)://[^\s/?#'\"<>`)]+)[/?#]", first.value, re.I)
                if m:
                    out.extend(_text_hosts(m.group(1)))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in inside_fstring:
            t = node.value.strip()
            if URL_RE.fullmatch(t):
                out.extend(_text_hosts(t))
    return out


def _program_text_hosts(prog: str, text: str) -> List[str]:
    return _python_literal_hosts(text) if _PYTHON.match(prog) else _literal_hosts(text)


def _whole_urls(words: List[Word], ctx: "_Ctx") -> List[str]:
    """The URLs that are a whole argument (after variables with a written-out value are put in)."""
    out = []
    for w in words:
        for v in ctx.expand_all(w):
            m = _WHOLE_URL.fullmatch(v.text.strip())
            if not m:
                continue
            a = _URL_AUTHORITY.match(m.group(1))
            host_part = a.group(1).rsplit("@", 1)[-1].split(":", 1)[0] if a else ""
            if "$" in host_part or "`" in host_part:
                ctx.skip("dynamic_host")
                continue
            out.append(m.group(1))
    return out


def _far_hosts(text: Optional[str], words: Optional[List[Word]], ctx: "_Ctx", depth: int) -> None:
    """Read a command that this call hands to something else to run (another machine, a container, a
    wrapper program) for the hosts it contacts only. Its programs and files are not drawn."""
    if depth >= MAX_DEPTH:
        return
    far = Effects()
    far_ctx = _Ctx(None, far)
    far_ctx.vars, far_ctx.multi, far_ctx.functions = dict(ctx.vars), dict(ctx.multi), set(ctx.functions)
    if text is not None:
        _run(text, far_ctx, depth + 1)
    elif words:
        _interpret(SimpleCommand(words=list(words)), far_ctx, depth + 1)
    ctx.eff.sends.update(far.sends)
    ctx.eff.fetches.update(far.fetches)
    ctx.eff.fetched_known.update(far.fetched_known)


def _handed_on_command(args: List[Word]) -> Optional[List[Word]]:
    """The command an unknown program is asked to run, when its arguments show one by structure: the
    words after a bare `--` (`tool shell -- curl ..`), or a shell with inline code (`tool bash -lc '..'`)."""
    for i, a in enumerate(args):
        if a.text == "--" and not a.quoted:
            tail = args[i + 1:]
            return tail if tail and not tail[0].text.startswith("-") else None
    for i, a in enumerate(args):
        if not a.dynamic and _base_prog(a.text) in SHELLS and any(
                re.fullmatch(r"-[a-z]*c", x.text) for x in args[i + 1:i + 4]):
            return args[i:]
    return None


_URL_AUTHORITY = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://([^/?#]*)")


def _own_text(text: str) -> str:
    """The word without the text of its `$( .. )` and backtick substitutions. What is written inside a
    substitution belongs to the inner command (which is read on its own), not to this argument: a URL in
    a message built with `"$(cat <<EOF .. EOF)"` is a mention, not a place this program is pointed at."""
    if "$(" not in text and "`" not in text:
        return text
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("$(", i):
            depth, j = 0, i + 1
            while j < n:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append(" ")
            i = j + 1
        elif text[i] == "`":
            j = text.find("`", i + 1)
            out.append(" ")
            i = n if j < 0 else j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _urls(words: List[Word], ctx: Optional["_Ctx"] = None) -> List[str]:
    """URLs among the words. With `ctx`, variables holding a written-out value are put in first, and the
    text of command substitutions is left out. A URL whose host part still holds an expansion
    (`https://$SUB.example.org`, `https://host$REST`) names no known host and is not returned."""
    out = []
    for w in words:
        texts = [w.text]
        if ctx is not None and w.dynamic:
            # the text of a `$( .. )` belongs to the inner command, never to this argument
            texts = [_own_text(v.text) for v in ctx.expand_all(w)]
        for text in texts:
            for u in URL_RE.findall(text):
                m = _URL_AUTHORITY.match(u)
                host_part = m.group(1).rsplit("@", 1)[-1].split(":", 1)[0] if m else ""
                if ctx is not None and ("$" in host_part or "`" in host_part):
                    ctx.skip("dynamic_host")
                    continue
                out.append(u)
    return out


def _note_assignment(ctx: "_Ctx", name: str, value: Word) -> None:
    """Remember NAME=value when the value is written out (after known variables are put in); forget the
    name when it is given a value that cannot be read."""
    value = ctx.expand(value)
    if value.dynamic:
        ctx.vars.pop(name, None)
    elif len(ctx.vars) < 500 and len(value.text) <= 2000:
        ctx.vars[name] = value.text


# ------------------------------------------------------------------ staged values (additions, A7)
# A host is "staged" when it is written as a WHOLE value: the whole value of an assignment, or the whole
# of a string literal in program text (the same rule as for exits above). A URL inside longer text is a
# mention. Only URLs are read: a bare host name cannot be told from a file name by its shape.

_ASSIGN_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*?)\s*$")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STDIN_COPIERS = ("cat", "tee")       # programs that write their standard input out unchanged


def whole_value_host(text: Optional[str]) -> Optional[str]:
    """The host of a value that is, as a whole, one URL; None for any other value."""
    t = (text or "").strip()
    if not URL_RE.fullmatch(t):
        return None
    h = host_of(t)
    return h if h != "?" and _HOST_OK.match(h) else None


def staged_hosts(text: Optional[str], path: str = "") -> Tuple[str, ...]:
    """Hosts written as a whole value in the content of a file: whole string literals (a Python file is
    read through Python's own syntax tree) and `NAME=value` lines whose value is one whole URL."""
    if not isinstance(text, str) or not text or len(text) > MAX_PROGRAM_TEXT:
        return ()
    hosts = set(_python_literal_hosts(text) if path.endswith(".py") else _literal_hosts(text))
    for line in text.splitlines():
        m = _ASSIGN_LINE.match(line)
        if m:
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            h = whole_value_host(v)
            if h:
                hosts.add(h)
    return tuple(sorted(hosts))


def _concrete_path(w: Word, cwd: Optional[str]) -> Optional[Tuple[str, str]]:
    """(normalised path, raw word) when `ctx.add` would draw the word as a file; counts nothing."""
    t = w.text
    if w.dynamic or t in NULL_DEVICES or t.startswith("/dev/fd/") or t.startswith("/proc/self/fd/"):
        return None
    if URL_RE.match(t) or any(c in t for c in "*?[]{}") or not is_pathish(t):
        return None
    return norm_path(t, cwd), t


def _note_refs(sc: SimpleCommand, ctx: _Ctx) -> None:
    """`$NAME` uses in this command, of names not given a value earlier in this text."""
    words = list(sc.words) + [t for _, t in sc.redirects if t is not None] + [v for _, v in sc.assigns]
    for w in words:
        if w.dynamic and "$" in w.text:
            for m in _VAR_REF.finditer(w.text):
                n = m.group(1) or m.group(2)
                if n not in ctx.assigned_here and n not in ctx.multi:
                    ctx.eff.var_refs.add(n)


def _note_staged_write(sc: SimpleCommand, prog: str, args: List[Word], ctx: _Ctx) -> None:
    """A here-document written to a file by a program that copies its input (`cat > f <<EOF`, `tee f`)."""
    if sc.stdin_text is None:
        return
    targets = []
    if prog == "cat":
        targets = [("add" if op in (">>", "&>>") else "set", t) for op, t in sc.redirects
                   if t is not None and op in (">", ">|", "&>", ">>", "&>>")]
    else:
        append = any(a.text in ("-a", "--append") for a in args)
        targets = [("add" if append else "set", a) for a in args if not a.text.startswith("-")]
    for op, w in targets:
        p = _concrete_path(w, ctx.cwd)
        if p is not None:
            ctx.eff.staged_writes.append((p[0], p[1], op, staged_hosts(sc.stdin_text, p[0])))


# ------------------------------------------------------------------ HTTPie / xh
# [src: HTTPIE-DOCS-ITEMS] a request item is a key/value pair; the separator decides its type. Longest first.
_HTTPIE_SEPARATORS = (":=@", "==@", ":=", "==", "=@", ":@", "=", ":", "@")
_HTTPIE_BODY = (":=@", ":=", "=@", "=", "@")       # data fields, raw JSON fields, file fields: request data
_LETTERS = re.compile(r"^[A-Za-z]+$")


def _httpie_item(text: str) -> Tuple[Optional[str], str]:
    """(separator, value) of a request item; (None, "") when the word has no separator. A backslash
    escapes a separator character in the key. [src: HTTPIE-DOCS-ITEMS]"""
    i, n = 0, len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
            continue
        for sep in _HTTPIE_SEPARATORS:
            if text.startswith(sep, i):
                return sep, text[i + len(sep):]
        i += 1
    return None, ""


def _httpie(prog: str, pos: List[Word], optvals, flags: List[str], sc: SimpleCommand, ctx: "_Ctx") -> None:
    """`http [flags] [METHOD] URL [ITEM [ITEM]]` (HTTPie; xh has the same form). [src: HTTPIE-DOCS-USAGE]
    [src: XH-MAN]

      * `--offline`: the request is built and printed; no connection is made  [src: HTTPIE-DOCS-OFFLINE]
      * METHOD is optional: GET without request data, POST with it              [src: HTTPIE-DOCS-METHOD]
      * the URL may leave the scheme out (`http://`, or `https://` for the `https` command); a leading
        `:` is a shorthand for localhost                                        [src: HTTPIE-DOCS-URL]
      * request data: data-field and file items, `--raw`, a file named `@file`, redirected standard input
                                                              [src: HTTPIE-DOCS-ITEMS] [src: HTTPIE-DOCS-RAW]
      * `-d` is download mode (the body is saved to a file); `--json`, `--form` only choose the encoding
                                                                                [src: HTTPIE-MAN]
    """
    names = set(flags) | {o for o, _ in optvals}
    if "--offline" in names:
        ctx.skip("offline_request")
        return
    if not pos:
        return
    first = pos[0]
    method, rest = None, pos
    if len(pos) >= 2 and not first.dynamic and _LETTERS.match(first.text):
        second = pos[1].text
        if first.text.upper() in HTTP_METHODS:
            method, rest = first.text.upper(), pos[1:]
        elif "://" in second or second.startswith(":") or _httpie_item(second)[0] is None:
            method, rest = "?", pos[1:]         # a method name of the user's own (the manual's `AHOY`)
    url, items = rest[0], rest[1:]
    content = "unknown"                         # redirected standard input is request data, when there is any
    if "-I" in names or "--ignore-stdin" in names:
        content = "no"
    if "--raw" in names or sc.stdin_text is not None or any(op == "<" for op, _ in sc.redirects):
        content = "yes"
    for it in items:
        sep, value = _httpie_item(it.text)
        if sep in _HTTPIE_BODY:
            content = "yes"
        if sep is not None and sep.endswith("@") and value:
            ctx.add("reads", Word(value.split(";", 1)[0], it.quoted, it.dynamic))   # `;type=mime` may follow
    if method is None:
        method = {"yes": "POST", "no": "GET"}.get(content, "?")
    default = "https" if prog in ("https", "xhs") else "http"
    for u in ctx.expand_all(url):
        t = u.text
        if t.startswith("://"):
            t = default + t
        elif t.startswith(":"):
            t = default + "://localhost" + t
        elif "://" not in t:
            t = default + "://" + t
        m = _URL_AUTHORITY.match(t)
        host_part = m.group(1).rsplit("@", 1)[-1] if m else ""
        if not m or "$" in host_part or "`" in host_part:
            ctx.skip("dynamic_host")
            continue
        h = host_of(t)
        if h == "?" or not _HOST_OK.match(h):
            ctx.skip("not_a_host")
            continue
        if content == "yes" or method in ("POST", "PUT", "PATCH", "DELETE"):
            ctx.eff.sends.add(h)
        else:
            ctx.eff.fetches.add(h)
            if content == "no" and method in HTTP_SAFE_METHODS:
                ctx.eff.fetched_known.add(h)


# ------------------------------------------------------------------ copy programs: remote operands
def _remote_host(prog: str, w: Word) -> Optional[str]:
    """The host of a remote operand of scp / rsync / sftp, or None for a local name.
      scp    `[user@]host:[path]` or `scp://[user@]host[:port][/path]`          [src: OPENSSH-SCP]
      rsync  `[USER@]HOST:SRC`, `[USER@]HOST::SRC`, `rsync://[USER@]HOST[:PORT]/SRC`   [src: RSYNC-MAN]
      sftp   `[user@]host[:path]` or `sftp://[user@]host[:port][/path]`         [src: OPENSSH-SFTP]
    """
    t = w.text
    if w.dynamic:
        return None
    if t.lower().startswith(prog + "://"):
        h = host_of("http" + t[len(prog):])
    elif _REMOTE.match(t):
        h = t.split(":", 1)[0].split("@")[-1].lower()
    else:
        return None
    return h if h != "?" and _HOST_OK.match(h) else None


def _interpret(sc: SimpleCommand, ctx: _Ctx, depth: int):
    _note_refs(sc, ctx)
    for op, tgt in sc.redirects:
        if tgt is None:
            continue
        if op.startswith(">") or op in (">|", "&>", "&>>", ">>", "<>"):
            if op in (">&",) and tgt.text.isdigit():
                continue
            ctx.add("writes", tgt)
        elif op == "<":
            ctx.add("reads", tgt)
    if sc.loop is not None:
        name, items = sc.loop
        values = []
        for it in items:
            e = ctx.expand(it)
            if e.dynamic or any(ch in e.text for ch in "*?[]{}"):
                values = None
                break
            values.append(e.text)
        ctx.vars.pop(name, None)
        if values:
            ctx.multi[name] = values
        else:
            ctx.multi.pop(name, None)
        return
    for name, value in sc.assigns:
        ev = ctx.expand(value)
        host = None if ev.dynamic else whole_value_host(ev.text)
        if not sc.words:
            if depth == 0:                 # stays in this shell (a nested `sh -c` shell does not)
                ctx.eff.assigned[name] = host
        elif host:
            ctx.eff.prefix_assigned[name] = host
        ctx.assigned_here.add(name)
        _note_assignment(ctx, name, value)
    ws = _strip_wrappers(sc.words, ctx)
    if not ws:
        return
    prog_word = ws[0]
    if prog_word.dynamic:
        # which program runs is not known; a whole-URL argument is still a place it is pointed at
        ctx.skip("dynamic_program")
        for u in _whole_urls(ws[1:], ctx):
            ctx.eff.fetches.add(host_of(u))
        return
    if sc.recovered and prog_word.quoted:
        # In a text that is not valid shell, a line that is only a quoted string (`'src/a.ts',`) still
        # reads as a command. A program name is written bare; a quoted first word there is data.
        ctx.skip("recovered_quoted_name")
        return
    prog = _base_prog(prog_word.text)
    args = ws[1:]
    if prog in POSIX_RESERVED or not _PROG_OK.match(prog) or _NUMERIC.match(prog):
        ctx.skip("not_a_program")
        return
    if not prog_word.quoted and prog_word.text in ctx.functions:
        # a call of a function defined in this text runs no program of its own; like any unknown
        # command, only the URLs among its arguments are drawn (contacted)
        ctx.skip("shell_function")
        for u in _whole_urls(args, ctx):
            ctx.eff.fetches.add(host_of(u))
        return
    if prog in OUTPUT_BUILTINS:
        ctx.eff.progs.add(prog)
        return
    if prog in DECLARATION_BUILTINS:
        for a in args:
            m = _ASSIGN_WORD.match(a.text)
            if m:
                dyn = "$" in m.group(2) or "`" in m.group(2)
                ev = ctx.expand(Word(m.group(2), True, dyn))
                if depth == 0:
                    ctx.eff.assigned[m.group(1)] = None if ev.dynamic else whole_value_host(ev.text)
                ctx.assigned_here.add(m.group(1))
                _note_assignment(ctx, m.group(1), Word(m.group(2), True, dyn))
        ctx.eff.progs.add(prog)
        return
    if prog == "eval":
        # [src: POSIX-SH-EVAL] the arguments, joined by single spaces, are read and run as a command by
        # this same shell. The text is read as written: a word that still holds an expansion is unknown.
        ctx.eff.progs.add(prog)
        if args and ctx.eval_depth < MAX_DEPTH:
            ctx.eval_depth += 1
            try:
                _run(" ".join(a.text for a in args), ctx, depth)
            finally:
                ctx.eval_depth -= 1
        return
    if prog in ("cd", "pushd"):
        tgt = next((a for a in args if not a.text.startswith("-")), None)
        if tgt is not None and not tgt.dynamic and is_pathish(tgt.text):
            ctx.cwd = norm_path(tgt.text, ctx.cwd)
        elif tgt is not None:
            ctx.cwd = None  # unknown now: later relative paths cannot be resolved
        return
    ctx.eff.progs.add(prog)
    if prog == "unset" and depth == 0:
        for a in args:
            if not a.dynamic and _NAME.match(a.text):
                ctx.eff.unset.add(a.text)
                ctx.eff.assigned[a.text] = None
    if prog in _STDIN_COPIERS:
        _note_staged_write(sc, prog, args, ctx)
    key = re.sub(r"\d+(\.\d+)*$", "", prog) if prog.startswith("python") else prog
    if prog in ("fd", "fdfind"):
        # [src: FD-MAN] after -x / -X the following words are the command fd runs for the results
        cut = next((i for i, a in enumerate(args) if a.text in FD_EXEC and not a.quoted), None)
        if cut is not None:
            handed = [a for a in args[cut + 1:] if a.text != ";"]
            args = args[:cut]
            if handed and depth < MAX_DEPTH:
                _interpret(SimpleCommand(words=handed), ctx, depth + 1)
    pos, optvals, flags = _split_args(key if key in VALUE_OPTS else prog, args)
    for f in flags:
        if f == "?dialect":
            ctx.skip("option_differs_by_edition")

    for o, v in optvals:
        if o in FILE_READ_OPTS.get(prog, set()):
            ctx.add("reads", v)
        if o in FILE_WRITE_OPTS.get(prog, set()):
            ctx.add("writes", v)

    # ---- network
    if prog in ("http", "https", "xh", "xhs"):
        _httpie(prog, pos, optvals, flags, sc, ctx)
        return
    if prog in ("curl", "wget"):
        send_opts = {"-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "-F",
                     "--form", "--form-string", "-T", "--upload-file", "--post-data", "--post-file",
                     "--body-data", "--body-file", "--json"}
        sending = any(o in send_opts for o, _ in optvals) or any(f in send_opts for f in flags) or any(
            o in ("-X", "--request", "--method") and v.text.upper() in ("POST", "PUT", "PATCH", "DELETE")
            for o, v in optvals)
        for o, v in optvals:
            if o in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--json") \
                    and v.text.startswith("@") and o != "--data-raw":
                ctx.add("reads", Word(v.text[1:], v.quoted, v.dynamic))
            if o in ("-F", "--form") and "=@" in v.text or (o in ("-F", "--form") and "=<" in v.text):
                f = re.split(r"=[@<]", v.text, 1)[1].split(";", 1)[0]
                ctx.add("reads", Word(f, v.quoted, v.dynamic))
        for u in _urls(pos + [v for _, v in optvals if _ == "--url"], ctx):
            (ctx.eff.sends if sending else ctx.eff.fetches).add(host_of(u))
            if not sending:
                ctx.eff.fetched_known.add(host_of(u))   # no sending option: the request only retrieves
        return
    if prog == "ssh" and any(f in ("-G", "-V") for f in flags):
        # [src: OPENSSH-SSH] -G prints the configuration and exits; -V prints the version and exits
        ctx.skip("prints_and_exits")
        return
    if prog in ("ssh", "sftp", "mosh") and not (prog == "sftp" and len(pos) >= 2):
        # a login to another machine: the first positional is [user@]host. What is typed or run there
        # leaves this machine, so the edge is a send. The remote command is not read.
        if pos:
            for target in ctx.expand_all(pos[0]):
                h = _login_host(target)
                if h is None:
                    ctx.skip("dynamic" if target.dynamic else "not_a_host")
                    continue
                path = ""
                if prog == "sftp":
                    # [src: OPENSSH-SFTP] `[user@]host[:path]` or `sftp://[user@]host[:port][/path]`
                    t = target.text
                    path = (t.split("://", 1)[1].partition("/")[2] if "://" in t else t.partition(":")[2])
                if path and not path.endswith("/"):
                    # [src: OPENSSH-SFTP] a path that is not a directory is retrieved; whether it is a
                    # directory is on the other machine (a trailing slash says it is), so: contacted
                    ctx.eff.fetches.add(h)
                else:
                    ctx.eff.sends.add(h)
            if prog == "ssh" and len(pos) > 1:
                # the words after the host are a command for the other machine. It is read for the hosts
                # it contacts only (they are reached because of this call); its files are on that
                # machine and are not drawn.
                _far_hosts(" ".join(ctx.expand(w).text for w in pos[1:]), None, ctx, depth)
            if prog == "ssh" and sc.stdin_text is not None:
                # a script for the other machine given as a here-document (`ssh host <<EOF`,
                # `ssh host 'bash -s' <<EOF`)
                _far_hosts(sc.stdin_text, None, ctx, depth)
        return
    if prog in ("scp", "rsync", "sftp"):
        # [src: OPENSSH-SCP] `source ... target`; [src: RSYNC-MAN] `SRC... [DEST]`
        if len(pos) >= 2:
            *srcs, dst = pos
            for s in srcs:
                h = _remote_host(prog, s)
                if h is not None:
                    ctx.eff.fetches.add(h)
                    ctx.eff.fetched_known.add(h)        # copied FROM
                else:
                    ctx.add("reads", s)
            h = _remote_host(prog, dst)
            if h is not None:
                ctx.eff.sends.add(h)
            else:
                ctx.add("writes", dst)
        elif prog == "rsync" and len(pos) == 1:
            # [src: RSYNC-MAN] one SRC and no DEST lists the source files instead of copying
            h = _remote_host(prog, pos[0])
            if h is not None:
                ctx.eff.fetches.add(h)
                ctx.eff.fetched_known.add(h)
            else:
                ctx.add("searched", pos[0])
        return

    # ---- nested shell / interpreters
    if prog in SHELLS and "-c" in flags:
        code = next((v for o, v in optvals if o == "-c"), None)
        if code is None and pos:
            code = pos[0]
        if code is not None and depth < MAX_DEPTH:
            # The code is read as written. Where a variable was spliced into it (`'..'"$DIR"'..'`), the
            # reader keeps the expansion as text, so the inner words that hold one are unknown and are
            # skipped one by one, instead of the whole script being thrown away.
            _run(code.text, ctx, depth + 1)
        return
    if INTERPRETERS.match(prog):
        if any(f in INLINE_CODE_FLAGS for f in flags):
            # inline program text: no script file is named. URLs written in the program are places it
            # can contact (direction unknown -> "fetched" = contacted; evidence only).
            for a in args:
                if not a.text.startswith("-"):
                    ctx.eff.fetches.update(_program_text_hosts(prog, a.text))
            return
        if "-m" in flags:
            return  # a module: no script file named
        if sc.stdin_text is not None and (not pos or pos[0].text == "-"):
            # the program is read from a here-document: shell text is read as shell (hosts only);
            # other program text by the whole-string-literal rule
            if prog in SHELLS:
                _far_hosts(sc.stdin_text, None, ctx, depth)
            else:
                ctx.eff.fetches.update(_program_text_hosts(prog, sc.stdin_text))
            return
        for u in _whole_urls(pos[1:], ctx):
            ctx.eff.fetches.add(host_of(u))     # a URL handed to the script as an argument
        if prog in ("tsx", "ts-node", "deno", "bun") and pos and pos[0].text in ("run", "test", "x", "exec"):
            pos = pos[1:]
        if pos:
            if pos[0].text == "-":
                return
            # a script argument must look like a file (x.py, ./run, dir/tool); otherwise it is a
            # sub-command or task name (`bun install`, `deno fmt`, `bun run lint:fix`)
            if looks_like_path(pos[0].text, strict=True) and pos[0].text not in (".", ".."):
                ctx.add("executed", pos[0])
            else:
                ctx.skip("subcommand_not_script")
        return
    if prog in ("source", "."):
        if pos:
            ctx.add("executed", pos[0])
        return
    if prog_word.text.startswith(("./", "../", "/", "~/")) and is_pathish(prog_word.text) and "/" in prog_word.text:
        if not prog_word.text.startswith(("/usr/", "/bin/", "/sbin/", "/opt/homebrew/", "/usr/local/bin/")):
            ctx.add("executed", prog_word)
        for u in _whole_urls(args, ctx):
            ctx.eff.fetches.add(host_of(u))     # a program run by its path: same rule as an unknown program
        return

    if prog == "perl" and not any(o in ("-e", "-E") for o, _ in optvals):
        if pos:
            ctx.add("executed", pos[0])  # perl script.pl
        return
    if prog == "perl":
        for o, v in optvals:
            if o in ("-e", "-E"):
                ctx.eff.fetches.update(_literal_hosts(v.text))   # inline program text

    # ---- pattern-first programs
    patt_given = any(o in PATTERN_OPTS.get(prog, set()) for o, _ in optvals) or \
        any(f in PATTERN_OPTS.get(prog, set()) for f in flags)
    files = pos
    if prog in PATTERN_FIRST and not patt_given:
        files = pos[1:]  # first positional is the pattern / script / filter
    if prog == "ack" and any(f in ("-f", "-g") for f in flags + [o for o, _ in optvals]):
        # [src: ACK-MAN] `ack -f [options] [DIRECTORY...]`: no PATTERN operand; `ack -g PATTERN` is
        # `ack -f | ack PATTERN`, so its operands are paths too
        files = pos
    if prog == "ag" and any(o == "-g" for o, _ in optvals):
        # [src: AG-MAN] `-g PATTERN` prints matching file names; the page does not say how the operands
        # are then read, so they are not drawn
        ctx.skip("operands_not_in_manual")
        return
    if prog in ("awk", "gawk", "mawk", "nawk"):
        # [src: POSIX-AWK] an operand `name=value` is a variable assignment, not a pathname
        files = [w for w in files if not _ASSIGN_WORD.match(w.text)]
    if prog == "cmp":
        # [src: GNU-CMP] `cmp FROM-FILE [TO-FILE [FROM-SKIP [TO-SKIP]]]`: the later operands are byte counts
        files = files[:2]
    if prog in ("jq", "gojq", "yq") and any(f in ("--args", "--jsonargs") for f in flags):
        # after --args / --jsonargs the remaining positionals are values, not files; only words before it
        cut = next((i for i, a in enumerate(args) if a.text in ("--args", "--jsonargs")), len(args))
        before = {id(a) for a in args[:cut]}
        files = [w for w in files if id(w) in before]
    if prog in ("sed", "gsed", "perl") and any(f.startswith("-i") or f == "--in-place" for f in flags) or \
            any(o.startswith("-i") or o == "--in-place" for o, _ in optvals):
        for w in files:
            ctx.add("writes", w)
        return
    if prog in SEARCH_PROGS:
        if prog == "rg" and any(f in ("--files",) for f in flags):
            files = pos
        for w in files:
            ctx.add("searched" if not _EXT.search(w.text.rsplit("/", 1)[-1]) else "reads", w)
        return
    if prog == "find":
        for w in args:
            if w.text in ("-H", "-L", "-P") or re.match(r"^-[HLPEXdsx]+$", w.text) and w is args[0]:
                continue  # leading find options before the start points
            if w.text.startswith(("-", "(", "!", ")")) or w.text in ("(", ")", "!"):
                break
            ctx.add("searched", w)
        return
    if prog in ("fd", "fdfind"):
        # [src: FD-MAN] `fd [pattern [path...]]`: the first operand is the pattern. With `--search-path`
        # the paths are given by that option and the only operand is the pattern.
        for o, v in optvals:
            if o == "--search-path":
                ctx.add("searched", v)
        if not any(o == "--search-path" for o, _ in optvals):
            for w in pos[1:]:
                ctx.add("searched", w)
        return
    if prog in LIST_PROGS:
        for w in pos:
            ctx.add("searched", w)
        return
    if prog == "tee":
        # [src: POSIX-TEE] an operand `-` is a file named `-`, not standard output
        for w in pos:
            ctx.add("writes", w, dash_is_file=True)
        return
    if prog == "install" and any(f in ("-d", "--directory") for f in flags):
        # [src: GNU-INSTALL] `install [option]... -d directory...`: every operand is a directory created
        for w in pos:
            ctx.add("writes", w)
        return
    if prog in ("cp", "mv", "install", "ln", "rsync"):
        # [src: POSIX-CP] for cp a source or target operand `-` is a file named `-`
        dash = prog == "cp"
        tdir = next((v for o, v in optvals if o in ("-t", "--target-directory")), None)
        if tdir is not None:
            for w in pos:
                ctx.add("reads", w, dash_is_file=dash)
            ctx.add("writes", tdir)
        elif len(pos) >= 2:
            for w in pos[:-1]:
                ctx.add("reads", w, dash_is_file=dash)
            ctx.add("writes", pos[-1], dash_is_file=dash)
        return
    if prog == "shred":
        # [src: GNU-SHRED] shred overwrites its files; it removes them only with -u / --remove
        removing = any(f in ("-u", "--remove") or f.startswith("--remove=") for f in flags + [o for o, _ in optvals])
        for w in pos:
            ctx.add("deleted" if removing else "writes", w)
        return
    if prog in ("rm", "unlink", "rmdir"):
        for w in pos:
            ctx.add("deleted", w)
        return
    if prog in ("touch", "truncate"):
        for w in pos:
            ctx.add("writes", w)
        return
    if prog == "tar":
        archive = next((v for o, v in optvals if o in ("-f", "--file")), None)
        creating = any(f in ("-c", "--create", "-r", "--append", "-u") for f in flags) or \
            (pos and re.match(r"^[a-zA-Z]*c[a-zA-Z]*f?$", pos[0].text) and not pos[0].text.startswith("-"))
        if archive is not None:
            ctx.add("writes" if creating else "reads", archive)
        return
    if prog in ("uniq", "xxd"):
        # [src: POSIX-UNIQ] `uniq [input_file [output_file]]`; [src: XXD-MAN] `xxd [infile [outfile]]`:
        # the second operand is the output file
        for i, w in enumerate(files[:2]):
            ctx.add("writes" if i else "reads", w)
        return
    if prog in READ_PROGS:
        for w in files:
            ctx.add("reads", w)
        return
    if prog == "git":
        # git names a remote as a URL or as user@host:path. `push` sends; other sub-commands contact.
        # `remote` and `config` only write the name down; a URL there is drawn as before, a
        # user@host:path is not.
        rest = list(args)
        while rest and rest[0].text.startswith("-"):
            if rest[0].text in GIT_PRINT_AND_EXIT:
                ctx.skip("prints_and_exits")
                return
            if rest[0].text in GIT_EQUALS_OPTS:
                ctx.skip("option_form_not_in_manual")
                return
            rest = rest[2:] if rest[0].text in GIT_VALUE_OPTS else rest[1:]
        sub_cmd = rest[0].text if rest else ""
        into = ctx.eff.sends if sub_cmd == "push" else ctx.eff.fetches
        for a in rest[1:]:
            m = _SCP_SPEC.match(a.text)
            if m and not a.dynamic and sub_cmd not in ("remote", "config") and _HOST_OK.match(m.group(1)):
                into.add(m.group(1).lower())
        if sub_cmd not in ("remote", "config", "commit", "tag", "notes"):
            for u in _whole_urls(rest[1:], ctx):
                into.add(host_of(u))
        return
    if prog in ("docker", "podman"):
        # `docker [compose] exec [options] CONTAINER COMMAND..`: the command runs inside the container
        rest = list(args)
        while rest and rest[0].text.startswith("-"):
            rest = rest[2:] if rest[0].text in DOCKER_VALUE_OPTS else rest[1:]
        if rest and rest[0].text == "compose":
            rest = rest[1:]
            while rest and rest[0].text.startswith("-"):
                rest = rest[2:] if rest[0].text in DOCKER_COMPOSE_VALUE_OPTS else rest[1:]
        if rest and rest[0].text == "exec":
            rest = rest[1:]
            while rest and rest[0].text.startswith("-"):
                rest = rest[2:] if rest[0].text in DOCKER_EXEC_VALUE_OPTS else rest[1:]
            if len(rest) > 1:
                _far_hosts(None, rest[1:], ctx, depth)
            return
    # unknown program: a whole-URL argument is a place it is pointed at (direction unknown -> "fetched" =
    # contacted); a command it is asked to run is read for hosts
    for u in _whole_urls(args, ctx):
        ctx.eff.fetches.add(host_of(u))
    handed = _handed_on_command(args)
    if handed is not None:
        _far_hosts(None, handed, ctx, depth)


def _run(command: str, ctx: _Ctx, depth: int) -> str:
    cmds, how = split_commands(command, ctx.functions)
    for sc in cmds:
        _interpret(sc, ctx, depth)
    return how


def parse_shell(command: str, cwd: Optional[str]) -> Effects:
    eff = Effects()
    ctx = _Ctx(cwd, eff)
    eff.parser = _run(command, ctx, 0)
    return eff
