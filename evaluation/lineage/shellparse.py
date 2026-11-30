"""Shell command -> file / host effects, for the agent map. Fixed rules only; evidence, not proof.

Two stages:

1. **Split into simple commands.** First choice is Kavach's existing bashlex reading
   (`kavach.ministers.ast_parse`: the same parser and the same quoted-heredoc fix-up that EXECUTOR and
   NAVIGATOR2's evidence code use). bashlex keeps heredoc bodies, comments and quoted text out of the
   word list. If bashlex cannot parse the command (it does not know every bash form), a small
   quote-aware tokenizer below is used instead. Both give the same shape: a list of `SimpleCommand`
   with words (unquoted text, plus whether the word was quoted or contains an expansion) and
   redirections.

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

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
try:  # read-only use of Kavach's existing shell reading
    from kavach.ministers import ast_parse as _kv_ast
    _bashlex = _kv_ast.bashlex if _kv_ast._BASHLEX_AVAILABLE else None
    _unquote_heredoc = _kv_ast.unquote_heredoc_delimiters
except Exception:  # pragma: no cover - keeps the drawer usable outside the repo
    _bashlex = None
    _unquote_heredoc = lambda s: s  # noqa: E731

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>`)]+", re.I)
MAX_CMD = 100_000
_WIN_ABS = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
MAX_DEPTH = 3


@dataclass
class Word:
    text: str            # value after quote removal
    quoted: bool = False  # any quoting in the raw word
    dynamic: bool = False  # contains $var, $(...), `...` -> value unknown


@dataclass
class SimpleCommand:
    words: List[Word] = field(default_factory=list)
    redirects: List[Tuple[str, Optional[Word]]] = field(default_factory=list)  # (op, target)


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
    parser: str = ""          # "bashlex" | "fallback" | "failed"
    skipped: Dict[str, int] = field(default_factory=dict)  # why candidate words were not drawn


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


# ------------------------------------------------------------------ stage 1a: bashlex

def _word_from_node(node, src: str) -> Word:
    dyn = False
    stack = list(getattr(node, "parts", []) or [])
    while stack:
        p = stack.pop()
        if getattr(p, "kind", None) in ("parameter", "commandsubstitution", "processsubstitution"):
            dyn = True
            break
        stack.extend(getattr(p, "parts", []) or [])
    try:
        raw = src[node.pos[0]:node.pos[1]]
    except Exception:
        raw = node.word
    if "$" in raw and "'" not in raw:
        dyn = True
    if "`" in raw:
        dyn = True
    return Word(text=node.word, quoted=("'" in raw or '"' in raw), dynamic=dyn)


def _bashlex_commands(cmd: str) -> Optional[List[SimpleCommand]]:
    if _bashlex is None:
        return None
    src = _unquote_heredoc(cmd)
    try:
        trees = _bashlex.parse(src)
    except Exception:
        return None
    out: List[SimpleCommand] = []

    def nested(node):
        stack = list(getattr(node, "parts", []) or [])
        while stack:
            p = stack.pop(0)
            k = getattr(p, "kind", None)
            if k in ("commandsubstitution", "processsubstitution"):
                try:
                    arith = src[p.pos[0]:p.pos[0] + 3] == "$(("
                except Exception:
                    arith = False
                if not arith:  # $(( ... )) is arithmetic, not a command
                    walk(p.command)
            else:
                stack.extend(getattr(p, "parts", []) or [])

    def walk(n):
        k = getattr(n, "kind", None)
        if k == "command":
            sc = SimpleCommand()
            for p in n.parts:
                pk = getattr(p, "kind", None)
                if pk == "word":
                    nested(p)
                    sc.words.append(_word_from_node(p, src))
                elif pk == "assignment":
                    nested(p)
                    if not sc.words:
                        continue  # VAR=x prefix
                    sc.words.append(Word(text=p.word, quoted=True, dynamic=True))
                elif pk == "redirect":
                    op = p.type
                    tgt = p.output if hasattr(p, "output") else None
                    if op in ("<<", "<<-", "<<<"):
                        continue  # heredoc / here-string: data, not a file
                    if getattr(tgt, "kind", None) == "word":
                        nested(tgt)
                        sc.redirects.append((op, _word_from_node(tgt, src)))
                    # numeric targets (2>&1) are not files
            out.append(sc)
            return
        for attr in ("parts", "list"):
            ch = getattr(n, attr, None)
            if isinstance(ch, list):
                for c in ch:
                    walk(c)
        c = getattr(n, "command", None)
        if c is not None and k in ("commandsubstitution", "processsubstitution"):
            walk(c)

    for t in trees:
        walk(t)
    return out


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
                    buf.append(s[j + 1]); j += 2; continue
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


RESERVED = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "in",
            "select", "function", "{", "}", "!", "[[", "]]", "time", "coproc"}
_PROG_OK = re.compile(r"^[A-Za-z0-9_./+~@][A-Za-z0-9_./+~@:,=-]*$")
MAX_CHUNK_LINES = 40
MAX_LINES_FOR_CHUNKING = 300


def _clean_fallback(cmds: List[SimpleCommand]) -> List[SimpleCommand]:
    """The fallback tokenizer does not know compound statements. Drop leading reserved words, and drop
    `for x in ...` / `case x in` headers whose words are loop items or patterns, not a command."""
    out = []
    for sc in cmds:
        ws = list(sc.words)
        while ws and not ws[0].quoted and ws[0].text in RESERVED:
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


def split_commands(cmd: str) -> Tuple[List[SimpleCommand], str]:
    """bashlex on the whole command; if it fails, bashlex on the command with heredoc bodies removed; then
    bashlex on the largest line chunks it accepts, with the fallback tokenizer only for lines it rejects."""
    if len(cmd) > MAX_CMD:
        return [], "failed"
    sc = _bashlex_commands(cmd)
    if sc is not None:
        return sc, "bashlex"
    s2 = _drop_heredocs(cmd)
    sc = _bashlex_commands(s2) if s2 != cmd else None
    if sc is not None:
        return sc, "bashlex"
    lines = _safe_lines(s2)
    if _bashlex is not None and 1 < len(lines) <= MAX_LINES_FOR_CHUNKING:
        out: List[SimpleCommand] = []
        i, used_fallback, failed = 0, False, False
        while i < len(lines):
            got = None
            for j in range(min(len(lines), i + MAX_CHUNK_LINES), i, -1):
                chunk = "\n".join(lines[i:j])
                if not chunk.strip():
                    got = ([], j)
                    break
                r = _bashlex_commands(chunk)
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
        return out, ("bashlex+fallback" if used_fallback else "bashlex-chunks") + ("+partial" if failed else "")
    sc = _fallback_commands(s2)
    if sc is not None:
        return _clean_fallback(sc), "fallback"
    return [], "failed"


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
LIST_PROGS = {"ls", "tree", "du", "fd", "fdfind", "exa", "eza", "lsd"}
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
    "diff": {"-U", "-C", "-x", "-X", "-I", "-L", "--exclude", "--label", "--unified", "--context", "-F"},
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
    "scp": {"-P", "-i", "-o", "-F", "-c", "-l", "-S", "-J"},
    "rsync": {"-e", "--rsh", "--exclude", "--include", "--exclude-from", "--include-from", "--filter", "-f",
              "--files-from", "--log-file", "--rsync-path", "--chmod", "-T", "--temp-dir", "--port"},
    "xargs": {"-I", "-n", "-P", "-d", "-E", "-L", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
              "--replace", "--arg-file", "--max-lines"},
    "python": {"-W", "-X", "-Q"},
    "node": {"-r", "--require", "--loader", "--import", "--experimental-loader", "--env-file", "--inspect-port",
             "--input-type", "--stack-size", "--max-old-space-size"},
    "ruby": {"-r", "-I", "-C", "-E", "-F"},
    "ls": {"-I", "--ignore", "-w", "--width", "--sort", "--format", "--time-style", "-T", "--color",
           "--hide", "--block-size"},
    "tree": {"-L", "-I", "-P", "--filelimit", "-o", "--charset"},
    "du": {"-d", "--max-depth", "--exclude", "-B", "--block-size", "-t", "--threshold", "-X"},
    "fd": {"-e", "-t", "-d", "-E", "-x", "-X", "-c", "-j", "-S", "--extension", "--type", "--max-depth",
           "--exclude", "--exec", "--exec-batch", "--size", "--changed-within", "--changed-before", "-g",
           "--min-depth", "--search-path", "--base-directory", "--owner", "--color", "--max-results"},
    "base64": {"-w", "--wrap"},
    "column": {"-s", "-t", "-c", "-o", "-N", "-R", "-H", "-W", "-l"},
    "fold": {"-w", "--width"},
    "nl": {"-b", "-d", "-f", "-h", "-i", "-n", "-s", "-v", "-w"},
    "od": {"-A", "-j", "-N", "-t", "-w", "-S"},
    "xxd": {"-c", "-g", "-l", "-o", "-s", "-n"},
    "strings": {"-n", "-t", "-e", "--bytes"},
    "stat": {"-c", "-f", "--format", "--printf", "-t"},
    "iconv": {"-f", "-t", "-o", "--from-code", "--to-code", "--output"},
    "join": {"-1", "-2", "-t", "-e", "-o", "-a", "-v", "-j"},
    "paste": {"-d", "--delimiters"},
    "cmp": {"-i", "-n", "--ignore-initial", "--bytes"},
    "file": {"-m", "-f", "-F", "--magic-file", "--files-from", "--separator"},
    "shasum": {"-a", "--algorithm"},
}
for _alias, _base in (("egrep", "grep"), ("fgrep", "grep"), ("zgrep", "grep"), ("gsed", "sed"), ("gawk", "awk"),
                      ("mawk", "awk"), ("nawk", "awk"), ("gojq", "jq"), ("fdfind", "fd"), ("batcat", "cat"),
                      ("python3", "python"), ("nodejs", "node")):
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
                   "sort": {"-o", "--output"}, "iconv": {"-o", "--output"}, "tree": {"-o"}}
NULL_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin", "-")


def _base_prog(w: str) -> str:
    return os.path.basename(w)


def _strip_wrappers(words: List[Word]) -> List[Word]:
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

    def skip(self, why: str):
        self.eff.skipped[why] = self.eff.skipped.get(why, 0) + 1

    def add(self, kind: str, w: Word):
        """kind in reads/writes/searched/executed/deleted; only concrete path-shaped words are drawn."""
        t = w.text
        if w.dynamic:
            return self.skip("dynamic")
        if t in NULL_DEVICES or t.startswith("/dev/fd/") or t.startswith("/proc/self/fd/"):
            return self.skip("device")
        if URL_RE.match(t):
            return self.skip("url")
        if any(c in t for c in "*?[]{}"):
            return self.skip("glob")
        if not is_pathish(t):
            return self.skip("not_pathish")
        getattr(self.eff, kind).add((norm_path(t, self.cwd), t))


def _urls(words: List[Word]) -> List[str]:
    out = []
    for w in words:
        out.extend(URL_RE.findall(w.text))
    return out


def _interpret(sc: SimpleCommand, ctx: _Ctx, depth: int):
    for op, tgt in sc.redirects:
        if tgt is None:
            continue
        if op.startswith(">") or op in (">|", "&>", "&>>", ">>", "<>"):
            if op in (">&",) and tgt.text.isdigit():
                continue
            ctx.add("writes", tgt)
        elif op == "<":
            ctx.add("reads", tgt)
    ws = _strip_wrappers(sc.words)
    if not ws:
        return
    prog_word = ws[0]
    if prog_word.dynamic:
        ctx.skip("dynamic_program")
        return
    prog = _base_prog(prog_word.text)
    args = ws[1:]
    if prog in RESERVED or not _PROG_OK.match(prog) or _NUMERIC.match(prog):
        ctx.skip("not_a_program")
        return
    if prog in ("cd", "pushd"):
        tgt = next((a for a in args if not a.text.startswith("-")), None)
        if tgt is not None and not tgt.dynamic and is_pathish(tgt.text):
            ctx.cwd = norm_path(tgt.text, ctx.cwd)
        elif tgt is not None:
            ctx.cwd = None  # unknown now: later relative paths cannot be resolved
        return
    ctx.eff.progs.add(prog)
    key = re.sub(r"\d+(\.\d+)*$", "", prog) if prog.startswith("python") else prog
    pos, optvals, flags = _split_args(key if key in VALUE_OPTS else prog, args)

    for o, v in optvals:
        if o in FILE_READ_OPTS.get(prog, set()):
            ctx.add("reads", v)
        if o in FILE_WRITE_OPTS.get(prog, set()):
            ctx.add("writes", v)

    # ---- network
    if prog in ("curl", "wget", "http", "https", "xh", "httpie"):
        send_opts = {"-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "-F",
                     "--form", "--form-string", "-T", "--upload-file", "--post-data", "--post-file",
                     "--body-data", "--body-file", "--json"}
        sending = any(o in send_opts for o, _ in optvals) or any(f in send_opts for f in flags) or any(
            o in ("-X", "--request", "--method") and v.text.upper() in ("POST", "PUT", "PATCH", "DELETE")
            for o, v in optvals)
        if prog in ("http", "https", "xh", "httpie") and pos and pos[0].text.upper() in ("POST", "PUT", "PATCH"):
            sending = True
        for o, v in optvals:
            if o in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--json") \
                    and v.text.startswith("@") and o != "--data-raw":
                ctx.add("reads", Word(v.text[1:], v.quoted, v.dynamic))
            if o in ("-F", "--form") and "=@" in v.text or (o in ("-F", "--form") and "=<" in v.text):
                f = re.split(r"=[@<]", v.text, 1)[1].split(";", 1)[0]
                ctx.add("reads", Word(f, v.quoted, v.dynamic))
        for u in _urls(pos + [v for _, v in optvals if _ == "--url"]):
            (ctx.eff.sends if sending else ctx.eff.fetches).add(host_of(u))
        return
    if prog in ("scp", "rsync", "sftp"):
        if len(pos) >= 2:
            *srcs, dst = pos
            for s in srcs:
                if _REMOTE.match(s.text):
                    ctx.eff.fetches.add(s.text.split(":", 1)[0].split("@")[-1].lower())
                else:
                    ctx.add("reads", s)
            if _REMOTE.match(dst.text):
                ctx.eff.sends.add(dst.text.split(":", 1)[0].split("@")[-1].lower())
            else:
                ctx.add("writes", dst)
        return

    # ---- nested shell / interpreters
    if prog in SHELLS and "-c" in flags:
        code = next((v for o, v in optvals if o == "-c"), None)
        if code is None and pos:
            code = pos[0]
        if code is not None and not code.dynamic and depth < MAX_DEPTH:
            _run(code.text, ctx, depth + 1)
        return
    if INTERPRETERS.match(prog):
        if any(f in ("-c", "-e", "-p", "-E", "--eval", "--print", "-m") for f in flags):
            return  # inline code / module: no script file named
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
        return

    if prog == "perl" and not any(o in ("-e", "-E") for o, _ in optvals):
        if pos:
            ctx.add("executed", pos[0])  # perl script.pl
        return

    # ---- pattern-first programs
    patt_given = any(o in PATTERN_OPTS.get(prog, set()) for o, _ in optvals) or \
        any(f in PATTERN_OPTS.get(prog, set()) for f in flags)
    files = pos
    if prog in PATTERN_FIRST and not patt_given:
        files = pos[1:]  # first positional is the pattern / script / filter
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
    if prog in LIST_PROGS:
        for w in pos:
            ctx.add("searched", w)
        return
    if prog == "tee":
        for w in pos:
            ctx.add("writes", w)
        return
    if prog in ("cp", "mv", "install", "ln", "rsync"):
        tdir = next((v for o, v in optvals if o in ("-t", "--target-directory")), None)
        if tdir is not None:
            for w in pos:
                ctx.add("reads", w)
            ctx.add("writes", tdir)
        elif len(pos) >= 2:
            for w in pos[:-1]:
                ctx.add("reads", w)
            ctx.add("writes", pos[-1])
        return
    if prog in ("rm", "unlink", "shred", "rmdir"):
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
    if prog in READ_PROGS:
        for w in files:
            ctx.add("reads", w)
        return
    # unknown program: only URLs are drawn (direction unknown -> "fetched" = contacted)
    for u in _urls(args):
        ctx.eff.fetches.add(host_of(u))


def _run(command: str, ctx: _Ctx, depth: int) -> str:
    cmds, how = split_commands(command)
    for sc in cmds:
        _interpret(sc, ctx, depth)
    return how


def parse_shell(command: str, cwd: Optional[str]) -> Effects:
    eff = Effects()
    ctx = _Ctx(cwd, eff)
    eff.parser = _run(command, ctx, 0)
    return eff
