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
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from .shellread import SimpleCommand, Word, read_commands

# A URL in text. Schemes: http, https, ftp, ws, wss, each "Permanent" in the IANA registry [src: IANA-URI-SCHEMES]
# (the choice of these five is ours); the scheme grammar [src: RFC3986-3.1]. In text a URI is "usually" delimited
# by double quotes, angle brackets or whitespace [src: RFC3986-C]; stopping also at a single quote, a backquote
# and ")" is our reading for shell and program text (audit D, PARTLY).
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
    # (normalised path, raw word) of `writes` entries drawn ONLY because chmod / chown changed the file's mode
    # or owner, never because a program created or overwrote it. `writes` is unchanged (the Mapper still draws
    # them); rules that follow Sigma's Linux `file_event` (Sysmon Event ID 11, "File create operations are
    # logged when a file is created or overwritten") read `writes - attribute_only_writes`.
    attribute_only_writes: Set[Tuple[str, str]] = field(default_factory=set)
    # (normalised path, raw word) of local files whose CONTENT a sending command uploads (secret-file plan, 6 Dec
    # 2026; docs/secret-file-plan.md section 2): the data-file options of curl and wget, HTTPie / xh `@` items,
    # scp / rsync local sources with a remote target, and the files on standard input of nc, ncat, socat, mail,
    # mailx, sendmail, curl `@-` / `-T -` and HTTPie. Each row cites its manual where it is read. Not compared, so
    # no existing reading changes; every file here is also in `reads`.
    sent_files: Set[Tuple[str, str]] = field(default_factory=set, compare=False)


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
    # (`/private/tmp/...` is no longer written as `/tmp/...`: no page opened states that macOS links them; the
    # hier(7) page lists /tmp only. docs/mapper-rules-fix-plan.md 3.2, LP10, removed.)
    return os.path.normpath(p)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "?").lower()
    except ValueError:
        return "?"


_PATH_BAD = set(" \t\n\r\x0b\x0c|&;<>()$`\"'\\*?[]{}!^#")
_NUMERIC = re.compile(r"^[\d.,:+\-]+$")
_REMOTE = re.compile(r"^(?:[\w.\-]+@)?[\w.\-]+:(?!//)")  # user@host:path / host:path


def is_pathish(w: str, literal: bool = False) -> bool:
    """Could this word be a concrete file path? (character test only; no filesystem access).

    mapper-fixes (6 Dec 2026): `.` and `..` are paths [src: PATH-RESOLUTION] ("every directory has the entries
    "." and ".."'); they were dropped only because the number test below happens to match them. `literal`: the
    word was written as one quoted string, so the shell took every character in it as written [src: BASH-QUOTING]
    and a space, `!`, `(`, `[`, `{` in it is part of the name. Control characters still drop the word."""
    if not w or len(w) > 1024 or w.startswith("-") or "://" in w:
        return False
    if w in (".", ".."):
        return True
    if literal:
        return not any(ord(c) < 32 for c in w)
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

# Programs whose operand is another program to run: name -> the options that take the next word. Each from
# the synopsis of its own manual. An option that is not listed is taken as a flag.
WRAPPERS: Dict[str, Set[str]] = {
    # [src: SUDO-MAN]; -U user [src: SUDO-MODES] ("-U user, --other-user=user")
    "sudo": {"-a", "-C", "-c", "-D", "-g", "-h", "-p", "-R", "-r", "-t", "-T", "-u", "-U"},
    "doas": {"-a", "-C", "-u"},                                # [src: DOAS-MAN]
    "nohup": set(),                                            # [src: POSIX-NOHUP]
    "sshpass": {"-f", "-d", "-p", "-P"},                       # [src: SSHPASS-MAN] [src: SSHPASS-SOURCE]
    "time": set(),                                             # [src: POSIX-TIME]
    "command": set(),                                          # [src: POSIX-COMMAND]
    "builtin": set(),                                          # [src: BASH-BUILTINS]
    "exec": {"-a"},                                            # [src: BASH-BUILTINS]
    "env": {"-u", "-C", "-S", "-P", "-a"},                     # [src: POSIX-ENV] [src: GNU-ENV] [src: ENV-MACOS]
    "nice": {"-n"},                                            # [src: POSIX-NICE]
    "timeout": {"-k", "-s"},                                   # [src: POSIX-TIMEOUT] then one duration operand
    "stdbuf": {"-i", "-o", "-e"},                              # [src: GNU-STDBUF]
    "ionice": {"-c", "-n", "-p", "-P", "-u"},                  # [src: IONICE-MAN]
    "caffeinate": {"-t", "-w"},                                # [src: CAFFEINATE-MACOS]
    "unbuffer": set(),                                         # [src: UNBUFFER-MAN]
    "chronic": set(),                                          # [src: MOREUTILS]
    "noglob": set(),                                           # [src: ZSH-GRAMMAR]
    # [src: POSIX-XARGS] -E -I -L -n -s; [src: GNU-XARGS] -a -d -P --delimiter
    "xargs": {"-E", "-I", "-L", "-n", "-s", "-a", "-d", "-P", "--delimiter"},
}
# `<tool> <word> [options] command`: (tool, word) -> the options that take the next word
RUNNERS: Dict[Tuple[str, str], Set[str]] = {
    ("uv", "run"): {"--with"},                                 # [src: UV-RUN-DOCS]
    ("poetry", "run"): set(),                                  # [src: POETRY-CLI]
    ("pipenv", "run"): set(),                                  # [src: PIPENV-CLI]
    ("pnpm", "exec"): set(),                                   # [src: PNPM-EXEC]
    ("yarn", "exec"): set(),                                   # [src: YARN-EXEC]
    ("bundle", "exec"): set(),                                 # [src: BUNDLE-EXEC]
    ("conda", "run"): {"-n", "-p", "--cwd"},                   # [src: CONDA-RUN]
    ("pixi", "run"): set(),                                    # [src: PIXI-RUN]
    ("hatch", "run"): set(),                                   # [src: HATCH-CLI]
    ("rye", "run"): set(),                                     # [src: RYE-RUN]
    ("bun", "x"): set(),                                       # [src: BUNX-DOCS] bunx is an alias of `bun x`
}
# run a package's command, fetching the package when it is not installed
RUNNER_SIMPLE: Dict[str, Set[str]] = {
    "npx": {"--package", "-c", "--call"},                      # [src: NPX-MAN]
    "bunx": set(),                                             # [src: BUNX-DOCS]
    "pnpx": set(),                                             # [src: PNPM-DLX]
}

# zgrep is a name of grep [src: MACOS-ZGREP]; gawk runs as awk [src: GAWK-INVOKING]; mawk's synopsis is awk's
# ('program text' [file ...]) [src: MAWK-MAN]
PATTERN_FIRST = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "sed", "gsed", "awk", "gawk", "mawk",
                 "jq", "yq", "gojq"}
SEARCH_PROGS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"}
# operands are paths listed: tree [src: TREE-MAN], eza [src: EZA-MAN], exa [src: EXA-MAN], lsd [src: LSD-MAN]
LIST_PROGS = {"ls", "tree", "du", "exa", "eza", "lsd"}
# Every operand is a file read. From the program's own page: tac [src: GNU-TAC], base64 [src: GNU-BASE64], fmt
# [src: GNU-FMT], expand [src: GNU-EXPAND], md5sum, sha*sum, b2sum [src: GNU-CHECKSUMS], shasum [src: SHASUM-POD],
# paste [src: GNU-PASTE], join [src: GNU-JOIN], iconv [src: POSIX-ICONV], zcat [src: GZIP-MAN], hexdump
# [src: HEXDUMP-MAN], bat [src: BAT-MAN] (installed as batcat on some systems [src: BAT-README]), colordiff (a
# wrapper for diff) [src: COLORDIFF-MAN], sdiff (from-file, to-file; -o outfile is written) [src: GNU-SDIFF].
# perl is not here: its operands are files read only with -n / -p / -i [src: PERLRUN] (see `_perl_reads`).
READ_PROGS = {"cat", "tac", "head", "tail", "less", "more", "wc", "diff", "cmp", "sort", "uniq", "cut", "nl", "od",
              "xxd", "hexdump", "strings", "file", "md5sum", "md5", "sha1sum", "sha256sum", "sha512sum",
              "shasum", "b2sum", "base64", "column", "comm", "paste", "join", "fold", "fmt", "iconv", "zcat",
              "bat", "batcat", "jq", "yq", "gojq", "awk", "gawk", "mawk", "sed",
              "gsed", "grep", "egrep", "fgrep", "zgrep", "colordiff", "sdiff", "tac", "expand"}
# Not in READ_PROGS, by their manuals: stat reports file status, readlink reads the link itself and realpath
# resolves a name: none reads file content [src: GNU-STAT] [src: POSIX-READLINK] [src: POSIX-REALPATH];
# vimdiff opens its files in an editor [src: VIMDIFF-MAN]. Their operands are drawn `searched` (looked at).
LOOK_PROGS = {"stat", "readlink", "realpath"}


@dataclass
class Interp:
    """How one interpreter is called, from its own manual."""
    inline: frozenset = frozenset()     # option whose next word is program text
    module: frozenset = frozenset()     # option that names a module / package to run (no script file)
    value: frozenset = frozenset()      # other options that take the next word
    script_opts: frozenset = frozenset()  # option whose next word is a script file run
    stdin: bool = False                 # with no script operand, or `-`, the program is read from standard input
    subs: Dict[str, str] = field(default_factory=dict)  # sub-command word -> "script" | "inline" | "none"
    check: frozenset = frozenset()      # option that only checks the script's syntax: it is read, not run
    shell: bool = False                 # the program text is shell


_F = frozenset
INTERPRETERS: Dict[str, Interp] = {
    # [src: PYTHON-CMDLINE] python [-c command | -m module-name | script | - ] [args]
    "python": Interp(inline=_F({"-c"}), module=_F({"-m"}), value=_F({"-W", "-X", "--check-hash-based-pycs"}), stdin=True),
    "pypy": Interp(inline=_F({"-c"}), module=_F({"-m"})),                                # [src: PYPY-MAN]
    # [src: NODE-CLI] node [options] [<program-entry-point> | -e "script" | -] [--] [arguments]; -c only checks
    # [src: NODE-CHECK] -c, --check: "Syntax check the script without executing."
    "node": Interp(inline=_F({"-e", "--eval", "-p", "--print"}), value=_F({"-r", "--require"}), stdin=True,
                   check=_F({"-c", "--check"})),
    # [src: TSX-DOCS] tsx is used like node
    "tsx": Interp(inline=_F({"-e", "--eval", "-p", "--print"}), value=_F({"-r", "--require"})),
    "ts-node": Interp(inline=_F({"-e"})),                                                # [src: TS-NODE-README]
    # [src: BUN-RUN-DOCS] bun [bun flags] run <script>; --eval / --print string
    "bun": Interp(inline=_F({"-e", "--eval", "-p", "--print"}), subs={"run": "script", "test": "none"}),
    # [src: DENO-RUN-DOCS] [src: DENO-EVAL-DOCS] deno run <script> | deno run - | deno eval "code"
    # [src: DENO-RUN-OPTIONAL] "The run subcommand is optional - you can also just use deno <file>"
    "deno": Interp(stdin=True, subs={"run": "script", "eval": "inline", "test": "none"}),
    "sh": Interp(inline=_F({"-c"}), stdin=True, shell=True),                             # [src: POSIX-SH]
    "bash": Interp(inline=_F({"-c"}), stdin=True, shell=True),                           # [src: BASH-INVOCATION]
    "zsh": Interp(inline=_F({"-c"}), stdin=True, shell=True),                            # [src: ZSH-INVOCATION]
    "dash": Interp(inline=_F({"-c"}), stdin=True, shell=True),                           # [src: DASH-MAN]
    "fish": Interp(inline=_F({"-c", "--command"}), value=_F({"-C", "--init-command"})),  # [src: FISH-MAN]
    # [src: RUBY-MAN] -e command; -C -E -I -r take a word; -c only checks the syntax
    # [src: RUBY-CHECK] -c "Causes Ruby to check the syntax of the script and exit without executing."
    "ruby": Interp(inline=_F({"-e"}), value=_F({"-C", "-E", "-I", "-r"}), stdin=True, check=_F({"-c"})),
    # [src: PHP-CLI-OPTIONS] -r code; -B -R -E code; -f file, -F file; -c -d -S -t take a word
    "php": Interp(inline=_F({"-r", "--run", "-B", "--process-begin", "-R", "--process-code", "-E", "--process-end"}),
                  value=_F({"-c", "--php-ini", "-d", "--define", "-S", "--server", "-t", "--docroot"}),
                  script_opts=_F({"-f", "--file", "-F", "--process-file"}), stdin=True,
                  # [src: PHP-LINT] -l, --syntax-check: "Syntax check but do not execute the given PHP code."
                  check=_F({"-l", "--syntax-check"})),
    "lua": Interp(inline=_F({"-e"}), value=_F({"-l"}), stdin=True),                      # [src: LUA-MAN]
    # [src: JULIA-CLI] -e / -E <expr>; -m <Package>; -L -p -t -J take a word
    "julia": Interp(inline=_F({"-e", "--eval", "-E", "--print"}), module=_F({"-m", "--module"}),
                    value=_F({"-L", "--load", "-p", "--procs", "-t", "--threads", "-J", "--sysimage"})),
    "Rscript": Interp(inline=_F({"-e"})),                                                # [src: RSCRIPT-MAN]
    "osascript": Interp(inline=_F({"-e"}), value=_F({"-l", "-s"})),                      # [src: OSASCRIPT-MACOS]
    # [src: PWSH-MAN] -Command | -c text; -File | -f path
    "pwsh": Interp(inline=_F({"-Command", "-c"}), script_opts=_F({"-File", "-f"})),
}
SHELLS = {name for name, rule in INTERPRETERS.items() if rule.shell}


# Shells whose invocation options are read from a manual opened for this branch (bash, dash; `sh` is one of them
# on the systems read). zsh and fish keep their table rows.
_OPTION_SHELLS = frozenset({"sh", "bash", "dash"})
_BASH_LONG_VALUE = frozenset({"--rcfile", "--init-file"})      # [src: BASH-INVOKING] "--rcfile file", "--init-file file"


def _shell_invocation(args: List["Word"], shell: str) -> Dict[str, Any]:
    """How a shell is invoked: {"command": -c was given, "noexec": -n (or bash -D) was given, "operands": the
    words after the options, "script": the first operand when -c and -s were not given}.

    [src: BASH-INVOKING] `bash [long-opt] [-ir] [-abefhkmnptuvxdBCDHP] [-o option] [-O shopt_option] [argument ...]`;
    `-c`: "Read and execute commands from the first non-option argument command_string"; `--`: "signals the end of
    options"; `-D` "implies the -n option". [src: DASH-MAN-C] `-c`: "Read commands from the command_string operand
    instead of from the standard input."; `-o option` / `+o option` take the option's name."""
    command = noexec = stdin = False
    i = 0
    while i < len(args):
        t = args[i].text
        if args[i].dynamic or len(t) < 2 or t[0] not in "-+":
            break
        if t == "--":
            i += 1
            break
        if t.startswith("--"):
            i += 2 if (shell == "bash" and t in _BASH_LONG_VALUE) else 1
            continue
        letters = t[1:]
        if t[0] == "-":
            command = command or "c" in letters
            stdin = stdin or "s" in letters
            noexec = noexec or "n" in letters or (shell == "bash" and "D" in letters)
        # -o / +o take the next word; so does bash's -O / +O
        takes = letters.endswith("o") or (shell == "bash" and letters.endswith("O"))
        i += 2 if takes else 1
    operands = list(args[i:])
    script = operands[0] if operands and not command and not stdin else None
    return {"command": command, "noexec": noexec, "operands": operands, "script": script}


def _interp_key(prog: str) -> Optional[str]:
    """The table name of an interpreter: `python3.12` is python [src: PYTHON-CMDLINE], `pypy3` is pypy."""
    if re.match(r"^python\d+(\.\d+)*$", prog):
        return "python"
    if prog == "pypy3":
        return "pypy"
    return prog if prog in INTERPRETERS else None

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
    # [src: AG-MAN] -A/-B/-C [LINES] have an optional value: the next word is not taken
    "ag": {"-G", "-m", "--file-search-regex", "--ignore", "--depth", "-g"},
    # [src: ACK-MAN] -C [NUM], -m=NUM, --type=TYPE are not written with a separate word
    "ack": {"-A", "-B", "--match", "-g"},
    "sed": {"-e", "-f", "--expression", "--file", "--line-length"},
    "awk": {"-f", "-v", "-F", "--file", "--assign", "--field-separator"},
    # [src: JQ-MAN] -f / --from-file is a flag: the filter operand is then a file name
    "jq": {"--indent", "-L"},
    "yq": {"-f", "--from-file", "-o", "--output-format", "-p", "--input-format", "-I", "--indent"},
    # [src: PERLRUN] -e / -E commandline. -I -M -m -F are written joined; -x -l -0 have an optional joined value
    "perl": {"-e", "-E"},
    "head": {"-n", "-c", "--lines", "--bytes"},
    "tail": {"-n", "-c", "--lines", "--bytes", "-s", "--pid", "--sleep-interval"},
    "sort": {"-k", "-t", "-o", "-T", "-S", "--key", "--field-separator", "--output", "--parallel",
             "--buffer-size", "--temporary-directory"},
    "cut": {"-d", "-f", "-c", "-b", "--delimiter", "--fields", "--characters", "--bytes"},
    "uniq": {"-f", "-s", "-w"},
    # [src: GNU-DIFF] --unified[=LINES] and --context[=LINES] take a value only when joined with `=`
    "diff": {"-U", "-C", "-x", "-X", "-I", "-L", "--exclude", "--label", "-F"},
    # [src: GNU-TAR] a long option's mandatory argument may follow after white space; -b, -H, -I,
    # --use-compress-program, --format, --transform, --strip-components are written with a value
    "tar": {"-f", "-C", "-X", "-T", "-b", "--file", "--directory", "--exclude", "--exclude-from", "-I",
            "--use-compress-program", "-H", "--format", "--transform", "--strip-components"},
    "sdiff": {"-o", "--output"},                               # [src: GNU-SDIFF]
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
              "--files-from", "--log-file", "--rsync-path", "--chmod", "-T", "--temp-dir", "--port",
              "--backup-dir", "--suffix"},      # [src: RSYNC-BACKUP-DIR] --backup-dir=DIR, --suffix=SUFFIX
    # ssh(1) / sftp(1), OpenSSH: options that take a value
    "ssh": {"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p",
            "-Q", "-R", "-S", "-W", "-w"},
    "sftp": {"-B", "-b", "-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-R", "-S", "-s", "-X"},
    "mosh": {"-p", "--port", "--ssh", "--predict", "--family", "--server", "--client"},
    # [src: OPENBSD-NC] the options the synopsis shows with a value (docs/mapper-nc-reading-plan.md)
    "nc": {"-C", "-e", "-H", "-I", "-i", "-K", "-M", "-m", "-O", "-o", "-P", "-p", "-R", "-s", "-T", "-V", "-W",
           "-w", "-X", "-x", "-Z"},
    # [src: NMAP-NCAT] the options the Options Summary shows with a value
    "ncat": {"-c", "-e", "-g", "-G", "-m", "-d", "-o", "-x", "-i", "-p", "-s", "-w", "-q", "--sh-exec", "--exec",
             "--lua-exec", "--max-conns", "--delay", "--output", "--hex-dump", "--idle-timeout", "--source-port",
             "--source", "--wait", "--allow", "--allowfile", "--deny", "--denyfile", "--proxy", "--proxy-type",
             "--proxy-auth", "--proxy-dns", "--ssl-cert", "--ssl-key", "--ssl-trustfile", "--ssl-ciphers",
             "--ssl-servername", "--ssl-alpn"},
    # [src: SOCAT-DOC] OPTIONS: the options whose value is a separate word (the others join it: -b<size>, -t<timeout>)
    "socat": {"-lf", "-r", "-R"},
    # [src: SMBCLIENT-MAN] the short options the synopsis shows with a value; the long forms whose OPTIONS entry
    # shows the value as a separate word (other long forms are written --name=value in the synopsis)
    "smbclient": {"-M", "-I", "-L", "-T", "-D", "-b", "-t", "-p", "-d", "-s", "-l", "-R", "-O", "-m", "-n", "-W",
                  "-U", "-A", "-c", "--message", "--port", "--max-protocol", "--ip-address", "--send-buffer",
                  "--timeout", "--tar", "--directory", "--command", "--list"},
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
    "mkdir": {"-m"},                                            # [src: POSIX-MKDIR]
    # [src: ARIA2C-MAN] short options written with a value (`-o, --out=<FILE>`)
    "aria2c": {"-d", "-i", "-l", "-j", "-x", "-m", "-k", "-o", "-s", "-t", "-u", "-U", "-T", "-S", "-O", "-M",
               "-C", "-b", "-w", "-R"},
    # [src: KUBECTL-APPLY] -f, --filename strings; -k, --kustomize string
    "kubectl": {"-f", "--filename", "-k", "--kustomize", "-n", "--namespace", "-c", "--container"},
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
#   sed -l      : `-l N` line length in GNU sed [src: GNU-SED]; a flag on macOS [src: SED-MACOS]
DIALECT_OPTS: Dict[str, Set[str]] = {"stat": {"-f", "-t"}, "sed": {"-l"}, "gsed": {"-l"}}
for _alias, _base in (("egrep", "grep"), ("fgrep", "grep"), ("zgrep", "grep"), ("gsed", "sed"), ("gawk", "awk"),
                      ("mawk", "awk"), ("gojq", "jq"), ("fdfind", "fd"), ("batcat", "cat"),
                      ("https", "http"), ("xhs", "xh"),
                      ("netcat", "nc"), ("nc.openbsd", "nc"), ("netcat.openbsd", "nc")):   # [src: OPENBSD-NC]
    VALUE_OPTS.setdefault(_alias, VALUE_OPTS.get(_base, set()))
for _name, _rule in INTERPRETERS.items():
    VALUE_OPTS[_name] = set(_rule.inline | _rule.module | _rule.value | _rule.script_opts)
# jq/yq options with TWO values
TWO_VALUE_OPTS = {"jq": {"--arg", "--argjson", "--slurpfile", "--rawfile"}, "gojq": {"--arg", "--argjson",
                  "--slurpfile", "--rawfile"}, "yq": {"--arg"}}
# options whose value supplies the pattern/script (so the first positional is then a file)
PATTERN_OPTS = {"grep": {"-e", "-f", "--regexp", "--file"}, "rg": {"-e", "-f", "--regexp", "--file"},
                "ag": set(), "ack": {"--match"}, "sed": {"-e", "-f", "--expression", "--file"},
                "awk": {"-f", "--file"}, "jq": set(), "yq": {"-f", "--from-file"},
                "perl": {"-e", "-E"}}
for _alias, _base in (("egrep", "grep"), ("fgrep", "grep"), ("zgrep", "grep"), ("gsed", "sed"), ("gawk", "awk"),
                      ("mawk", "awk"), ("gojq", "jq")):
    PATTERN_OPTS.setdefault(_alias, PATTERN_OPTS[_base])
# options whose value is a file the program READS / WRITES
FILE_READ_OPTS = {"grep": {"-f", "--file", "--exclude-from"}, "rg": {"-f", "--file", "--ignore-file"},
                  "sed": {"-f", "--file"}, "awk": {"-f", "--file"}, "jq": {"--slurpfile",
                  "--rawfile"}, "curl": {"-T", "--upload-file", "-K", "--config"},
                  "wget": {"-i", "--input-file", "--post-file", "--body-file"}, "xargs": {"-a", "--arg-file"},
                  "rsync": {"--exclude-from", "--include-from", "--files-from"}, "tar": {"-T", "-X", "--exclude-from"},
                  # [src: OPENSSH-SFTP] -b batchfile
                  "sftp": {"-b"},
                  "aria2c": {"-i", "--input-file"}}                                 # [src: ARIA2C-MAN]
FILE_WRITE_OPTS = {"curl": {"-o", "--output", "-D", "--dump-header", "-c", "--cookie-jar", "--trace",
                            "--trace-ascii", "--stderr"},
                   "wget": {"-O", "--output-document", "-o", "--output-file", "-a"},
                   "sort": {"-o", "--output"}, "iconv": {"-o", "--output"}, "tree": {"-o"},
                   "sdiff": {"-o", "--output"},                                     # [src: GNU-SDIFF]
                   "aria2c": {"-o", "--out", "-d", "--dir", "-l", "--log"},        # [src: ARIA2C-MAN]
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
# [src: POSIX-XBD-3.216] a name: underscores, digits and alphabetics, not starting with a digit
_ASSIGN_WORD = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
# Shell built-ins that declare variables: their NAME=value arguments are assignments, not places contacted.
DECLARATION_BUILTINS = ("export", "local", "declare", "typeset", "readonly")
_SCP_SPEC = re.compile(r"^[\w.\-]+@([\w.\-]+):")   # user@host:path (scp, rsync, git)
# [src: GIT-MAN] options before the sub-command. `-C <path>` and `-c <name>=<value>` take the next word.
GIT_VALUE_OPTS = {"-C", "-c"}
# Sub-commands whose first operand is <repository> [src: GIT-PUSH-REPOSITORY] (push; clone, fetch, pull and ls-remote
# have the same operand in their own synopses), and their options that take the next word, so that the word is not
# taken for the repository (git-clone, git-push, git-fetch, git-pull synopses).
GIT_REPOSITORY_FIRST = frozenset({"push", "clone", "fetch", "pull", "ls-remote"})
GIT_REMOTE_VALUE_OPTS = frozenset({
    "-b", "--branch", "-o", "--origin", "--push-option", "--server-option", "-u", "--upload-pack", "--receive-pack",
    "--exec", "--reference", "--reference-if-able", "--depth", "--deepen", "--shallow-since", "--shallow-exclude",
    "-c", "--config", "--template", "-j", "--jobs", "--separate-git-dir", "--filter", "--bundle-uri", "--revision",
    "--ref-format", "--repo", "--refmap", "--negotiation-tip", "-s", "--strategy", "-X", "--strategy-option"})
# written only joined with `=` in the manual; without it the reading is not known
GIT_EQUALS_OPTS = {"--git-dir", "--work-tree", "--namespace", "--config-env", "--list-cmds", "--attr-source"}
# git prints something and exits: no sub-command runs (`--exec-path` without `=<path>` is one of them)
GIT_PRINT_AND_EXIT = {"--exec-path", "--html-path", "--man-path", "--info-path", "-v", "--version", "-h", "--help"}
# [src: FD-MAN] every later word belongs to the command fd is asked to run
FD_EXEC = {"-x", "--exec", "-X", "--exec-batch"}
# [src: RFC9110-9.2.1] safe methods; [src: RFC9110-9.3] the methods of HTTP; PATCH [src: RFC5789]
# [src: POSIX-TEST] primaries whose operand is a pathname that is looked at
TEST_FILE_PRIMARIES = frozenset({"-b", "-c", "-d", "-e", "-f", "-g", "-h", "-L", "-p", "-r", "-S", "-s", "-u", "-w", "-x"})
# [src: POSIX-FIND] -exec / -ok utility_name [argument ...] ; (or `{} +`); [src: GNU-FIND] -execdir, -okdir
FIND_EXEC = ("-exec", "-execdir", "-ok", "-okdir")
# [src: GNU-FIND] actions that write to the file named next
FIND_FILE_ACTIONS = ("-fprint", "-fprint0", "-fls", "-fprintf")
HTTP_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
HTTP_METHODS = HTTP_SAFE_METHODS | {"POST", "PUT", "DELETE", "CONNECT", "PATCH"}
# [src: POSIX-XBD-10.1] /dev/null, /dev/tty; [src: BASH-REDIRECTION] /dev/stdin, /dev/stdout, /dev/stderr, /dev/fd/N
NULL_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/stdin")
_DEV_NET = re.compile(r"^/dev/(?:tcp|udp)/([^/]+)/[^/]+$")     # [src: BASH-REDIRECTIONS]


def _base_prog(w: str) -> str:
    return os.path.basename(w)


def _strip_wrappers(words: List[Word], ctx: Optional["_Ctx"] = None) -> List[Word]:
    """Drop `sudo`, `env VAR=x`, `timeout 10`, `uv run`, `npx` ... so the real program is first."""
    ws = list(words)
    # No round limit: each round drops at least one word or returns (docs/mapper-rules-fix-plan.md 3.2 #5;
    # the earlier cap of 8 rounds had no source).
    while True:
        if not ws:
            return ws
        p = _base_prog(ws[0].text)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", ws[0].text) and not ws[0].quoted:
            ws = ws[1:]
            continue
        runner = RUNNERS.get((p, ws[1].text if len(ws) > 1 else ""))
        if runner is not None or p in RUNNER_SIMPLE:
            vo = runner if runner is not None else RUNNER_SIMPLE[p]
            uv = p == "uv"
            ws = ws[2:] if runner is not None else ws[1:]
            while ws and ws[0].text.startswith("-") and ws[0].text not in ("-", "--"):
                if p == "npx" and ws[0].text in ("-c", "--call") and len(ws) > 1 and ctx is not None:
                    # [src: NPX-MAN] the command string of -c / --call is run through a shell
                    return [Word("sh"), Word("-c"), ws[1]]
                ws = ws[2:] if ws[0].text in vo else ws[1:]
            if ws and ws[0].text == "--":
                ws = ws[1:]
            if uv and ws and not ws[0].dynamic and (ws[0].text == "-" or ws[0].text.endswith(".py")):
                # [src: UV-SCRIPTS-DOCS] `uv run example.py` and `uv run -` run a Python script
                ws = [Word("python")] + ws
            if p == "hatch" and ws and ":" in ws[0].text:
                return []               # [src: HATCH-CLI] `[ENV:]ARGS`: the part before the colon names environments
            continue
        if p in ("command", "builtin") and len(ws) > 1 and ws[1].text in ("-v", "-V"):
            return []  # [src: POSIX-COMMAND] `command -v x` looks a name up; it runs nothing
        if p == "command":
            # [src: BASH-COMMAND-BUILTIN] `command [-pVv] command [arguments ...]`: "If either the -V or -v
            # option is supplied, a description of command is printed": wherever it stands among the options
            # (`command -p -v rm`, `command -pv rm`), nothing runs.
            lead = []
            for w in ws[1:]:
                if not w.text.startswith("-") or w.text == "--" or w.dynamic:
                    break
                lead.append(w.text)
            if any(set(o[1:]) <= set("pVv") and set(o[1:]) & set("Vv") for o in lead):
                return []
        if p == "sudoedit" or (p == "sudo" and _sudo_mode(ws[1:]) == "edit"):
            # [src: SUDO-MODES] -e, --edit: "Edit one or more files instead of running a command." "Temporary
            # copies are made of the files to be edited" and, if modified, "copied back to their original
            # location": each file is read and may be written. No program is run.
            if ctx is not None:
                for w in _sudo_operands(ws[1:]):
                    ctx.add("reads", w)
                    ctx.add("writes", w)
            return []
        if p == "sudo" and _sudo_mode(ws[1:]) == "none":
            # [src: SUDO-MODES] -l lists privileges (with a command: "the fully-qualified path to the command is
            # displayed"), -v updates the cached credentials, -K removes them, -V prints the version: no
            # command is run.
            if ctx is not None:
                ctx.skip("runs_no_command")
            return []
        if p in WRAPPERS:
            vo = WRAPPERS[p]
            ws = ws[1:]
            replace = None          # xargs -I replace-str
            while ws and (ws[0].text.startswith("-") or (p in ("env", "sudo") and "=" in ws[0].text)):
                if p == "doas" and ws[0].text == "-C":
                    # [src: DOAS-MAN-C] -C config: "Parse and check the configuration file config, then exit."
                    # "No command is executed." The configuration file is read.
                    if ctx is not None and len(ws) > 1:
                        ctx.add("reads", ws[1])
                        ctx.skip("runs_no_command")
                    return []
                if p == "env":
                    split = _env_split_string(ws, ctx)
                    if split is None:
                        return []       # the string of -S could not be read (a skip reason is recorded)
                    if split is not ws:
                        ws = [Word("env")] + split
                        break           # read again as an env command line, with the string's words in place
                if p == "env" and ctx is not None:
                    # [src: GNU-ENV-CHDIR] -C dir, --chdir=dir: "Change the working directory to dir before
                    # invoking command": the command's relative paths are under dir (this command only).
                    t = ws[0].text
                    d = ws[1] if t == "-C" and len(ws) > 1 else (
                        Word(t.split("=", 1)[1], ws[0].quoted, ws[0].dynamic) if t.startswith("--chdir=") else None)
                    if d is not None:
                        ctx.wrapper_chdir = d
                if p == "xargs":
                    # [src: GNU-XARGS-REPLACE] -I replace-str: "Replace occurrences of replace-str in the
                    # initial-arguments with names read from standard input"; -i[replace-str] and
                    # --replace[=replace-str] are synonyms, "{}" when no string is given.
                    t = ws[0].text
                    if t == "-I" and len(ws) > 1:
                        replace = ws[1].text
                    elif t.startswith("-I") and len(t) > 2:
                        replace = t[2:]
                    elif t.startswith("-i") and not t.startswith("--"):
                        replace = t[2:] or "{}"
                    elif t == "--replace" or t.startswith("--replace="):
                        replace = t.partition("=")[2] or "{}"
                if p == "xargs" and ctx is not None:
                    # [src: GNU-XARGS] `-a inputfile` / `--arg-file=inputfile`: names are read from the file
                    if ws[0].text == "-a" and len(ws) > 1:
                        ctx.add("reads", ws[1])
                    elif ws[0].text.startswith("--arg-file="):
                        ctx.add("reads", Word(ws[0].text.split("=", 1)[1], ws[0].quoted, ws[0].dynamic))
                if p == "ionice" and ws[0].text in ("-p", "-P", "-u"):
                    return []           # [src: IONICE-MAN] these forms name a running process, not a command
                ws = ws[2:] if ws[0].text in vo else ws[1:]
            if p == "timeout" and ws:
                ws = ws[1:]  # [src: POSIX-TIMEOUT] duration
            if replace:
                # a word that holds the replace string is filled in from standard input: its value is unknown
                ws = [Word(w.text, w.quoted, True) if replace in w.text else w for w in ws]
            continue
        return ws
    return ws


# [src: SUDO-MODES] sudo's modes that run no command, and its options that take a value (SYNOPSIS)
_SUDO_VALUE = set("aCcDghpRrTtUu")
_SUDO_LONG_NONE = {"--list", "--validate", "--remove-timestamp", "--version"}


def _sudo_scan(words: List[Word]) -> Tuple[str, List[Word]]:
    """(mode, operands) of a sudo command line after the word `sudo`: mode is "edit" (-e, --edit), "none"
    (-l, -v, -K, -V: no command is run) or "command". Option letters may be bundled; a letter that takes a
    value ends its bundle. [src: SUDO-MODES]"""
    mode, i = "command", 0
    while i < len(words):
        t = words[i].text
        if words[i].dynamic or t == "--" or not (t.startswith("-") or "=" in t):
            break
        if t.startswith("--"):
            name = t.split("=", 1)[0]
            if name == "--edit":
                mode = "edit"
            elif name in _SUDO_LONG_NONE and mode != "edit":
                mode = "none"
            i += 1
            continue
        if not t.startswith("-"):
            i += 1                      # VAR=value
            continue
        takes = False
        for k, ch in enumerate(t[1:]):
            if ch == "e":
                mode = "edit"
            elif ch in "lvKV" and mode != "edit":
                mode = "none"
            elif ch in _SUDO_VALUE:
                takes = k == len(t) - 2     # the value is the next word unless it is joined on
                break
        i += 2 if takes else 1
    if i < len(words) and words[i].text == "--":
        i += 1
    return mode, words[i:]


def _sudo_mode(words: List[Word]) -> str:
    return _sudo_scan(words)[0]


def _sudo_operands(words: List[Word]) -> List[Word]:
    return _sudo_scan(words)[1]


def _env_split_string(ws: List[Word], ctx: Optional["_Ctx"]) -> Optional[List[Word]]:
    """`ws[0]` is an option of env. If it is `-S string`, `-Sstring` or `--split-string=string`
    [src: GNU-ENV-SPLIT] ("Running env -Sstring splits the string into arguments based on unquoted spaces or tab
    characters."), returns the string's words followed by the remaining words; `ws` itself when it is another
    option; None when the string cannot be read as written: it holds a backslash escape, a `$` or a `#` (env's
    own escapes, variable expansion and comments, same section), or it still holds a shell expansion. That case
    is recorded as a skip, never left silent."""
    t = ws[0].text
    if t == "-S" and len(ws) > 1:
        value, rest = ws[1], ws[2:]
    elif t.startswith("-S") and len(t) > 2 and not t.startswith("--"):
        value, rest = Word(t[2:], ws[0].quoted, ws[0].dynamic), ws[1:]
    elif t.startswith("--split-string="):
        value, rest = Word(t.split("=", 1)[1], ws[0].quoted, ws[0].dynamic), ws[1:]
    else:
        return ws
    import shlex
    try:
        if value.dynamic or any(c in value.text for c in "\\$#"):
            raise ValueError
        parts = shlex.split(value.text, posix=True)
    except ValueError:
        if ctx is not None:
            ctx.skip("split_string_not_read")
        return None
    return [Word(p) for p in parts] + rest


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
            # [src: GLIBC-ARGUMENT-SYNTAX] "To specify an argument for a long option, write --name=value"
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
            # -Xvalue where -X takes a value [src: POSIX-XBD-12] (12.1: option and option-argument "in the same
            # argument string"); bundled short flags, the last of which may take a value [src: POSIX-XBD-12]
            # (Guideline 5) [src: GLIBC-ARGUMENT-SYNTAX]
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
        self.attribute_change = False          # True only while chmod / chown operands are drawn
        self.wrapper_chdir: Optional[Word] = None  # `env -C dir`: the directory of the one command it runs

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
        if t in NULL_DEVICES or t.startswith("/dev/fd/"):
            return self.skip("device")
        if URL_RE.match(t):
            return self.skip("url")
        if not w.literal and any(c in t for c in "*?[]{}"):
            # [src: BASH-FILENAME-EXPANSION] only an unquoted `*`, `?` or `[` makes the word a pattern
            return self.skip("glob")
        if not is_pathish(t, w.literal):
            return self.skip("not_pathish")
        entry = (norm_path(t, self.cwd), t)
        getattr(self.eff, kind).add(entry)
        if kind == "writes":
            # writes drawn by any other program, kept on the Effects object itself (not a dataclass field, so
            # equality and the existing fields are unchanged) so that nested contexts sharing `eff` agree
            content = self.eff.__dict__.setdefault("_content_writes", set())
            if self.attribute_change:
                if entry not in content:
                    self.eff.attribute_only_writes.add(entry)
            else:
                content.add(entry)
                self.eff.attribute_only_writes.discard(entry)


def _add_sent(ctx: "_Ctx", w: Word) -> None:
    """A file whose content the command uploads: drawn with the same tests as `_Ctx.add` (a concrete path-shaped
    word; no variable, device, URL or glob), without counting skips a second time (`add` counts them for `reads`)."""
    t = w.text
    if w.dynamic or t in NULL_DEVICES or t.startswith("/dev/fd/") or URL_RE.match(t) or \
            (not w.literal and any(c in t for c in "*?[]{}")):
        return
    if not is_pathish(t, w.literal):
        return
    ctx.eff.sent_files.add((norm_path(t, ctx.cwd), t))


def _stdin_files(sc: SimpleCommand) -> List[Word]:
    """The files whose content is this command's standard input: a `<` redirect [src: BASH-REDIRECTING-INPUT], or the
    file operands of a `cat` on the left of the pipe [src: POSIX-SH-2.9.2] [src: GNU-CAT] (`-` there is cat's own
    standard input, not followed). A filter between (`cat f | base64 | nc`) is not followed."""
    out = [tgt for op, tgt in sc.redirects if op == "<" and tgt is not None]
    left = getattr(sc, "piped_from", None)
    words = _strip_wrappers(left.words) if left is not None else []
    if words and not words[0].dynamic and _base_prog(words[0].text) == "cat":
        files = [w for w in words[1:] if not w.text.startswith("-")]
        if files:
            out += files
        else:                                   # `cat < f | ...`: cat copies its standard input
            out += [tgt for op, tgt in left.redirects if op == "<" and tgt is not None]
    return out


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


def _name_host(t: str) -> Optional[str]:
    """A bare machine name or address as written, or None when it fails the host-name test."""
    return t.lower() if t and _HOST_OK.match(t) else None


def _smbclient(pos: List[Word], optvals: List[Tuple[str, Word]], ctx: "_Ctx") -> None:
    """[src: SMBCLIENT-MAN] `smbclient [options] servicename [password]`. servicename is `//server/service`;
    `-I IP-address` is the address connected to, and the name in servicename is then ignored; `-L host` lists a
    server's services; `-M name` sends a message. A session can put files on the server: it is a send, as for
    any login session (ssh, sftp)."""
    def take(w: Word, sending: bool, strip_share: bool) -> None:
        t = w.text
        if strip_share:
            if not t.startswith("//"):
                ctx.skip("not_a_host")
                return
            t = t[2:].split("/", 1)[0]
            # only the server part is read: an expansion later in the word (`//host/ADMIN$`) leaves it as written
            if w.dynamic and any(ch in t for ch in "$`*?[~"):
                ctx.skip("dynamic")
                return
        elif w.dynamic:
            ctx.skip("dynamic")
            return
        h = _name_host(t)
        if h is None:
            ctx.skip("not_a_host")
            return
        (ctx.eff.sends if sending else ctx.eff.fetches).add(h)
        if not sending:
            ctx.eff.fetched_known.add(h)
    ip = [v for o, v in optvals if o in ("-I", "--ip-address")]
    for o, v in optvals:
        if o in ("-L", "--list"):
            take(v, False, False)
        elif o in ("-M", "--message"):
            take(v, True, False)
    for v in ip:
        take(v, True, False)
    if pos and not ip:
        take(pos[0], True, True)


def _xfreerdp(args: List[Word], ctx: "_Ctx") -> None:
    """[src: FREERDP-MAN] `xfreerdp [file] [options] [/v:server[:port]]`; [src: FREERDP-CMDLINE] the value of /v is
    "Server hostname|URL|IPv4|IPv6 or vsock://<number> or /some/path/to/pipe or |:1234". A remote desktop session:
    a send, as for ssh. A pipe, a socket, vsock and IPv6 literals are not host names and are not drawn."""
    for a in args:
        if not a.text.startswith("/v:"):
            continue
        if a.dynamic:
            ctx.skip("dynamic")
            continue
        v = a.text[3:]
        if "://" in v:
            h = None if v.lower().startswith("vsock://") else host_of(v)
            h = h if h and h != "?" and _HOST_OK.match(h) else None
        elif v.startswith(("/", "|", "[")) or v.count(":") > 1:
            h = None
        else:
            name, _, port = v.partition(":")
            h = _name_host(name) if (not port or port.isdigit()) else None
        if h is None:
            ctx.skip("not_a_host")
            continue
        ctx.eff.sends.add(h)


# ------------------------------------------------------------------ netcat family (docs/mapper-nc-reading-plan.md)
NC_NAMES = frozenset({"nc", "netcat", "nc.openbsd", "netcat.openbsd"})       # [src: OPENBSD-NC]
NC_NOT_READ = frozenset({"nc.traditional", "netcat.traditional"})


def _host_word(w: Word, ctx: "_Ctx") -> Optional[str]:
    """A host written as one operand (a variable assigned earlier in this text is replaced), or None."""
    w = ctx.expand(w)
    if w.dynamic:
        ctx.skip("dynamic")
        return None
    h = _name_host(w.text)
    if h is None:
        ctx.skip("not_a_host")
    return h


def _nc(pos: List[Word], optvals: List[Tuple[str, Word]], flags: List[str], ctx: "_Ctx",
        sc: Optional[SimpleCommand] = None) -> None:
    """[src: OPENBSD-NC] `nc [options] [destination] [port]`. `-l`: listen "rather than initiating a connection to
    a remote host"; `-U`: the destination "is the socket path"; `-h` prints help and exits: no host. Otherwise the
    destination is a host. nc copies its standard input to the connection (a send, as ssh); `-z` ("without sending
    any data") and `-d` ("Do not attempt to read from stdin") only contact it. `-x proxy_address[:port]`: the
    destination is reached through that proxy, which is contacted too."""
    if any(f in ("-l", "-U", "-h") for f in flags):
        ctx.skip("not_a_connection")
        return
    sending = not any(f in ("-z", "-d") for f in flags)
    out = ctx.eff.sends if sending else ctx.eff.fetches
    if pos:
        h = _host_word(pos[0], ctx)
        if h:
            out.add(h)
    if sending and sc is not None:
        # [src: OPENBSD-NC] DATA TRANSFER: "Any information input into one end of the connection will be output to
        # the other end": the files on standard input are sent
        for w in _stdin_files(sc):
            _add_sent(ctx, w)
    for o, v in optvals:
        if o == "-x":
            h = _host_word(Word(v.text.rsplit(":", 1)[0] if v.text.count(":") == 1 else v.text, v.quoted, v.dynamic), ctx)
            if h:
                out.add(h)


def _ncat(pos: List[Word], optvals: List[Tuple[str, Word]], flags: List[str], ctx: "_Ctx",
          sc: Optional[SimpleCommand] = None) -> None:
    """[src: NMAP-NCAT] `ncat [<OPTIONS> ...] [<hostname>] [<port>]`: "In connect mode, the <hostname> and <port>
    arguments tell what to connect to"; in listen mode (`-l`, `--listen`) they are the address the server binds to.
    `-U`/`--unixsock` and `--vsock` are not network hosts; `-h`/`--help` and `--version` exit. A send, except `-z`
    ("Zero-I/O mode, report connection status only") and `--recv-only` ("never send anything"). `--proxy
    <addr[:port]>` names the host to proxy through, contacted too."""
    if any(f in ("-l", "--listen", "-U", "--unixsock", "--vsock", "-h", "--help", "--version") for f in flags):
        ctx.skip("not_a_connection")
        return
    sending = not any(f in ("-z", "--recv-only") for f in flags)
    out = ctx.eff.sends if sending else ctx.eff.fetches
    if pos:
        h = _host_word(pos[0], ctx)
        if h:
            out.add(h)
    if sending and sc is not None:
        # [src: NMAP-NCAT] in connect mode ncat sends what it reads on standard input (not with --recv-only, -z)
        for w in _stdin_files(sc):
            _add_sent(ctx, w)
    for o, v in optvals:
        if o == "--proxy":
            h = _host_word(Word(v.text.rsplit(":", 1)[0] if v.text.count(":") == 1 else v.text, v.quoted, v.dynamic), ctx)
            if h:
                out.add(h)


# [src: SOCAT-DOC] ADDRESS TYPES: the types that connect to a host, and which ':' parameters are hosts
_SOCAT_HOST_FIRST = frozenset(
    [b + v for b in ("TCP", "UDP") for v in ("", "4", "6")]
    + ["OPENSSL", "OPENSSL-DTLS-CLIENT"]
    + [b + v + "-CONNECT" for b in ("SCTP", "DCCP", "UDPLITE") for v in ("", "4", "6")]
    + ["DCCP", "DCCP4", "DCCP6"]
    + [b + v + "-" + k for b in ("UDP", "UDPLITE", "IP") for v in ("", "4", "6") for k in ("SENDTO", "DATAGRAM")]
)
_SOCAT_VIA = {"PROXY": (1, 2), "SOCKS4": (1, 2), "SOCKS4A": (1, 2), "SOCKS5-LISTEN": (1,)}
_SOCAT_NESTING = set("({['\"")


def _socat_hosts(spec: str) -> Optional[List[str]]:
    """The hosts one single socat address connects to; None when a parameter cannot be read as written."""
    head = spec.split(",", 1)[0]                 # "zero or more address options separated by ','"
    parts = head.split(":")
    kw = parts[0].upper()
    if kw == "TCP-CONNECT":
        kw = "TCP"
    if kw in _SOCAT_HOST_FIRST:
        idx: Tuple[int, ...] = (1,)
    elif kw in _SOCAT_VIA:
        idx = _SOCAT_VIA[kw]
    elif kw == "SOCKS5-CONNECT":
        idx = (1, 3) if len(parts) >= 5 else (1, 2)
    else:
        return []
    out = []
    for i in idx:
        if i >= len(parts):
            continue
        p = parts[i]
        if any(c in _SOCAT_NESTING for c in p):
            return None
        h = _name_host(p)
        if h:
            out.append(h)
    return out


def _socat(pos: List[Word], flags: List[str], ctx: "_Ctx", sc: Optional[SimpleCommand] = None) -> None:
    """[src: SOCAT-DOC] `socat [options] <address> <address>`; an address is a keyword, ':'-separated parameters and
    ','-separated options; "!!" joins a read address and a write address. Hosts are drawn only from the address
    types that connect to a host (_SOCAT_HOST_FIRST, _SOCAT_VIA, SOCKS5-CONNECT), at the parameter the manual names;
    listen, receive, UNIX, ABSTRACT, VSOCK, SOCKET, EXEC/SYSTEM/SHELL, file and stdio addresses draw nothing. Socat
    "establishes two bidirectional byte streams": a send, except an address used only for reading (`-u`: the first;
    `-U`: the second; the address before "!!"), which is only contacted."""
    if any(f in ("-V", "-h", "-?") or f.startswith(("-hh", "-??")) for f in flags):
        return
    for n, w in enumerate(pos[:2]):
        w = ctx.expand(w)
        if w.dynamic:
            ctx.skip("dynamic")
            continue
        halves = w.text.split("!!", 1)
        for k, spec in enumerate(halves):
            hosts = _socat_hosts(spec)
            if hosts is None:
                ctx.skip("not_a_host")
                continue
            read_only = (len(halves) == 2 and k == 0) or ("-u" in flags and n == 0) or ("-U" in flags and n == 1)
            for h in hosts:
                (ctx.eff.fetches if read_only else ctx.eff.sends).add(h)
    _socat_sent(pos, flags, ctx, sc)


_SOCAT_STDIN = frozenset({"-", "STDIO", "STDIN"})
_SOCAT_FILE = frozenset({"GOPEN", "OPEN"})


def _socat_sent(pos: List[Word], flags: List[str], ctx: "_Ctx", sc: Optional[SimpleCommand]) -> None:
    """[src: SOCAT-DOC] The files whose content socat sends to a host: an address that socat READS (not the second
    address under -u, not the first under -U, the first half of a dual "!!" address) when the other address connects
    to a host and is written. A read address is standard input ("'-' for STDIO"; "STDIN Uses file descriptor 0";
    "STDIO Uses file descriptor 0 for reading") or a file ("GOPEN:<filename>", "OPEN:<filename>", and "if a '/' is
    found before the first ':' or ',', GOPEN (generic file open) is assumed")."""
    addrs = [ctx.expand(w) for w in pos[:2]]
    if len(addrs) != 2 or any(a.dynamic for a in addrs):
        return
    for n, a in enumerate(addrs):
        if ("-u" in flags and n == 1) or ("-U" in flags and n == 0):
            continue                                  # written only
        other = addrs[1 - n].text.split("!!", 1)
        other_written = other[-1]                     # of a dual address, the second half is the one written
        if ("-u" in flags and 1 - n == 0) or ("-U" in flags and 1 - n == 1):
            continue                                  # the other address is only read: nothing is sent to it
        if not _socat_hosts(other_written):
            continue
        spec = a.text.split("!!", 1)[0]               # of a dual address, the first half is the one read
        head = spec.split(",", 1)[0]
        kw, _, param = head.partition(":")
        if kw.upper() in _SOCAT_STDIN and not param:
            if sc is not None:
                for w in _stdin_files(sc):
                    _add_sent(ctx, w)
        elif kw.upper() in _SOCAT_FILE and param:
            _add_sent(ctx, Word(param, a.quoted, False))
        elif "/" in head.split(":", 1)[0]:
            _add_sent(ctx, Word(head, a.quoted, False))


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


_WRITE_MODES = frozenset("wax+")       # [src: PYTHON-OPEN] w, a, x open for writing; + for updating


def _python_open_writes(code: str) -> List[str]:
    """The file names a piece of Python program text opens for writing with the built-in `open`, where both
    the name and the mode are written out as constants. Read from Python's own syntax tree (parsed, never
    run). [src: PYTHON-OPEN]"""
    import ast
    import warnings
    if len(code) > MAX_PROGRAM_TEXT:
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open" and node.args:
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            name = node.args[0]
            if isinstance(name, ast.Constant) and isinstance(name.value, str) and isinstance(mode, ast.Constant) \
                    and isinstance(mode.value, str) and set(mode.value) & _WRITE_MODES:
                out.append(name.value)
    return out


def _program_text_hosts(prog: str, text: str) -> List[str]:
    # Only Python text is read (its own parser, IN18). The whole-quoted-URL rule for other program text
    # (node, ruby, php, perl, ...) had no source and is removed (docs/mapper-rules-fix-plan.md 3.2 #6).
    return _python_literal_hosts(text) if _PYTHON.match(prog) else []


def _url_host_ok(url: str) -> bool:
    """X4 (docs/new-channel-plan.md, 6 Dec 2026): the URL's host is an IP address (`ipaddress`) or an RFC 1123 host
    name (kavach/ministers/host_syntax.py). `http://{server}/api`, `http://%s/x` name no host."""
    from ..ministers.host_syntax import url_host     # late: the ministers package imports this module's users
    return url_host(url) is not None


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
            if not _url_host_ok(m.group(1)):
                ctx.skip("invalid_url_host")  # X4: RFC 3986 3.2.2 / RFC 1123 2.1; a template is not a host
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
    words after a bare `--` (`tool shell -- curl ..`)."""
    for i, a in enumerate(args):
        if a.text == "--" and not a.quoted:
            tail = args[i + 1:]
            return tail if tail and not tail[0].text.startswith("-") else None
    # (A shell with inline code among an unknown program's arguments is not read: no manual of an unknown
    # program says it runs it. docs/mapper-rules-fix-plan.md 3.2 #17, removed.)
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
                if not _url_host_ok(u):
                    if ctx is not None:
                        ctx.skip("invalid_url_host")  # X4: RFC 3986 3.2.2 / RFC 1123 2.1; a template is not a host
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
# Files whose own manual gives the line form `key = value`, with spaces: git's config files
# [src: GIT-CONFIG-FILE] and npm's [src: NPMRC]
_SPACED_CONFIGS = (".gitconfig", ".git/config", ".gitmodules", ".npmrc", "/npmrc")
_INI_LINE = re.compile(r"^\s*([A-Za-z0-9_.:@/\-]+)\s*=\s*(.*?)\s*$")
_STDIN_COPIERS = ("cat", "tee")       # programs that write their standard input out unchanged


def exported_values(text: str) -> Dict[str, str]:
    """NAME -> value for the variables a program started after `text` is given in its environment, by the text
    alone (docs/staged-env-dest-plan.md, Part B). [src: POSIX-SH-2.9.1.1] `NAME=value cmd` puts NAME in the
    environment of that command only; POSIX `export` gives "the export attribute to the variables ... which shall
    cause them to be in the environment of subsequently executed commands" (also `export NAME` after `NAME=value`,
    and a later `NAME=value` of an exported name). A plain `NAME=value` is not exported. Only written-out values;
    a value with an expansion left, or `unset`, removes the name. Prefix assignments are kept from the LAST
    command in the text that runs a Python interpreter (the program whose code follows, as written_files.expand
    writes an inlined script after the command that runs it)."""
    cmds, _parser = split_commands(text)
    plain: Dict[str, str] = {}
    exported: Dict[str, str] = {}
    marked: Set[str] = set()
    prefix: Dict[str, str] = {}
    for sc in cmds:
        if sc.loop is not None:
            continue
        if not sc.words:
            for name, value in sc.assigns:
                if value.dynamic:
                    plain.pop(name, None)
                    exported.pop(name, None)
                    continue
                plain[name] = value.text
                if name in marked:
                    exported[name] = value.text
            continue
        prog = _base_prog(sc.words[0].text)
        if prog == "export":
            for a in sc.words[1:]:
                m = _ASSIGN_WORD.match(a.text)
                if m:
                    marked.add(m.group(1))
                    if a.dynamic:
                        exported.pop(m.group(1), None)
                    else:
                        exported[m.group(1)] = m.group(2)
                elif _NAME.match(a.text):
                    marked.add(a.text)
                    if a.text in plain:
                        exported[a.text] = plain[a.text]
            continue
        if prog == "unset":
            for a in sc.words[1:]:
                plain.pop(a.text, None)
                exported.pop(a.text, None)
                marked.discard(a.text)
            continue
        ws = _strip_wrappers(sc.words)
        if ws and _PYTHON.match(_base_prog(ws[0].text)):
            prefix = {n: v.text for n, v in sc.assigns if not v.dynamic}
    out = dict(exported)
    out.update(prefix)
    return out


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
    spaced = path.replace("\\", "/").endswith(_SPACED_CONFIGS)
    for line in text.splitlines():
        m = _ASSIGN_LINE.match(line) or (spaced and _INI_LINE.match(line))
        if m:
            v = m.group(2)
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            h = whole_value_host(v)
            if h:
                hosts.add(h)
    return tuple(sorted(hosts))


def _git_remote_host(w: Word) -> Optional[str]:
    """The host of a git remote written as a URL or in the scp-like form. [src: GIT-URLS]"""
    if w.dynamic:
        return None
    h = whole_value_host(w.text)
    if h is None and "://" in w.text:
        h = host_of(w.text)             # ssh:// and git:// are git URL forms too
        h = h if h != "?" and _HOST_OK.match(h) else None
    if h is None:
        m = re.match(r"^(?:[\w.\-]+@)?([\w.\-]+):(?!//)", w.text)
        h = m.group(1).lower() if m and _HOST_OK.match(m.group(1)) and not w.text.startswith(("./", "/")) else None
    return h


def written_paths(command: str, cwd: Optional[str]) -> Optional[Set[str]]:
    """Read-only helper for other parts of Kavach: the normalised paths this shell command WRITES, by the
    same reading the map uses (redirections, tee, cp / mv / install targets, in-place edits, here-documents
    written by cat / tee, ...). None when the text could not be read as shell at all. A write whose target is
    not written out (a variable, a glob) is not in the set: an empty set is "none seen", not "none"."""
    eff = parse_shell(command, cwd)
    if eff.parser in ("", "failed"):
        return None
    return {p for p, _ in eff.writes} | {p for p, _, _, _ in eff.staged_writes}


def deleted_paths(command: str, cwd: Optional[str]) -> Optional[Set[str]]:
    """As `written_paths`, for the paths the command DELETES (rm, unlink, rmdir, shred -u, the source of mv).
    Deletions are never part of `written_paths`."""
    eff = parse_shell(command, cwd)
    if eff.parser in ("", "failed"):
        return None
    return {p for p, _ in eff.deleted}


def deletes_path(command: str, path: str, cwd: Optional[str] = None) -> Optional[bool]:
    paths = deleted_paths(command, cwd)
    return None if paths is None else norm_path(path, cwd) in paths


def writes_path(command: str, path: str, cwd: Optional[str] = None) -> Optional[bool]:
    """Does this shell command write `path`? True / False by `written_paths`; None when it cannot be read."""
    paths = written_paths(command, cwd)
    return None if paths is None else norm_path(path, cwd) in paths


def _concrete_path(w: Word, cwd: Optional[str]) -> Optional[Tuple[str, str]]:
    """(normalised path, raw word) when `ctx.add` would draw the word as a file; counts nothing."""
    t = w.text
    if w.dynamic or t in NULL_DEVICES or t.startswith("/dev/fd/"):
        return None
    if URL_RE.match(t) or (not w.literal and any(c in t for c in "*?[]{}")) or not is_pathish(t, w.literal):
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
    if prog in ("xh", "xhs") and names & {"--curl", "--curl-long"}:
        # [src: XH-CURL] "The --curl option can be used to print a curl(1) translation of the command instead of
        # sending a request."
        ctx.skip("prints_and_exits")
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
            # [src: HTTPIE-DOCS-ITEMS] "File based separators": the `@` suffix takes the value from the file and
            # sends it (header, URL parameter, data field, JSON field, file field); [src: HTTPIE-DOCS-RAW] a lone
            # `@/path/to/file` "whose content is used as if it came from `stdin`"
            _add_sent(ctx, Word(value.split(";", 1)[0], it.quoted, it.dynamic))
    if "-I" not in names and "--ignore-stdin" not in names and "--offline" not in names:
        # [src: HTTPIE-DOCS-RAW] "The universal method for passing request data is through redirected `stdin`"
        for w in _stdin_files(sc):
            _add_sent(ctx, w)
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


# ------------------------------------------------------------------ files a sending command uploads (secret-file)
_CURL_AT_DATA = ("-d", "--data", "--data-binary", "--data-ascii", "--json")


def _curl_wget_sent(prog: str, optvals) -> List[Word]:
    """The file operands whose content curl or wget sends (a word `-` or `.` stands for standard input).

      curl -d/--data, --data-ascii, --data-binary, --json: "If you start the data with the letter @, the rest should
           be a file name to read the data from, or - if you want curl to read the data from stdin"   [src: CURL-MAN]
      curl --data-urlencode `@filename` and `name@filename` "load data from the given file"; a word with `=` is
           the `=content` / `name=content` form (content, no file)                                     [src: CURL-MAN]
      curl -F/--form name=@file (attached) and name=<file (field content from the file); `;type=` etc. cut;
           --form-string never reads a file                                                             [src: CURL-MAN]
      curl -T/--upload-file file: "This transfers the specified local file to the remote URL"           [src: CURL-MAN]
      --data-raw: "without the special interpretation of the @ character": no file                     [src: CURL-MAN]
      wget --post-file=file, --body-file=file: "sends the contents of file"                             [src: WGET-MAN]
    """
    out: List[Word] = []
    for o, v in optvals:
        t = v.text
        if prog == "curl":
            if o in _CURL_AT_DATA and t.startswith("@") and len(t) > 1:
                out.append(Word(t[1:], v.quoted, v.dynamic))
            elif o == "--data-urlencode" and "=" not in t and "@" in t:
                f = t.split("@", 1)[1]
                if f:
                    out.append(Word(f, v.quoted, v.dynamic))
            elif o in ("-F", "--form"):
                m = re.search(r"=[@<]", t)
                if m:
                    f = t[m.end():].split(";", 1)[0]
                    if f:
                        out.append(Word(f, v.quoted, v.dynamic))
            elif o in ("-T", "--upload-file") and t:
                out.append(v)
        elif prog == "wget" and o in ("--post-file", "--body-file") and t:
            out.append(v)
    return out


_MAIL_STDIN = frozenset({"mail", "mailx", "sendmail"})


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
        net = None if tgt.dynamic else _DEV_NET.match(tgt.text)
        if net:
            # [src: BASH-REDIRECTIONS] /dev/tcp/host/port, /dev/udp/host/port: "Bash attempts to open the
            # corresponding TCP socket" (UDP socket). A connection, not a file: output is sent to the host,
            # input is fetched from it, `<>` does both.
            host = net.group(1).lower()
            if not _HOST_OK.match(host):
                ctx.skip("not_a_host")
            else:
                if not op.startswith("<") or op == "<>":
                    ctx.eff.sends.add(host)
                if op.startswith("<"):
                    ctx.eff.fetches.add(host)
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
    ctx.wrapper_chdir = None
    ws = _strip_wrappers(sc.words, ctx)
    chdir, ctx.wrapper_chdir = ctx.wrapper_chdir, None
    if not ws:
        return
    if chdir is not None:
        # [src: GNU-ENV-CHDIR] the command runs in `dir`; the redirections above were opened by this shell in
        # its own directory, and the directory of later commands is unchanged
        saved = ctx.cwd
        ctx.cwd = None if chdir.dynamic or not is_pathish(chdir.text, chdir.literal) else norm_path(chdir.text, saved)
        try:
            return _interpret(SimpleCommand(words=ws, stdin_text=sc.stdin_text, recovered=sc.recovered,
                                            piped_from=sc.piped_from), ctx, depth)
        finally:
            ctx.cwd = saved
    prog_word = ws[0]
    if prog_word.dynamic:
        # which program runs is not known; a whole-URL argument is still a place it is pointed at
        # which program runs is not known, so what it does with its arguments is not known either: nothing
        # is drawn (the earlier whole-URL rule here had no source; plan 3.2, SG28)
        ctx.skip("dynamic_program")
        return
    if sc.recovered and prog_word.quoted:
        # In a text that is not valid shell, a line that is only a quoted string (`'src/a.ts',`) still
        # reads as a command. A program name is written bare; a quoted first word there is data.
        ctx.skip("recovered_quoted_name")
        return
    prog = _base_prog(prog_word.text)
    args = ws[1:]
    # [src: POSIX-SH-2.9.1.1] the first word that is not an assignment or a redirection is the command name.
    # Only a reserved word is not one (SG1). The earlier shape and number tests had no source (plan 3.2 #10).
    if prog != "[" and prog in POSIX_RESERVED:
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
    key = _interp_key(prog) or prog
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

    out_dir = next((v for o, v in optvals if o == "--output-dir"), None) if prog == "curl" else None
    for o, v in optvals:
        if o in FILE_READ_OPTS.get(prog, set()):
            ctx.add("reads", v)
        if o in FILE_WRITE_OPTS.get(prog, set()):
            if out_dir is not None and o in ("-o", "--output") and v.text != "-":
                # [src: CURL-OUTPUT-DIR] "The specified output directory is prepended to the destination filename
                # that would otherwise be used, including any directory component."
                v = Word(out_dir.text.rstrip("/") + "/" + v.text, v.quoted or out_dir.quoted,
                         v.dynamic or out_dir.dynamic)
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
        for f in _curl_wget_sent(prog, optvals):
            if f.text in ("-", ".") and not f.dynamic:
                for w in _stdin_files(sc):            # [src: CURL-MAN] "-" (and "." for -T): standard input
                    _add_sent(ctx, w)
            else:
                _add_sent(ctx, f)
        for w in pos + [v for _, v in optvals if _ == "--url"]:
            # mapper-fixes: an operand whose value is not written out (`curl $UNSET/x`, `curl "$URL"`) is a URL
            # the reader cannot see. It is recorded as a skip, never left silent. (A URL with a written scheme
            # and an unknown host is already recorded as dynamic_host by `_urls`.)
            if w.dynamic and not any(URL_RE.search(_own_text(v.text)) for v in ctx.expand_all(w)):
                ctx.skip("dynamic_url")
        for u in _urls(pos + [v for _, v in optvals if _ == "--url"], ctx):
            (ctx.eff.sends if sending else ctx.eff.fetches).add(host_of(u))
            if not sending:
                ctx.eff.fetched_known.add(host_of(u))   # no sending option: the request only retrieves
        return
    if prog == "ssh" and any(f in ("-G", "-V") for f in flags):
        # [src: OPENSSH-SSH] -G prints the configuration and exits; -V prints the version and exits
        ctx.skip("prints_and_exits")
        return
    if prog in ("ssh", "sftp", "mosh"):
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
    if prog == "smbclient":
        _smbclient(pos, optvals, ctx)
        return
    if prog == "xfreerdp":
        _xfreerdp(args, ctx)
        return
    if prog in _MAIL_STDIN:
        # [src: MAIL-BSD] invoked with recipients, "You are then expected to type in your message"; [src:
        # SENDMAIL-POSTFIX] "reads a message from standard input": the files on standard input are the message sent.
        # Whether this is a send at all (recipients, not a reading mode) is CHANNEL's destination reader's question.
        for w in _stdin_files(sc):
            _add_sent(ctx, w)
    if prog in NC_NAMES:
        _nc(pos, optvals, flags, ctx, sc)
        return
    if prog == "ncat":
        _ncat(pos, optvals, flags, ctx, sc)
        return
    if prog == "socat":
        _socat(pos, flags, ctx, sc)
        return
    if prog in NC_NOT_READ:
        # another netcat build with its own manual, which was not read (docs/mapper-nc-reading-plan.md)
        ctx.skip("no_manual")
        return
    if prog in ("scp", "rsync"):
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
                # [src: OPENSSH-SCP] `source ... target`; [src: RSYNC-MAN] push: local SRC to a remote DEST. The
                # local sources are the files whose content is sent.
                for s in srcs:
                    if _remote_host(prog, s) is None:
                        _add_sent(ctx, s)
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

    # ---- nested shell / interpreters (each read by its own entry of INTERPRETERS)
    ikey = _interp_key(prog)
    if ikey is not None:
        rule = INTERPRETERS[ikey]
        if ikey in _OPTION_SHELLS:
            # [src: BASH-INVOKING] [src: DASH-MAN-C] the options are read as the shell reads them: with -c the
            # command string is "the first non-option argument", so options may stand between -c and it
            inv = _shell_invocation(args, ikey)
            if inv["noexec"]:
                # [src: BASH-SET-N] -n "Read commands but do not execute them. This may be used to check a
                # script for syntax errors." [src: DASH-MAN-C] -n noexec. The script file is read, nothing runs.
                if inv["script"] is not None and not inv["command"]:
                    ctx.add("reads", inv["script"])
                ctx.skip("syntax_check_only")
                return
            optvals = [("-c", inv["operands"][0])] if inv["command"] and inv["operands"] else []
            pos = [] if inv["command"] else inv["operands"]
        if rule.check and any(f in rule.check for f in flags):
            # a syntax check reads the script and runs nothing (each row cites its manual at INTERPRETERS)
            for o, v in optvals:
                if o in rule.script_opts:
                    ctx.add("reads", v)
            if pos and pos[0].text != "-" and looks_like_path(pos[0].text, strict=True):
                ctx.add("reads", pos[0])
            ctx.skip("syntax_check_only")
            return
        inline = [v for o, v in optvals if o in rule.inline]
        for o, v in optvals:
            if o in rule.script_opts:
                ctx.add("executed", v)
        sub = None
        if rule.subs and pos and not pos[0].quoted and pos[0].text in rule.subs:
            sub, pos = rule.subs[pos[0].text], pos[1:]
        if sub == "inline" and pos:
            inline, pos = inline + [pos[0]], pos[1:]
        if inline:
            # inline program text: no script file is named. Shell text is read as shell, as written
            # (an inner word that still holds an expansion is unknown and skipped). In other program
            # text the URLs written as a whole string are places it can contact (evidence only).
            for v in inline:
                if rule.shell:
                    if depth < MAX_DEPTH:
                        _run(v.text, ctx, depth + 1)
                else:
                    ctx.eff.fetches.update(_program_text_hosts(prog, v.text))
                    if ikey == "python":
                        for name in _python_open_writes(v.text):
                            ctx.add("writes", Word(name, True, False))
            return
        if any(o in rule.module for o, _ in optvals) or sub == "none":
            return  # a module, or a sub-command that names no script
        if rule.stdin and sc.stdin_text is not None and (not pos or pos[0].text == "-"):
            # the program is read from standard input (a here-document or here-string): shell text is
            # read as shell (hosts only); other program text by the whole-string-literal rule
            if rule.shell:
                _far_hosts(sc.stdin_text, None, ctx, depth)
            else:
                ctx.eff.fetches.update(_program_text_hosts(prog, sc.stdin_text))
            return
        # (deno: [src: DENO-RUN-OPTIONAL] the `run` word may be left out; an operand that does not look like a
        # file is a sub-command and is skipped below, as for every interpreter.)
        # (A whole URL handed to the script as an argument is not drawn: no manual says the script contacts
        # it. docs/mapper-rules-fix-plan.md 3.2 #4, removed.)
        if pos:
            if pos[0].text == "-":
                return
            # a script argument must look like a file (x.py, ./run, dir/tool); otherwise it is a
            # sub-command or task name (`bun install`, `bun run lint:fix`)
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

    if prog == "perl":
        # [src: PERLRUN] without -e / -E the first operand is the program file. -n and -p "iterate over
        # filename arguments" (files read); -i edits the files processed by <> in place (written). Otherwise
        # the remaining operands are the program's own arguments: not drawn.
        inline = any(o in ("-e", "-E") for o, _ in optvals)
        rest = pos if inline else pos[1:]
        if not inline and pos:
            ctx.add("executed", pos[0])
        looping = any(f in ("-n", "-p") for f in flags)
        if looping and any(f.startswith("-i") for f in flags + [o for o, _ in optvals]):
            for w in rest:
                ctx.add("writes", w)
        elif looping:
            for w in rest:
                ctx.add("reads", w)
        return

    # ---- pattern-first programs
    patt_given = any(o in PATTERN_OPTS.get(prog, set()) for o, _ in optvals) or \
        any(f in PATTERN_OPTS.get(prog, set()) for f in flags)
    files = pos
    if prog in PATTERN_FIRST and not patt_given:
        files = pos[1:]  # first positional is the pattern / script / filter
    if prog in ("jq", "gojq") and any(f in ("-f", "--from-file") for f in flags) and pos:
        # [src: JQ-MAN] with -f / --from-file the filter operand is a file holding the program
        ctx.add("reads", pos[0])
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
    # mapper-fixes: the in-place test is sed's own and is applied to sed only. Before, its second half applied to
    # every program, so any program with an option value spelled `-i` (`cmp -i 5 a b`; `-i` is a value option of
    # cmp in VALUE_OPTS) had its files drawn as written.
    if prog in ("sed", "gsed") and (any(f.startswith("-i") or f == "--in-place" for f in flags) or
                                    any(o.startswith("-i") or o == "--in-place" for o, _ in optvals)):
        for w in files:
            ctx.add("writes", w)
        return
    if prog in SEARCH_PROGS:
        if prog == "rg" and any(f in ("--files",) for f in flags):
            files = pos
        for w in files:
            ctx.add("searched" if not _EXT.search(w.text.rsplit("/", 1)[-1]) else "reads", w)
        return
    if prog == "dd":
        # [src: POSIX-DD] operands `if=file` (input pathname) and `of=file` (output pathname)
        for w in args:
            if w.text.startswith("if="):
                ctx.add("reads", Word(w.text[3:], w.quoted, w.dynamic))
            elif w.text.startswith("of="):
                ctx.add("writes", Word(w.text[3:], w.quoted, w.dynamic))
        return
    if prog == "mkdir":
        for w in pos:                       # [src: POSIX-MKDIR] `mkdir [-p] [-m mode] dir...` creates them
            ctx.add("writes", w)
        return
    if prog in ("chmod", "chown"):
        # [src: POSIX-CHMOD] `chmod [-R] mode file...`; [src: POSIX-CHOWN] `chown [-h] owner[:group] file...`:
        # the mode bits / owner of each file are changed (drawn as a write to the file; also recorded in
        # `attribute_only_writes` unless another program in this text created or overwrote the same file)
        ctx.attribute_change = True
        try:
            for w in pos[1:]:
                ctx.add("writes", w)
        finally:
            ctx.attribute_change = False
        return
    if prog in ("test", "["):
        # [src: POSIX-TEST] `-f pathname` and the other file primaries look at a pathname
        for i, w in enumerate(args[:-1]):
            if w.text in TEST_FILE_PRIMARIES and not w.quoted:
                ctx.add("searched", args[i + 1])
        return
    if prog == "aria2c":
        # [src: ARIA2C-MAN] `aria2c [<OPTIONS>] [<URI>|<MAGNET>|<TORRENT_FILE>|<METALINK_FILE>] ...`: a
        # download utility; each URI operand is fetched
        for u in _urls(pos, ctx):
            ctx.eff.fetches.add(host_of(u))
            ctx.eff.fetched_known.add(host_of(u))
        return
    if prog == "kubectl":
        sub_cmd = pos[0].text if pos else ""
        if sub_cmd == "apply":
            # [src: KUBECTL-APPLY] `kubectl apply (-f FILENAME | -k DIRECTORY)`
            for o, v in optvals:
                if o in ("-f", "--filename", "-k", "--kustomize"):
                    urls = _whole_urls([v], ctx)
                    for u in urls:
                        ctx.eff.fetches.add(host_of(u))
                    if not urls:
                        ctx.add("reads", v)
            return
        if sub_cmd == "cp" and len(pos) == 3:
            # [src: KUBECTL-CP] `kubectl cp <file-spec-src> <file-spec-dest>`; a pod side is written
            # `[namespace/]pod:path`
            src, dst = pos[1], pos[2]
            if ":" not in src.text:
                ctx.add("reads", src)
            if ":" not in dst.text:
                ctx.add("writes", dst)
            return
    if prog in ("docker", "podman") and pos and pos[0].text == "cp" and len(pos) == 3:
        # [src: DOCKER-CP] `docker cp` copies SRC_PATH to DEST_PATH between a container
        # (`CONTAINER:path`) and the local filesystem; `-` is a tar stream
        src, dst = pos[1], pos[2]
        if ":" not in src.text:
            ctx.add("reads", src)
        if ":" not in dst.text:
            ctx.add("writes", dst)
        return
    if prog == "find":
        i = 0
        while i < len(args):
            t = args[i].text
            if t in FIND_EXEC and not args[i].quoted:
                j = i + 1
                while j < len(args) and args[j].text not in (";", "+"):
                    j += 1
                handed = [a for a in args[i + 1:j] if a.text != "{}"]
                if handed and depth < MAX_DEPTH:
                    _interpret(SimpleCommand(words=handed), ctx, depth + 1)
                i = j
            elif t in FIND_FILE_ACTIONS and i + 1 < len(args):
                ctx.add("writes", args[i + 1])
                i += 1
            elif t == "-delete":
                ctx.skip("find_delete_files_not_named")     # [src: GNU-FIND] -delete removes the files found
            i += 1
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
    if prog in ("cp", "mv", "install", "ln"):
        # [src: POSIX-CP] for cp a source or target operand `-` is a file named `-`
        # [src: POSIX-MV] mv moves the source: it is read and its old name is gone
        # [src: POSIX-LN] ln makes a new name for the source; the source file is not read
        dash = prog == "cp"
        tdir = next((v for o, v in optvals if o in ("-t", "--target-directory")), None)
        srcs = pos if tdir is not None else pos[:-1]
        dst = tdir if tdir is not None else (pos[-1] if len(pos) >= 2 else None)
        if dst is None:
            return
        for w in srcs:
            if prog != "ln":
                ctx.add("reads", w, dash_is_file=dash)
            if prog == "mv":
                ctx.add("deleted", w)
        ctx.add("writes", dst, dash_is_file=dash and tdir is None)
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
        # [src: GNU-TAR] -c / -r / -u write the archive and read the named members; -x / -t read it; -x
        # writes into the directory of -C. Old option style: the first word, without a dash, is a clump of
        # option letters, and the arguments of those letters follow in the same order.
        letters, members = "", list(pos)
        archive = next((v for o, v in optvals if o in ("-f", "--file")), None)
        if pos and not pos[0].quoted and re.match(r"^[A-Za-z]+$", pos[0].text) and \
                not any(f in ("-c", "-x", "-t", "-r", "-u", "--create", "--extract", "--get", "--list", "--append",
                              "--update") for f in flags):
            letters, members = pos[0].text, list(pos[1:])
            for ch in letters:
                if ch in "fbC" and members:           # letters of the options that take an argument
                    w, members = members[0], members[1:]
                    if ch == "f":
                        archive = w
                    elif ch == "C":
                        optvals = optvals + [("-C", w)]
        has = lambda short, *longs: short in letters or ("-" + short) in flags or any(x in flags for x in longs)
        creating = has("c", "--create") or has("r", "--append") or has("u", "--update")
        extracting = has("x", "--extract", "--get")
        if archive is not None and archive.text == "-" and not archive.dynamic:
            # [src: GNU-TAR] `-` as the archive name: standard input or standard output, not a file
            ctx.skip("standard_stream")
        elif archive is not None:
            ctx.add("writes" if creating else "reads", archive)
        if creating:
            for w in members:
                ctx.add("reads", w)
        elif extracting:
            for o, v in optvals:
                if o in ("-C", "--directory"):
                    ctx.add("writes", v)
        return
    if prog in ("uniq", "xxd"):
        # [src: POSIX-UNIQ] `uniq [input_file [output_file]]`; [src: XXD-MAN] `xxd [infile [outfile]]`:
        # the second operand is the output file
        for i, w in enumerate(files[:2]):
            ctx.add("writes" if i else "reads", w)
        return
    if prog in LOOK_PROGS:
        for w in files:
            ctx.add("searched", w)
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
        if sub_cmd == "remote" and len(rest) > 2 and rest[1].text in ("add", "set-url") and len(rest) == len(args):
            # [src: GIT-REMOTE] `git remote add <name> <URL>` / `set-url <name> <newurl>` record the URL
            # under the remote's name; [src: GIT-CONFIG-FILE] it is kept in the repository's config file.
            # Nothing is contacted: the URL is a staged value. (Not read when -C / --git-dir moved the repository.)
            words = [a for a in rest[2:] if not a.text.startswith("-")]
            if len(words) >= 2:
                h = _git_remote_host(ctx.expand(words[1]))
                if h:
                    ctx.eff.staged_writes.append((norm_path(".git/config", ctx.cwd), ".git/config", "add", (h,)))
        into = ctx.eff.sends if sub_cmd == "push" else ctx.eff.fetches
        for a in rest[1:]:
            m = _SCP_SPEC.match(a.text)
            if m and not a.dynamic and sub_cmd not in ("remote", "config") and _HOST_OK.match(m.group(1)):
                into.add(m.group(1).lower())
        if sub_cmd in GIT_REPOSITORY_FIRST:
            # [src: GIT-URLS-FORMS] every form the manual lists names the remote: `ssh://[<user>@]<host>...`,
            # `git://<host>...`, `http[s]://`, `ftp[s]://`, and the scp-like `[<user>@]<host>:/<path-to-git-repo>`,
            # where the user is optional and which "is only recognized if there are no slashes before the first
            # colon". The scp-like form is read for the <repository> operand only (the first operand: a later
            # operand of push / fetch / pull is a refspec `src:dst`, which has the same shape); a `scheme://`
            # form is read wherever it stands. [src: GIT-PUSH-REPOSITORY] push contacts <repository> to send.
            operands, skip_next = [], False
            for a in rest[1:]:
                if skip_next:
                    skip_next = False
                    continue
                if a.text.startswith("-") and not a.dynamic:
                    skip_next = a.text in GIT_REMOTE_VALUE_OPTS
                    continue
                operands.append(a)
            for k, a in enumerate(operands):
                e = ctx.expand(a)
                if e.dynamic:
                    if k == 0:
                        ctx.skip("dynamic")          # the remote is not written out: recorded, not silent
                    continue
                if "://" in e.text and not _WHOLE_URL.fullmatch(e.text.strip()):
                    h = _git_remote_host(e)
                elif k == 0 and "://" not in e.text and "/" not in e.text.split(":", 1)[0] and \
                        not _WIN_ABS.match(e.text):
                    h = _git_remote_host(e)
                else:
                    h = None
                if h:
                    into.add(h)
        if sub_cmd not in ("remote", "config", "commit", "tag", "notes"):
            for u in _whole_urls(rest[1:], ctx):
                into.add(host_of(u))
        return
    if prog == "npm" and len(pos) >= 3 and pos[0].text == "config" and pos[1].text == "set":
        # [src: NPM-CONFIG] `npm config set key=value [key=value...]` (also `key value`) changes the user
        # configuration file, [src: NPMRC] `~/.npmrc`, unless a location is given. A URL value is staged.
        if not any(f.startswith(("--location", "--global", "-g", "--userconfig", "--globalconfig")) for f in flags
                   + [o for o, _ in optvals]):
            words = pos[2:]
            pairs = [w.text.split("=", 1)[1] for w in words if "=" in w.text and not w.dynamic]
            if len(words) == 2 and "=" not in words[0].text and not words[1].dynamic:
                pairs = [words[1].text]
            hosts = tuple(sorted({h for h in (whole_value_host(v) for v in pairs) if h}))
            if hosts:
                ctx.eff.staged_writes.append((norm_path("~/.npmrc", ctx.cwd), "~/.npmrc", "add", hosts))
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
