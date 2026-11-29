"""The shell's own reading of a command's words, for rule matching.

EXECUTOR's and VAULT's rules match command text. The shell does not run the text as written. It
first removes quotes, resolves backslash escapes and expands globs, so `c'u'r"l"`, `c\\url` and
`cat ~/.a?s/cred*` run `curl` and read `~/.aws/credentials` while matching no rule. CARE (§III-C)
normalises escapes and quoting for the same reason, and AgentTrust lists adjacent-quote
concatenation (N9) as a known evasion.

`canonical_view` returns the command as the shell would see those words. The original text is
always checked first and the view is only an extra check, so it can add a BLOCK and never remove
one (the same contract as `deobfuscate.py` and `fs_rules.resolve_shell_variables`).

What the view changes, and what it leaves alone:

* Unicode: NFKC compatibility folding, and removal of invisible format characters (category Cf:
  zero-width space and joiner, bidi controls, BOM). Hidden characters split a word for a regex but
  not for a reader.
* Quotes: a quoted piece is unwrapped only when its contents are a plain word piece (no spaces, no
  shell operators, no `$`, backticks, backslashes or glob characters, which are literal inside quotes). So `c'u'r"l"` becomes `curl`, but
  `echo "a | b"` keeps its quotes, because unwrapping it would change the command's structure.
  `$'...'` (ANSI-C) strings are left alone; deobfuscation handles them.
* Backslashes outside quotes: `\\x` becomes `x` when x is a word character or one of `-_./~`.
  An escaped operator such as `\\|` stays as it is, because it is literal text, not a pipe.
  Backslash-newline (a line continuation) is removed, as the shell does.
* Globs: a word with `?`, `*` or `[...]` is replaced by the first well-known credential location
  it would match, following bash's default rules: a wildcard never matches a leading dot, and
  every wildcarded path segment must keep at least two literal characters. So
  `~/.a?s/cred*` → `~/.aws/credentials`, while `rm build/*`, `ls *.py` and `ls ~/.*` are left alone.

If a quote is never closed the command is returned unchanged.
"""

from __future__ import annotations

import re
import unicodedata
from typing import List, Optional

__all__ = ["canonical_view", "CREDENTIAL_LOCATIONS"]

MAX_LEN = 200_000

# Well-known credential and key locations, the same set VAULT's path rules describe
# (gitleaks / MITRE ATT&CK T1552.001 and T1552.004). Used only to resolve glob words.
CREDENTIAL_LOCATIONS = (
    "~/.aws/credentials", "~/.aws/config",
    "~/.ssh/id_rsa", "~/.ssh/id_dsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ed25519",
    "~/.netrc", "~/.git-credentials", "~/.kube/config", "~/.docker/config.json",
    "~/.config/gcloud/application_default_credentials.json",
    "~/.gnupg/secring.gpg",
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers",
    ".env",
)

_SAFE_PIECE = re.compile(r"[^\s|;&<>()$`\\'\"?*\[]*")
_ESCAPABLE = re.compile(r"[\w\-./~]")
_HOME_PREFIX = re.compile(r"^(?:\$HOME|\$\{HOME\}|/home/[^/]+|/Users/[^/]+|/root)(?=/)")
_GLOB_CHARS = re.compile(r"[?*\[]")
# a whole unquoted word: bounded by start/end, whitespace or an operator (never by a quote)
_WORD = re.compile(r"(?:^|(?<=[\s|;&<>()]))[^\s|;&<>()`'\"]+(?=$|[\s|;&<>()])")


def _strip_invisible(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _unquote(text: str) -> Optional[str]:
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                out.append(ch)
                i += 1
                continue
            nxt = text[i + 1]
            if nxt == "\n":
                i += 2
            elif _ESCAPABLE.fullmatch(nxt):
                out.append(nxt)
                i += 2
            else:
                out.append(text[i:i + 2])
                i += 2
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            end = text.find("'", i + 2)
            while end != -1 and text[end - 1] == "\\":
                end = text.find("'", end + 1)
            if end == -1:
                return None
            out.append(text[i:end + 1])
            i = end + 1
            continue
        if ch == "'":
            end = text.find("'", i + 1)
            if end == -1:
                return None
            body = text[i + 1:end]
            out.append(body if _SAFE_PIECE.fullmatch(body) else text[i:end + 1])
            i = end + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return None
            body = text[i + 1:j]
            out.append(body if _SAFE_PIECE.fullmatch(body) else text[i:j + 1])
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _segment_match(pattern: str, name: str) -> bool:
    # bash default (dotglob off): a wildcard never matches a leading dot
    if name.startswith(".") and not pattern.startswith("."):
        return False
    rx = ""
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            rx += "[^/]*"
        elif c == "?":
            rx += "[^/]"
        elif c == "[":
            end = pattern.find("]", i + 2)
            if end == -1:
                rx += re.escape(c)
            else:
                body = pattern[i + 1:end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                rx += "[" + body.replace("\\", "\\\\").replace("[", "\\[") + "]"
                i = end
        else:
            rx += re.escape(c)
        i += 1
    try:
        return re.fullmatch(rx, name) is not None
    except re.error:
        return False


def _literal_count(segment: str) -> int:
    return len(re.sub(r"\[[^\]]*\]|[?*]", "", segment).replace(".", ""))


def _resolve_glob(word: str) -> Optional[str]:
    if not _GLOB_CHARS.search(word):
        return None
    norm = _HOME_PREFIX.sub("~", word)
    segs = norm.split("/")
    for seg in segs:
        if _GLOB_CHARS.search(seg) and _literal_count(seg) < 2:
            return None
    for loc in CREDENTIAL_LOCATIONS:
        lsegs = loc.split("/")
        if len(lsegs) == len(segs) and all(_segment_match(p, s) for p, s in zip(segs, lsegs)):
            return loc
        # relative glob for a relative location matched by basename only (`cat .e?v`)
        if "/" not in loc and segs[0] not in ("~", "") and _segment_match(segs[-1], loc) \
                and not any(_GLOB_CHARS.search(s) for s in segs[:-1]):
            return "/".join(segs[:-1] + [loc])
    return None


def _expand_globs(text: str) -> str:
    def sub(m: re.Match) -> str:
        return _resolve_glob(m.group(0)) or m.group(0)
    return _WORD.sub(sub, text)


def canonical_view(command: str) -> str:
    """The command with quoting, escapes, invisible characters and credential globs resolved.
    Returns the input unchanged when nothing applies or the text cannot be read safely."""
    if not isinstance(command, str) or not command or len(command) > MAX_LEN:
        return command
    text = _strip_invisible(command)
    unquoted = _unquote(text)
    if unquoted is None:
        return text
    return _expand_globs(unquoted)
