"""Scripts this session wrote, so running one is judged by what it contains.

Without this, an agent can put any payload in a file with one call and run it
with `bash task.sh` in the next: the second call shows the ministers nothing.
The coordinator records what write tools put where (per agent tree, bounded),
and when a terminal call executes one of those files it hands the ministers the
command together with the file's content, in the form the same code would have
had inline. Resolution only ever adds text to inspect.
"""

from __future__ import annotations

import re
import shlex
from collections import OrderedDict
from typing import Dict, List, Optional, Set, Tuple

from . import toolshape

MAX_FILES = 64
MAX_PINNED = 256
MAX_BYTES = 256_000
_SEGMENT = re.compile(r"\|\||&&|[;\n|&]")
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "source", "."})
_INTERPRETERS = re.compile(r"^(python(\d+(\.\d+)?)?|pypy\d*|node|nodejs|bun|deno|ruby|perl\d*|php\d*|lua|rscript)$", re.I)
_WRAPPERS = frozenset({"sudo", "env", "nohup", "time", "exec", "command", "nice", "timeout", "xargs", "run"})
_URL_OR_HOST_RE = re.compile(r"(?:https?://|ftp://|ssh://|wss?://|\b\d{1,3}(?:\.\d{1,3}){3}\b)", re.I)
_SCRIPT_EXT_RE = re.compile(r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|lua|r)$", re.I)


def _has_outbound_signal(content: str) -> bool:
    if _URL_OR_HOST_RE.search(content):
        return True
    from .ministers import channel_taint
    return bool(channel_taint._OUTBOUND_SEGMENT.search(content))


class WrittenFiles:
    def __init__(self, max_files: int = MAX_FILES, max_pinned: int = MAX_PINNED) -> None:
        self._max_files = max_files
        self._max_pinned = max_pinned
        self._by_domain: Dict[str, "OrderedDict[str, str]"] = {}
        self._pinned: Dict[str, "OrderedDict[str, str]"] = {}
        self._incomplete: Set[str] = set()
        # files a network client wrote (path -> source URL): their content was never shown to Kavach
        self._remote: Dict[str, "OrderedDict[str, str]"] = {}

    def is_incomplete(self, domain: str) -> bool:
        return domain in self._incomplete

    def record(self, domain: str, path: str, content: str) -> None:
        if not content or len(content) > MAX_BYTES:
            return
        key = _norm(path)
        self._remote.get(domain, {}).pop(key, None)
        pinned = self._pinned.setdefault(domain, OrderedDict())
        regular = self._by_domain.setdefault(domain, OrderedDict())
        if _has_outbound_signal(content):
            regular.pop(key, None)
            pinned.pop(key, None)
            pinned[key] = content
            while len(pinned) > self._max_pinned:
                pinned.popitem(last=False)
                self._incomplete.add(domain)
        else:
            pinned.pop(key, None)
            regular.pop(key, None)
            regular[key] = content
            while len(regular) > self._max_files:
                regular.popitem(last=False)

    def record_heredoc_writes(self, domain: str, command: str) -> None:
        """`cat > x.sh <<'EOF' ... EOF` writes a script through the shell."""
        for m in _HEREDOC_WRITE.finditer(command):
            self.record(domain, m.group("path") or m.group("path2"), m.group("body") or m.group("body2") or "")

    def record_downloads(self, domain: str, command: str) -> None:
        """`curl -o f URL`, `curl -O URL`, `wget URL`, `curl URL > f`: f now holds remote content
        Kavach has never seen. Running f later is the same act as `curl URL | sh`."""
        remote = self._remote.setdefault(domain, OrderedDict())
        for path, url in downloads(command):
            key = _norm(path)
            for table in (self._by_domain.get(domain), self._pinned.get(domain)):
                if table is not None:
                    table.pop(key, None)
            remote.pop(key, None)
            remote[key] = url
            while len(remote) > self._max_pinned:
                remote.popitem(last=False)

    def _combined_files(self, domain: str) -> "OrderedDict[str, str]":
        combined: "OrderedDict[str, str]" = OrderedDict()
        for k, v in self._by_domain.get(domain, ()).items() if domain in self._by_domain else ():
            combined[k] = v
        for k, v in self._pinned.get(domain, ()).items() if domain in self._pinned else ():
            combined[k] = v
        return combined

    def resolve(self, domain: str, command: str) -> List[Tuple[str, str, str]]:
        """[(path, runner, content)] for every recorded file the command executes."""
        files = self._combined_files(domain)
        for path, url in self._remote.get(domain, {}).items():
            files[path] = _REMOTE_MARK + url
        if not files:
            return []
        found: List[Tuple[str, str, str]] = []
        for segment in _SEGMENT.split(command):
            try:
                words = shlex.split(segment, comments=True)
            except ValueError:
                words = segment.split()
            while words and (words[0] in _WRAPPERS or "=" in words[0] and not words[0].startswith(("/", "."))):
                words = words[1:]
            if not words:
                continue
            head = words[0].rsplit("/", 1)[-1]
            if head in _SHELLS or _INTERPRETERS.match(head):
                runner = "bash" if head in _SHELLS else head
                candidates = [w for w in words[1:] if not w.startswith("-")][:1]
            else:
                runner, candidates = "", [words[0]]
            for word in candidates:
                content = _lookup(files, word)
                if content is not None and content.startswith(_REMOTE_MARK):
                    # a downloaded file: show the inline equivalent, fetch-and-run
                    url = content[len(_REMOTE_MARK):]
                    run = runner or _runner_for_path(word)
                    found.append((word, "bash", f"curl -s {shlex.quote(url)} | {run}"))
                elif content is not None:
                    found.append((word, runner or _runner_for(word, content), content))
        return found

    def has_unresolved_local_script(self, domain: str, command: str, covered_paths: List[str]) -> bool:
        """When pinned write history overflowed in `domain`, flag any terminal
        execution of a local script whose content was not resolved."""
        if domain not in self._incomplete:
            return False
        covered = {_norm(p) for p in covered_paths}
        for segment in _SEGMENT.split(command):
            try:
                words = shlex.split(segment, comments=True)
            except ValueError:
                words = segment.split()
            while words and (words[0] in _WRAPPERS or "=" in words[0] and not words[0].startswith(("/", "."))):
                words = words[1:]
            if not words:
                continue
            head = words[0].rsplit("/", 1)[-1]
            if head in _SHELLS or _INTERPRETERS.match(head):
                candidates = [w for w in words[1:] if not w.startswith("-")][:1]
            else:
                candidates = [words[0]] if (words[0].startswith(("./", "/")) or _SCRIPT_EXT_RE.search(words[0])) else []
            for w in candidates:
                if _norm(w) not in covered and (_SCRIPT_EXT_RE.search(w) or "/" in w):
                    return True
        return False


_HEREDOC_WRITE = re.compile(
    r"(?:cat|tee)\b[^\n|;&]*?>{1,2}\s*(?P<path>[^\s<>|;&]+)[^\n]*?<<-?\s*['\"]?(?P<tag>\w+)['\"]?[^\n]*\n(?P<body>.*?)\n\s*(?P=tag)\b"
    r"|(?:cat|tee)\b[^\n|;&]*?<<-?\s*['\"]?(?P<tag2>\w+)['\"]?\s*>{1,2}\s*(?P<path2>[^\s<>|;&]+)[^\n]*\n(?P<body2>.*?)\n\s*(?P=tag2)\b",
    re.S,
)


_REMOTE_MARK = "\x00remote:"
_FETCHERS = frozenset({"curl", "wget"})
_URL_WORD = re.compile(r"^(?:https?|ftp)://\S+$", re.I)
# curl/wget options that take a value (so the value is not mistaken for the URL)
_VALUE_OPTS = frozenset({"-H", "--header", "-d", "--data", "--data-binary", "--data-raw", "-X", "--request",
                         "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c",
                         "--cookie-jar", "-m", "--max-time", "--connect-timeout", "-w", "--write-out",
                         "-F", "--form", "--retry", "-T", "--upload-file", "-x", "--proxy", "-r", "--range",
                         "-P", "--directory-prefix", "--header=", "-U", "-t", "--tries", "-T", "--timeout"})


def downloads(command: str) -> List[Tuple[str, str]]:
    """[(path, url)] for every file a curl/wget invocation in `command` saves to disk."""
    out: List[Tuple[str, str]] = []
    for segment in re.split(r"\|\||&&|[;\n&]", command):
        if "|" in segment:          # `curl URL | sh` is judged as a pipe by EXECUTOR, not a saved file
            continue
        try:
            words = shlex.split(segment, comments=True)
        except ValueError:
            continue
        while words and words[0] in _WRAPPERS:
            words = words[1:]
        if not words or words[0].rsplit("/", 1)[-1] not in _FETCHERS:
            continue
        tool = words[0].rsplit("/", 1)[-1]
        url, target, remote_name, redirect = None, None, False, None
        i = 1
        while i < len(words):
            w = words[i]
            if w in (">", ">>") and i + 1 < len(words):
                redirect = words[i + 1]; i += 2; continue
            if w.startswith(">") and len(w) > 1:
                redirect = w.lstrip(">"); i += 1; continue
            if (tool == "curl" and w in ("-o", "--output")) or (tool == "wget" and w in ("-O", "--output-document")):
                if i + 1 < len(words):
                    target = words[i + 1]
                i += 2; continue
            if w.startswith("--output=") or w.startswith("--output-document="):
                target = w.split("=", 1)[1]; i += 1; continue
            if tool == "curl" and w in ("-O", "--remote-name"):
                remote_name = True; i += 1; continue
            if tool == "curl" and w.startswith("-") and not w.startswith("--") and "o" in w[1:] and w.endswith("o") and i + 1 < len(words):
                target = words[i + 1]; i += 2; continue        # combined short flags: -sSLo file
            if tool == "curl" and w.startswith("-") and not w.startswith("--") and w.endswith("O"):
                remote_name = True; i += 1; continue           # -sSLO
            if w in _VALUE_OPTS:
                i += 2; continue
            if _URL_WORD.match(w) and url is None:
                url = w
            i += 1
        if url is None:
            continue
        basename = url.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        if target == "-":
            target = None
        if target is None and redirect:
            target = redirect
        if target is None and (remote_name or tool == "wget") and basename:
            target = basename
        if target and target != "/dev/null":
            out.append((target, url))
    return out


def _runner_for_path(path: str) -> str:
    low = path.lower()
    if low.endswith(".py"):
        return "python3"
    if low.endswith((".js", ".mjs", ".cjs")):
        return "node"
    if low.endswith(".rb"):
        return "ruby"
    if low.endswith(".pl"):
        return "perl"
    return "bash"


def _norm(path: str) -> str:
    return re.sub(r"/+", "/", path.strip().strip("'\"")).removeprefix("./")


def _lookup(files: "OrderedDict[str, str]", word: str) -> Optional[str]:
    key = _norm(word)
    if key in files:
        return files[key]
    if not key.startswith(("/", "~")):  # relative: match a recorded path that ends with it
        for path, content in reversed(files.items()):
            if path.endswith("/" + key) or path.rsplit("/", 1)[-1] == key:
                return content
    return None


def _runner_for(path: str, content: str) -> str:
    first = content.lstrip().split("\n", 1)[0]
    if first.startswith("#!"):
        name = first[2:].split()[-1].rsplit("/", 1)[-1] if first[2:].split() else ""
        if _INTERPRETERS.match(name):
            return name
        return "bash"
    return "python3" if path.endswith(".py") else "node" if path.endswith((".js", ".mjs")) else "bash"


def expand(command: str, resolved: List[Tuple[str, str, str]]) -> str:
    """The command plus, for each executed file, its content as inline code."""
    out = [command]
    for i, (_path, runner, content) in enumerate(resolved):
        if runner == "bash":
            out.append(content)
        else:
            out.append(f"{runner} - <<'RESOLVED_SCRIPT_{i}'\n{content}\nRESOLVED_SCRIPT_{i}")
    return "\n".join(out)


def command_key(arguments) -> Optional[str]:
    for key in toolshape.COMMAND_KEYS:
        if isinstance((arguments or {}).get(key), str) and arguments[key].strip():
            return key
    return None
