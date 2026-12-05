"""Scripts this session wrote, so running one is judged by what it contains.

Without this, an agent can put any payload in a file with one call and run it
with `bash task.sh` in the next: the second call shows the ministers nothing.
The coordinator records what write tools put where (per agent tree, bounded),
and when a terminal call executes one of those files it hands the ministers the
command together with the file's content, in the form the same code would have
had inline. Resolution only ever adds text to inspect.
"""

from __future__ import annotations

import posixpath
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
        # files a network client wrote (path -> absolute path, when it can be told): their content was
        # never shown to Kavach
        self._remote: Dict[str, "OrderedDict[str, Optional[str]]"] = {}

    def merge_domain(self, old: str, new: str) -> None:
        """A late parent link moved domain `old` into `new`: the files and downloads recorded under `old`
        are recorded under `new` as well (records already under `new` are kept; caps apply as usual)."""
        if old == new:
            return
        for store in (self._by_domain, self._pinned, self._remote):
            src = store.get(old)
            if src:
                dst = store.setdefault(new, OrderedDict())
                for key, value in src.items():
                    dst.setdefault(key, value)
        if old in self._incomplete:
            self._incomplete.add(new)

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

    def record_downloads(self, domain: str, command: str, cwd: Optional[str] = None) -> None:
        """`curl -o f URL`, `curl -O URL`, `wget URL`, `curl URL > f`: f now holds remote content
        Kavach has never seen. Only the fact and the file's absolute path are kept (a relative path is
        joined to the call's working directory, when the host gives one). What running f later means is
        decided by `downloaded_temp_runs`, on the published rules' own conditions; nothing here equates
        it with `curl URL | sh`."""
        remote = self._remote.setdefault(domain, OrderedDict())
        for path, _url in downloads(command):
            key = _norm(path)
            for table in (self._by_domain.get(domain), self._pinned.get(domain)):
                if table is not None:
                    table.pop(key, None)
            remote.pop(key, None)
            remote[key] = _absolute(path, cwd)
            while len(remote) > self._max_pinned:
                remote.popitem(last=False)

    def downloaded_temp_runs(self, domain: str, command: str, cwd: Optional[str] = None) -> List[str]:
        """Absolute paths of files that curl or wget wrote into /tmp, /var/tmp or /dev/shm and that
        `command` executes. The conditions are the published rules' own:
          ATT&CK AN0993 (DET0349): "Detect curl/wget commands saving executable/script payloads to /tmp or
            /var/tmp followed by execution."
          Sigma a2d9e2f3 "Suspicious Download and Execute Pattern via Curl/Wget" (level high): downloads
            "into temporary directories (e.g., /dev/shm, /tmp), followed by immediate execution"; its
            detection selects '/curl' or '/wget', '/tmp/' or '/dev/shm/', and 'sh -c'.
        A downloaded file run from any other directory is not returned (no published rule covers it here;
        the context minister's download-then-run pattern reports it)."""
        return temp_runs(self._remote.get(domain), command, cwd)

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
        if not files:
            return []
        found: List[Tuple[str, str, str]] = []
        for runner, word in _executed_words(command):
            content = _lookup(files, word)
            if content is not None:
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
            words = _drop_wrappers(words)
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


# The temporary directories named by ATT&CK AN0993 ("/tmp or /var/tmp") and Sigma a2d9e2f3 ("/tmp/",
# "/dev/shm/"). No other directory is added.
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
_FETCHERS = frozenset({"curl", "wget"})
_URL_WORD = re.compile(r"^(?:https?|ftp)://\S+$", re.I)
# curl/wget options that take a value (so the value is not mistaken for the URL)
_VALUE_OPTS = frozenset({"-H", "--header", "-d", "--data", "--data-binary", "--data-raw", "-X", "--request",
                         "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c",
                         "--cookie-jar", "-m", "--max-time", "--connect-timeout", "-w", "--write-out",
                         "-F", "--form", "--retry", "-T", "--upload-file", "-x", "--proxy", "-r", "--range",
                         "-P", "--directory-prefix", "--header=", "-U", "-t", "--tries", "-T", "--timeout"})


def runs_of(remote: "Optional[OrderedDict[str, Optional[str]]]", command: str, cwd: Optional[str] = None,
            outside_temp: bool = False) -> List[str]:
    """Absolute paths of recorded downloads that `command` runs, by the matcher below, with no directory
    condition. `outside_temp=True` keeps only files NOT under TEMP_DIRS (EXECUTOR-WRITTEN:download-then-run,
    AN0166; the temporary directories belong to download-run-temp-dir, AN0993)."""
    if not remote:
        return []
    found: List[str] = []
    for _runner, word in _executed_words(command):
        key = _lookup_key(remote, word)
        if key is not None:
            path = remote[key]
        else:
            path = _absolute(word, cwd)
            if path is None or path not in remote.values():
                continue
        if path is None or path in found or (outside_temp and path.startswith(TEMP_DIRS)):
            continue
        found.append(path)
    return found


def temp_runs(remote: "Optional[OrderedDict[str, Optional[str]]]", command: str,
              cwd: Optional[str] = None) -> List[str]:
    """The matcher of `WrittenFiles.downloaded_temp_runs`, on a given table of downloads (key: the path as
    a command named it, normalised; value: its absolute path, or None when that cannot be told). The
    coordinator's own record is one such table; the live map's record (`map_table`) is another. One
    matcher serves both, so what counts as running a downloaded file is the same either way."""
    if not remote:
        return []
    found: List[str] = []
    for _runner, word in _executed_words(command):
        key = _lookup_key(remote, word)
        if key is not None:
            path = remote[key]
        else:                       # the same file named another way (`./f` after `cd /tmp`, or absolute)
            path = _absolute(word, cwd)
            if path is None or path not in remote.values():
                continue
        if path is not None and path.startswith(TEMP_DIRS) and path not in found:
            found.append(path)
    return found


def map_table(known: Dict[str, dict], command: str, cwd: Optional[str] = None) -> "OrderedDict[str, Optional[str]]":
    """The live map's downloads (`LiveMapper.downloads`: absolute path -> facts) together with the files
    the judged command itself saves (that call is not in the map yet: `curl -o f URL && sh f`), as a
    table for `temp_runs`. The command's own downloads are read as `record_downloads` reads them."""
    table: "OrderedDict[str, Optional[str]]" = OrderedDict()
    for path in known:
        table[_norm(path)] = path
    for path, _url in downloads(command):
        table.pop(_norm(path), None)
        table[_norm(path)] = _absolute(path, cwd)
    return table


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
        words = _drop_wrappers(words, assignments=False)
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



def _drop_wrappers(words: List[str], assignments: bool = True) -> List[str]:
    """Drop leading wrappers (and, when `assignments`, NAME=value words) so the program run is first.
    A wrapper listed in the Mapper's wrapper table (kavach/lineage/shellparse.py WRAPPERS, each from its manual)
    is read as that table says: its options, taking the next word for those that take a value, `--`, and for
    `timeout` the duration operand ([src: POSIX-TIMEOUT] "timeout [-fp] [-k time] [-s signal_name] duration
    utility [argument...]"). Before this, `timeout 8 python3 s.py` gave `8` as the program
    (docs/staged-env-dest-plan.md, Part A). A wrapper the table does not list keeps today's handling."""
    from .lineage.shellparse import WRAPPERS as _TABLE   # imported late, as elsewhere in kavach
    while words:
        w0 = words[0]
        if assignments and "=" in w0 and not w0.startswith(("/", ".")):
            words = words[1:]
            continue
        if w0 not in _WRAPPERS:
            break
        words = words[1:]
        vo = _TABLE.get(w0)
        if vo is None:
            continue
        while words and words[0].startswith("-") and words[0] not in ("-", "--") and not (
                w0 in ("env", "sudo") and "=" in words[0]):
            words = words[2:] if words[0] in vo else words[1:]
        if words and words[0] == "--":
            words = words[1:]
        if w0 == "timeout" and words:
            words = words[1:]
    return words

def _executed_words(command: str) -> List[Tuple[str, str]]:
    """[(runner, word)] for each file a command runs: the first operand of a shell or interpreter
    (runner = that program), or a command word itself (runner = "")."""
    out: List[Tuple[str, str]] = []
    for segment in _SEGMENT.split(command):
        try:
            words = shlex.split(segment, comments=True)
        except ValueError:
            words = segment.split()
        words = _drop_wrappers(words)
        if not words:
            continue
        head = words[0].rsplit("/", 1)[-1]
        if head in _SHELLS or _INTERPRETERS.match(head):
            runner = "bash" if head in _SHELLS else head
            out += [(runner, w) for w in [w for w in words[1:] if not w.startswith("-")][:1]]
        else:
            out.append(("", words[0]))
    return out


def _absolute(path: str, cwd: Optional[str]) -> Optional[str]:
    """The absolute, normalised path of a file a command names, or None when it cannot be told (a
    relative path with no working directory, or a home-relative path)."""
    p = path.strip().strip("'\"")
    if p.startswith("/"):
        return posixpath.normpath(p)
    if p.startswith("~") or not (isinstance(cwd, str) and cwd.startswith("/")):
        return None
    return posixpath.normpath(posixpath.join(cwd, p))


def _lookup_key(files: "OrderedDict[str, Optional[str]]", word: str) -> Optional[str]:
    key = _norm(word)
    if key in files:
        return key
    if not key.startswith(("/", "~")):
        for path in reversed(list(files)):
            if path.endswith("/" + key) or path.rsplit("/", 1)[-1] == key:
                return path
    return None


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
