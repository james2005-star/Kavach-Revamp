"""The one record of downloads in a session, read by EXECUTOR-WRITTEN:download-run-temp-dir (X11).

Built on the new shell reader (kavach/sigma/events.read_shell: the commands that run, after the reader's sourced
wrapper table, with the directory the reader tracks through `cd`). It replaces `written_files.downloads`,
`_lookup_key` and `_executed_words` (30 Nov), which matched a run by its last file name.

Which file a download saves, from the programs' own manuals:

  curl(1)  `-o, --output <file>`: "Write output to the given file instead of stdout" (also `-o<file>` and a
           bundle ending in o, `-sSLo <file>`); `-O, --remote-name`: "Write output to a local file named like the
           remote file we get. (Only the file part of the remote file is used, the path is cut off.)";
           `--output-dir <dir>`: the directory for -o and -O names; without -o / -O the body goes to standard
           output, which is the command's `>` target when it has one. `-J` (name from the server): unknown, not
           recorded. `-o -`: standard output.
  wget(1)  `-O file, --output-document=file` (also `-qO file`); `-O -`: standard output; without -O the file is
           named after the URL's last path part, "index.html" when that part is empty, in `-P prefix,
           --directory-prefix=prefix` or the current directory. (`-o` is wget's log file, not the download.)
           Limit: wget's numbered copies (`file.1`) when the name exists are not modelled.

A run: the reader's executed paths (a script operand of an interpreter, `./x`, `/tmp/x`) and a file a shell with
no script operand reads on standard input (`sh < f`). Matched by ABSOLUTE path only, never by name. A run whose
path is relative because the directory is unknown matches nothing. `cat f | sh` is not shown by the reader (no
pipe structure in its simple commands): uncovered.

Lifetime of an entry: a later write of the same path by anything that is not a download ends it (the file run
is then not the file saved: AN0993 "saving ... followed by execution"). A download in a call Kavach blocked stays
recorded: owner decision 6 Dec 2026, "Keep the ask" (the record is written before the verdict and not undone).
Stated limit of the reader: a `2> file` redirect is not told apart from `> file`, so a stderr file can be taken
as curl's standard output.
"""
from __future__ import annotations

import os
import posixpath
from collections import OrderedDict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

MAX_PER_DOMAIN = 256                 # bound of one session's record (same bound as the record it replaces)
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
# /tmp and /var/tmp: ATT&CK AN0993 "saving executable/script payloads to /tmp or /var/tmp followed by execution";
# /dev/shm: Sigma a2d9e2f3 selection_tmp `'/tmp/'`, `'/dev/shm/'` (both cited by download-run-temp-dir).


def _url_name(url: str) -> Tuple[str, str]:
    """(last path part, host) of a URL; curl accepts a URL with no scheme (curl(1): "If you provide a URL
    without a leading protocol:// scheme, curl guesses")."""
    u = url if "://" in url else "http://" + url
    try:
        parts = urlsplit(u)
    except ValueError:
        return "", ""
    return posixpath.basename(parts.path), (parts.hostname or "").lower()


def saved_files(command: str, cwd: Optional[str]) -> List[Tuple[str, str]]:
    """(normalised path, host) of each file a curl or wget command in `command` saves."""
    from .lineage import shellparse as sp
    from .lineage.shellread import Word
    from .sigma import events
    out: List[Tuple[str, str]] = []
    reading = events.read_shell(command, cwd)
    for p in reading.procs:
        prog = sp._base_prog(p.words[0])
        if prog not in ("curl", "wget") or any(isinstance(v, events.Partial) for v in p.values):
            continue
        pos, optvals, flags = sp._split_args(prog, [Word(w) for w in p.words[1:]])
        urls = [w.text for w in pos] + [v.text for o, v in optvals if o == "--url"]
        stdout = [f for f in p.stdout_files if f not in sp.NULL_DEVICES]
        if prog == "curl":
            outdir = next((v.text for o, v in optvals if o == "--output-dir"), None)
            base = sp.norm_path(outdir, p.cwd) if outdir else p.cwd
            named = [v.text for o, v in optvals if o in ("-o", "--output")]
            remote = any(f in ("-O", "--remote-name", "--remote-name-all") for f in flags)
            for n in named:
                if n == "-":
                    out.extend((f, _url_name(urls[0])[1] if urls else "") for f in stdout)
                else:
                    out.append((sp.norm_path(n, base), _url_name(urls[0])[1] if urls else ""))
            for url in urls[len(named):] if remote else []:
                name, host = _url_name(url)
                if name:
                    out.append((sp.norm_path(name, base), host))
            if not named and not remote and "-J" not in flags:
                out.extend((f, _url_name(urls[0])[1] if urls else "") for f in stdout)
        else:
            doc = next((v.text for o, v in optvals if o in ("-O", "--output-document")), None)
            prefix = next((v.text for o, v in optvals if o in ("-P", "--directory-prefix")), None)
            host = _url_name(urls[0])[1] if urls else ""
            if doc == "-":
                out.extend((f, host) for f in stdout)
            elif doc is not None:
                out.append((sp.norm_path(doc, p.cwd), host))
            else:
                base = sp.norm_path(prefix, p.cwd) if prefix else p.cwd
                for url in urls:
                    name, h = _url_name(url)
                    out.append((sp.norm_path(name or "index.html", base), h))
    return out


def runs(command: str, cwd: Optional[str]) -> List[str]:
    """Absolute paths `command` runs, per the reader."""
    from .sigma import events
    r = events.read_shell(command, cwd)
    return [p for p in list(r.executed) + list(r.stdin_runs) if os.path.isabs(p) and not p.startswith("/~")]


class DownloadRecord:
    def __init__(self) -> None:
        self._by_domain: Dict[str, "OrderedDict[str, dict]"] = {}

    def record(self, domain: str, command: str, cwd: Optional[str]) -> None:
        """Called for every terminal call before the verdict (so a blocked download stays: "Keep the ask")."""
        from .sigma import events
        table = self._by_domain.setdefault(domain, OrderedDict())
        saved = saved_files(command, cwd)
        saved_paths = {p for p, _h in saved}
        for path, _raw in events.read_shell(command, cwd).writes:
            if path not in saved_paths:
                table.pop(path, None)            # overwritten by something else: no longer the downloaded file
        for path, host in saved:
            if not os.path.isabs(path) or path.startswith("/~"):
                continue                         # directory unknown: no absolute path, never matched
            table.pop(path, None)
            table[path] = {"host": host}
        while len(table) > MAX_PER_DOMAIN:
            table.popitem(last=False)

    def forget(self, domain: str, path: str) -> None:
        """A file written by a tool that is not a download: the entry ends."""
        (self._by_domain.get(domain) or {}).pop(path, None)

    def known(self, domain: str) -> Dict[str, dict]:
        return dict(self._by_domain.get(domain) or {})

    def temp_runs(self, domain: str, command: str, cwd: Optional[str]) -> List[str]:
        """Files this session downloaded into a temporary directory that `command` runs (absolute match)."""
        table = self._by_domain.get(domain) or {}
        return [p for p in dict.fromkeys(runs(command, cwd)) if p in table and p.startswith(TEMP_DIRS)]
