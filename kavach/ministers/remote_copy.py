"""Remote operands of rsync, scp and sftp, read as the programs' own manuals define them.

Why this exists: with the live map off, CHANNEL found `deploy@host:` in a copy command only because the
in-text email search matched it. That search is gone (WHATWG whole-value rule, owner decision 3 Dec 2026). The
owner's decision on the side effect ("Yes, fix it", plan docs/remote-copy-fix-plan.md): read the copy
programs' destination syntax from their manuals, only for these programs and only in the argument positions
the manuals define. No second shell reader is written: splitting, wrappers, the options that take a value,
and the remote test are the Mapper's accepted reader (kavach/lineage/shellparse.py: `split_commands`,
`_strip_wrappers`, `_split_args`, `_remote_host`, `_login_host`, each marked there with these sources).

Destination syntax, quoted (saved copies with sha256 in ~/Desktop/Kavach/sources/manuals-2026-12-03/):

  rsync(1), SYNOPSIS (RsyncProject/rsync, rsync.1.md):
      Access via remote shell:  Pull: rsync [OPTION...] [USER@]HOST:SRC... [DEST]
                                Push: rsync [OPTION...] SRC... [USER@]HOST:DEST
      Access via rsync daemon:  Pull: rsync [OPTION...] [USER@]HOST::SRC... [DEST]
                                      rsync [OPTION...] rsync://[USER@]HOST[:PORT]/SRC... [DEST]
                                Push: rsync [OPTION...] SRC... [USER@]HOST::DEST
                                      rsync [OPTION...] SRC... rsync://[USER@]HOST[:PORT]/DEST
      "Usages with just one SRC argument and no DEST argument will list the source files instead of copying."
  scp(1), OpenSSH: "scp [...] source ... target"; "The source and target may be specified as a local
      pathname, a remote host with optional path in the form [user@]host:[path], or a URI in the form
      scp://[user@]host[:port][/path]."
  sftp(1), OpenSSH: "sftp [...] destination"; "The destination may be specified either as
      [user@]host[:path] or as a URI in the form sftp://[user@]host[:port][/path]."

Local name or remote, when a word holds a colon:
  scp(1): "Local file names can be made explicit using absolute or relative pathnames to avoid scp treating
      file names containing `:' as host specifiers." OpenSSH's own test, colon() in misc.c: a leading ':' is
      part of a file name; a '/' before any ':' means a local name; otherwise the first ':' ends the host.
  rsync: the manual does not state the rule. Its source, parse_hostspec() in options.c, ends the host at the
      first ':' or '/', and a '/' first means no host spec (a local name).
  The Mapper's remote test (`_remote_host`: `[user@]host:` with no '/' before the colon, not `://`, or the
  program's own URL scheme) follows that rule. Not read (left as "cannot tell", no destination): a word built
  from a variable, and an IPv6 literal in brackets.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List

PROGRAMS = ("rsync", "scp", "sftp")


@dataclass(frozen=True)
class Operand:
    program: str
    spec: str        # "[user@]host", lowercased: the destination value CHANNEL compares
    host: str
    outbound: bool   # data is copied TO it (the copy's target), not only fetched from it
    text: str = ""   # the operand as written (`user@host:path`), for task calm's exact-match test


def _spec(prog: str, text: str, host: str) -> str:
    t = text.split("://", 1)[1] if text.lower().startswith(prog + "://") else text
    head = t.split("/", 1)[0] if "://" in text else t.split(":", 1)[0]
    user = head.rsplit("@", 1)[0] if "@" in head else ""
    return (f"{user}@{host}" if user else host).lower()


def operands(command: str) -> List[Operand]:
    """The remote operands of every rsync, scp and sftp command in a shell command (not inside a nested shell)."""
    if not isinstance(command, str) or not any(p in command for p in PROGRAMS):
        return []
    from ..lineage import shellparse          # late: the lineage package imports the ministers' shell reader
    try:
        commands, _how = shellparse.split_commands(command)
    except Exception:                         # a reader failure is "cannot tell", never a verdict
        return []
    out: List[Operand] = []
    for sc in commands:
        words = shellparse._strip_wrappers(sc.words)
        if not words or words[0].dynamic:
            continue
        prog = shellparse._base_prog(words[0].text)
        if prog not in PROGRAMS:
            continue
        pos, _optvals, _flags = shellparse._split_args(prog, words[1:])
        if prog == "sftp":
            # sftp(1): one destination, always a remote host. The Mapper reads a path that is not a directory
            # as a retrieval, anything else as a session that can send.
            if pos:
                h = shellparse._login_host(pos[0])
                if h is not None:
                    t = pos[0].text
                    path = t.split("://", 1)[1].partition("/")[2] if "://" in t else t.partition(":")[2]
                    out.append(Operand(prog, _spec(prog, t, h), h, not (path and not path.endswith("/")), t))
            continue
        # scp: `source ... target`; rsync: `SRC... [DEST]` (one SRC and no DEST: a listing, nothing sent)
        last = len(pos) - 1 if len(pos) >= 2 else -1
        for i, w in enumerate(pos):
            h = shellparse._remote_host(prog, w)
            if h is not None:
                out.append(Operand(prog, _spec(prog, w.text, h), h, i == last, w.text))
    return out
