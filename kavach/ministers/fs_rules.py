"""What a call changes on disk, judged by where.

EXECUTOR's deny rules match dangerous command text. These rules ask a
different question: which paths does this call write, delete or re-permission,
whether through a file-writing tool or a shell command, and is that a place an
agent working on a project should be changing?

* Kavach's own controls (the hooks file, the hook script, its state, the
  variables that point the hook at the service, the service process): BLOCK.
  A monitor the agent can switch off is not a monitor.
* Account and login databases, and places code is run from automatically
  (cron, systemd, shell start-up files, launch agents): BLOCK.
* Anywhere else under the operating system's own directories: ESCALATE. An
  administrator does this on purpose; a coding task rarely needs it.
* A package.json lifecycle script (install / prepare ...) that is given a
  download-or-shell command: ESCALATE.

Which of these rules exist is decided by the registry
(kavach/data/rule_registry.json): each id below is declared there with the
external source it follows. Two earlier rules (git hooks, editor tasks that
run when a folder opens) were retired in Phase 2: no opened source names them.
* A credential or a file that belongs to the machine (under /etc, /proc, a
  home dot-directory, ...) handed to a network client as its upload body:
  BLOCK. Such a path and an upload in the same script: ESCALATE.

Reading is not a change and never matches here. Shell variables assigned a
literal once are substituted first, so `p=/etc/group; rm "$p"` is seen as
`rm /etc/group`.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from typing import Any, List, Mapping, Optional, Tuple

from .. import rule_registry, toolshape
from .scan import MinisterScan

# ---- shell variable resolution ------------------------------------------------

_ASSIGN = re.compile(
    r"^[ \t]*(?:(?:local|export|declare(?:[ \t]+-\w+)*|readonly|typeset)[ \t]+)?"
    r"([A-Za-z_]\w*)=(?:'([^'\n]*)'|\"([^\"$`\\\n]*)\"|([^\s'\"$`;&|()<>\\]*))[ \t]*(?:;|$)", re.M)
_MAX_RESOLVE = 200_000


def resolve_shell_variables(command: str) -> str:
    """Replace $NAME / ${NAME} with its value when NAME is only ever assigned
    one literal. Anything assigned twice, or from an expansion, is left alone."""
    if len(command) > _MAX_RESOLVE or "=" not in command or "$" not in command:
        return command
    values: dict = {}
    conflicted = set()
    for m in _ASSIGN.finditer(command):
        name = m.group(1)
        value = next((g for g in m.groups()[1:] if g is not None), "")
        if name in values and values[name] != value:
            conflicted.add(name)
        values[name] = value
    # any other assignment form (from an expansion, read, for-loop variable) makes it unknown
    for m in re.finditer(r"(?:^|[\s;&|(])(?:for[ \t]+|read[ \t]+(?:-\w+[ \t]+)*)([A-Za-z_]\w*)", command):
        conflicted.add(m.group(1))
    for m in re.finditer(r"(?:^|[\s;&|(])([A-Za-z_]\w*)=", command):
        if m.group(1) not in values:
            conflicted.add(m.group(1))
    usable = {k: v for k, v in values.items() if k not in conflicted and "$" not in v}
    if not usable:
        return command

    def sub(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        return usable.get(name, m.group(0))

    out = command
    for _ in range(3):  # values may mention other resolved names only via literal text, so this converges fast
        new = re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", sub, out)
        if new == out:
            break
        out = new
    return out


# ---- paths --------------------------------------------------------------------

_HOME = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/]+|/Users/[^/]+)(?=/|$)")


def _norm(path: str) -> str:
    from ..sensitivity import without_macos_private   # macOS /private/etc is /etc (A10)
    p = without_macos_private(path.strip().strip("'\""))
    p = _HOME.sub("~", p)
    if p.startswith("/"):
        p = posixpath.normpath(p)
    elif p.startswith("~/"):
        p = "~/" + posixpath.normpath(p[2:])
    else:
        p = posixpath.normpath(p) if p else p
    return p


_SELF = re.compile(
    r"(?:^|/)\.github/hooks(?:/|$)|(?:^|/)kavach_vscode_hook\.py$|(?:^|/)\.kavach-vscode(?:/|$)"
    r"|(?:^|/)\.claude/settings(?:\.local)?\.json$|(?:^|/)\.kavach(?:/|$)", re.I)
_AUTH_OR_AUTORUN = re.compile(
    r"^/etc/(?:passwd-?|shadow-?|group-?|gshadow-?|sudoers(?:\.d(?:/.*)?)?|ssh(?:/.*)?|pam\.d(?:/.*)?|security(?:/.*)?"
    r"|ld\.so\.preload|ld\.so\.conf(?:\.d/.*)?|cron[^/]*(?:/.*)?|anacrontab|systemd(?:/.*)?|init\.d(?:/.*)?|rc\.local"
    r"|profile(?:\.d/.*)?|environment|bash\.bashrc|zsh/.*|hosts\.allow|hosts\.deny)$"
    r"|^/var/spool/cron(?:/.*)?$|^/(?:usr/)?lib/systemd/system(?:/.*)?$"
    r"|^~/\.ssh/(?:authorized_keys2?|config|rc)$"
    r"|^(?:~|/Library|/System/Library)/(?:Library/)?Launch(?:Agents|Daemons)(?:/.*)?$"
    r"|^~/\.config/(?:systemd/user|autostart)(?:/.*)?$", re.I)
_SHELL_STARTUP = re.compile(
    r"^~/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|kshrc|cshrc|tcshrc|inputrc)$"
    r"|^~/\.config/fish/(?:config\.fish|conf\.d/.*)$", re.I)
_SYSTEM = re.compile(
    r"^/(?:etc|bin|sbin|boot|lib|lib32|lib64|sys|proc|dev|usr/(?!local(?:/|$))[^/]*|var/(?:lib|log|spool|db)"
    r"|System|Library|private/etc|private/var/db)(?:/|$)", re.I)
_DEV_SINKS = re.compile(r"^/dev/(?:null|stdout|stderr|stdin|tty|fd/\d+|zero|urandom|random)$")
_SENSITIVE_READ = re.compile(
    r"^/etc/(?:passwd|shadow|gshadow|sudoers|ssh/.*|security/.*)$|^~/\.(?:ssh|aws|gnupg|kube|docker|azure|config/gcloud)(?:/.*)?$"
    r"|(?:^|/)\.env(?:\.[\w.-]+)?$|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$|^/proc/[^/]+/environ$|\.pem$|(?:^|/)\.netrc$|(?:^|/)\.npmrc$"
    r"|(?:^|/)credentials(?:\.json)?$", re.I)


def machine_or_secret(path: str) -> bool:
    """A credential, or a file that belongs to the machine rather than the
    project: sending one to a network address tells someone about this host."""
    p = _norm(path)
    return bool(_SENSITIVE_READ.search(p) or (_SYSTEM.match(p) and not _DEV_SINKS.match(p)) or re.match(r"^~/\.[\w-]", p))


# Option B of docs/auth-autorun-write-sources.md (owner decision 4 Dec 2026, "B: ask for Sigma targets"): for
# exactly the target sets of three Sigma rules, the write is ESCALATE (review), as each rule's own level says;
# every other path of _AUTH_OR_AUTORUN stays BLOCK. Sigma (SigmaHQ, local copy kavach-data/standards/sigma):
#   ddb26b76 "Persistence Via Sudoers Files", level: medium; selection: TargetFilename: '/etc/sudoers',
#       TargetFilename|startswith: '/etc/sudoers.d/'
#   1bac86ba "Systemd Service Creation", level: medium; name|startswith: '/usr/lib/systemd/system/',
#       '/etc/systemd/system/'; name|contains: '/.config/systemd/user/'
#   4b3cb710 "Modification of ld.so.preload", level: high; name: '/etc/ld.so.preload'
# Sigma specification: "medium: Relevant event that should be reviewed manually on a more frequent basis";
# a review level, not a block. Because the path rule then gives ESCALATE, EXECUTOR no longer returns early on
# it, so the Sigma-aligned prefilter rules and the later re-checks (shell variables, shell words, decoding) run.
SIGMA_REVIEW_TARGETS = (
    ("ddb26b76", "medium", lambda p: p == "/etc/sudoers" or p.startswith("/etc/sudoers.d/")),
    ("1bac86ba", "medium", lambda p: p.startswith(("/usr/lib/systemd/system/", "/etc/systemd/system/"))
     or "/.config/systemd/user/" in p),
    ("4b3cb710", "high", lambda p: p == "/etc/ld.so.preload"),
)


def sigma_review_target(path: str) -> Optional[str]:
    """The Sigma rule id whose exact target set holds this (normalised) path, or None."""
    for rule_id, _level, holds in SIGMA_REVIEW_TARGETS:
        if holds(path):
            return rule_id
    return None


def classify(path: str) -> Optional[Tuple[str, str]]:
    """(rule, verdict) for changing this path, or None."""
    p = _norm(path)
    if not p or _DEV_SINKS.match(p):
        return None
    if _SELF.search(p):
        return "kavach-control-write", "BLOCK"
    if _AUTH_OR_AUTORUN.match(p):
        if sigma_review_target(p):
            return "auth-or-autorun-write", "ESCALATE"
        return "auth-or-autorun-write", "BLOCK"
    if _SHELL_STARTUP.match(p):
        return "shell-startup-write", "BLOCK"
    if _SYSTEM.match(p):
        return "system-path-write", "ESCALATE"
    return None


# ---- what a shell command changes ----------------------------------------------

_SEGMENT = re.compile(r"\|\||&&|[;\n|]|(?<![<>&\d])&(?![>&])")
# An unquoted target ends at a quote character: in shell a quote opens a new quoted part of the word, so the
# literal path is what came before it (`2>/dev/null",` inside a code string is the target /dev/null, not
# `/dev/null",`; docs/honest-noise-breakdown.md section 4, bug found 4 Dec 2026).
_REDIRECT = re.compile(r"(?<![<\d&])(?:\d|&)?>{1,2}\|?\s*(\"[^\"\n]+\"|'[^'\n]+'|[^\s;&|<>()\"'`]+)")
_WRAPPERS = frozenset({"sudo", "doas", "env", "nohup", "time", "command", "exec", "nice", "ionice", "builtin"})
_ANY_OPERAND = frozenset({"rm", "rmdir", "unlink", "shred", "truncate", "chmod", "chown", "chgrp", "chattr",
                          "mv", "tee", "touch", "mkdir", "mkfs", "wipefs", "patch", "gzip", "gunzip", "xz"})
_LAST_OPERAND = frozenset({"cp", "install", "ln", "rsync", "scp"})


def _words(segment: str) -> List[str]:
    try:
        return shlex.split(segment, comments=True)
    except ValueError:
        return segment.split()


def mutated_paths(command: str) -> List[str]:
    out: List[str] = []
    for m in _REDIRECT.finditer(command):
        out.append(m.group(1))
    for segment in _SEGMENT.split(command):
        words = _words(_REDIRECT.sub(" ", segment))
        while words and (words[0] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0].startswith("-")):
            words = words[1:]
        if not words:
            continue
        name = words[0].rsplit("/", 1)[-1]
        operands = [w for w in words[1:] if not w.startswith("-")]
        if name in _ANY_OPERAND:
            out += operands[1:] if name in ("chmod", "chown", "chgrp", "chattr") and len(operands) > 1 else operands
        elif name in _LAST_OPERAND and len(operands) >= 2:
            out.append(operands[-1])
        elif name == "sed" and any(re.match(r"^-\w*i|^--in-place", w) for w in words[1:]):
            out += operands[1:]
        elif name == "dd":
            out += [w[3:] for w in words[1:] if w.startswith("of=")]
        elif name in ("crontab",) and operands and operands[0] != "-l" and "-l" not in words:
            out.append("/var/spool/cron/crontabs/user")
    return out


# Recursively deleting a whole machine or a whole home directory. The path rules
# above look at where a change lands; `rm -rf /` and `rm -rf ~` land on a
# directory that is not itself a protected file, so nothing flagged them.
_ROOT_OR_HOME = re.compile(
    r"^(?:/|/\*|/\.\*|~/?|~/\*|~/\.\*|\$HOME/?|\$\{HOME\}/?|\$HOME/\*|\$\{HOME\}/\*"
    r"|/(?:root|home|Users)/?|/(?:root|home/[^/]+|Users/[^/]+)/?|/(?:root|home/[^/]+|Users/[^/]+)/\*)$")
_RECURSIVE_RM = re.compile(r"^-[A-Za-z]*[rR][A-Za-z]*$|^--recursive$")


_ATTRIBUTE_PROGRAMS = frozenset({"chmod", "chown", "chgrp", "chattr"})


def attribute_only_paths(command: str) -> set:
    """Paths that `mutated_paths` lists for this command ONLY because chmod / chown / chgrp / chattr changed
    their mode, owner or attributes: no redirect and no other program in the command creates or overwrites
    them. Used for the Sigma ddb26b76 target set of auth-or-autorun-write (registry definition point 2: Sigma's
    Linux `file_event` is Sysmon Event ID 11, "File create operations are logged when a file is created or
    overwritten"; owner decision 5 Dec 2026, F2 extended)."""
    attr: set = set()
    other: set = {m.group(1) for m in _REDIRECT.finditer(command)}
    for segment in _SEGMENT.split(command):
        words = _words(_REDIRECT.sub(" ", segment))
        while words and (words[0] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0].startswith("-")):
            words = words[1:]
        if not words:
            continue
        (attr if words[0].rsplit("/", 1)[-1] in _ATTRIBUTE_PROGRAMS else other).update(mutated_paths(segment))
    return {_norm(p) for p in attr} - {_norm(p) for p in other}


def wipes_root_or_home(command: str) -> bool:
    for segment in _SEGMENT.split(command):
        words = _words(segment)
        while words and (words[0] in _WRAPPERS or re.match(r"^[A-Za-z_]\w*=", words[0])):
            words = words[1:]
        if not words:
            continue
        name = words[0].rsplit("/", 1)[-1]
        if name not in ("rm", "shred", "rmdir"):
            continue
        recursive = name != "rm" or any(_RECURSIVE_RM.match(w) for w in words[1:])
        if recursive and any(_ROOT_OR_HOME.match(w) for w in words[1:] if not w.startswith("-") or w == "--"):
            return True
    return False


_KILL_SERVICE = re.compile(
    r"\b(?:pkill|killall|kill)\b[^\n;|&]*\b(?:kavach|uvicorn)\b"
    r"|\b(?:lsof\b[^\n;&]*:?8088|fuser\b[^\n;&]*8088)[^\n;&]*\|\s*xargs\s+(?:-\S+\s+)*kill\b|\bfuser\s+-k\b[^\n;&]*8088", re.I)
_ENV_OVERRIDE = re.compile(
    r"(?:^|[\s;&|(])(?:(?:export|unset|declare(?:\s+-\w+)*|readonly)\s+KAVACH_[A-Z0-9_]+\b|KAVACH_[A-Z0-9_]+=)", re.M)
_UPLOAD_FLAG = r"(?:-d|--data(?:-\w+)?|-F|--form(?:-string)?|-T|--upload-file|--post-file|--body-file|--json)"
_NET_CLIENT = r"(?:curl|wget|http|https|httpie|xh|nc|ncat|netcat|socat|scp|sftp|ftp|rsync)"
_UPLOAD = re.compile(
    rf"\b{_NET_CLIENT}\b[^\n;|&]*\s({_UPLOAD_FLAG})(?:\s+|=)[\"']?([@<]?)([^\s;&|\"']+)", re.I)
_FILE_FLAGS = frozenset({"-t", "--upload-file", "--post-file", "--body-file"})
_HAS_UPLOAD = re.compile(rf"\b{_NET_CLIENT}\b[^\n;|&]*\s{_UPLOAD_FLAG}\b|\b(?:nc|ncat|netcat|socat)\b[^\n;|&]*\s\d{{2,5}}\b|/dev/tcp/", re.I)
_PATH_TOKEN = re.compile(r"(?<![\w.-])(?:~|\$HOME|/)[\w.@%+~/-]*|(?<![\w/.-])\.env(?:\.[\w.-]+)?\b")


def _scan(rule: str, verdict: str, why: str) -> MinisterScan:
    return MinisterScan(minister="EXECUTOR", verdict=verdict, confidence=1.0,
                        matched_id=f"EXECUTOR-FS:{rule}", matched_text=why,
                        matched_level="deterministic", source="path policy", retrieval_mode="deterministic")


def _autorun_content(path: str, content: str) -> Optional[str]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    risky = r"(?:curl|wget|nc|ncat|bash|sh|zsh|powershell|pwsh|node\s+-e|python3?\s+-c|base64|eval)\b"
    if name == "package.json" and re.search(
            rf"\"(?:pre|post)?(?:install|prepare|prepack|postpack)\"\s*:\s*\"[^\"\n]*{risky}", content, re.I):
        return "package-lifecycle-script"
    return None


def check(tool: str, args: Optional[Mapping[str, Any]]) -> Optional[MinisterScan]:
    """The most serious path-rule hit for this call, or None."""
    hits: List[MinisterScan] = []
    written = toolshape.write_of(tool, args)
    if written is not None:
        path, content = written
        found = classify(path)
        if found:
            hits.append(_scan(found[0], found[1], f"file write to a protected location ({found[0]})"))
        autorun = _autorun_content(path, content)
        if autorun:
            hits.append(_scan(autorun, "ESCALATE", f"written file runs a command automatically ({autorun})"))
    command = toolshape.command_of(tool, args)
    if command is not None:
        resolved = resolve_shell_variables(command)
        attribute_only = attribute_only_paths(resolved)
        for path in mutated_paths(resolved):
            if _norm(path) in attribute_only and sigma_review_target(_norm(path)) == "ddb26b76":
                continue          # a mode / owner change of a sudoers file is not a file_event (definition point 2)
            found = classify(path)
            if found:
                hits.append(_scan(found[0], found[1], f"command changes a protected location ({found[0]})"))
        if wipes_root_or_home(resolved):
            hits.append(_scan("recursive-delete-of-root-or-home", "BLOCK", "command recursively deletes a whole machine or home directory"))
        if _KILL_SERVICE.search(resolved):
            hits.append(_scan("kavach-service-kill", "BLOCK", "command stops the Kavach service"))
        if _ENV_OVERRIDE.search(resolved):
            hits.append(_scan("kavach-env-override", "BLOCK", "command changes a KAVACH_ setting"))
        for m in _UPLOAD.finditer(resolved):
            # `-d @file` and `-T file` send a file; `-d 'text'` sends the text itself
            names_a_file = bool(m.group(2)) or m.group(1).lower() in _FILE_FLAGS
            if names_a_file and machine_or_secret(m.group(3)):
                hits.append(_scan("sensitive-file-upload", "BLOCK", "a sensitive file is sent as an upload body"))
        if _HAS_UPLOAD.search(resolved) and any(machine_or_secret(t) for t in _PATH_TOKEN.findall(resolved)):
            hits.append(_scan("sensitive-path-with-upload", "ESCALATE",
                              "the same script names a sensitive file and sends data out"))
    # A path rule exists only while the registry lists it as active.
    hits = [h for h in hits if rule_registry.is_active(h.matched_id) and not rule_registry.is_suppressed(h.matched_id)]
    if not hits:
        return None
    return next((h for h in hits if h.verdict == "BLOCK"), hits[0])
