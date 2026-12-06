"""Credential access by READING named credential files: written fresh from MITRE ATT&CK v20.1 analytics.

Scope (new-only brief, 6 Dec UPDATE; docs/new-vault-plan.md item 9): credential-access behaviours that NO Sigma Linux
or macOS rule covers but for which an ATT&CK analytic names concrete files. The 16 Sigma rules tagged
`attack.credential-access` are run by the one Sigma engine (EXECUTOR helper), not here.

Each entry quotes its analytic (enterprise-attack.json, collection 20.1, `x-mitre-analytic`) and uses only the file
names that analytic itself gives, in its description, its log-source lines or its mutable-element examples
(`from` says which). Nothing else is added: no list of our own.

What counts: a file READ, as Kavach's new readers report it: the files a shell command that runs reads
(kavach/lineage/shellparse.py `parse_shell().reads`) or the path of a read tool (kavach/actionkind.py). A mention
(`echo ~/.ssh/id_rsa`), a write, a public key (`id_rsa.pub` is not `id_rsa`), `known_hosts` and `ssh -i KEY` (the
reader does not report `-i` as a read; using a key is not collecting it) are not reads of the named file.

ATT&CK states no severity. This module returns FACTS only (which analytic, which technique, which file). It is not
wired to a verdict: the verdict mapping and the registry entries are for the owner and the registry helper.
Known reader gap: programs outside the reader's sourced read table (for example `sqlite3 FILE`) yield no read.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Tuple

from .. import actionkind, toolshape
from ..lineage import shellparse


@dataclass(frozen=True)
class Entry:
    analytic: str
    technique: str
    platform: str
    quote: str                      # the analytic's own words
    globs: Tuple[str, ...]          # file names exactly as the analytic gives them (~ = the user's home)
    source_field: str               # "description" | "log source" | "mutable element"
    # checklist item 8: an Atomic Red Team test (guid prefix, name, command with its default arguments filled in)
    # whose command the reader sees as a read of a named file; None when no such Atomic test was found locally
    positive_test: Optional[Tuple[str, str, str]] = None
    false_positives: str = "Unknown"                 # checklist item 7


ENTRIES: Tuple[Entry, ...] = (
    Entry("AN1234", "T1003.008", "linux",
          "Adversaries attempt to read sensitive files such as /etc/passwd and /etc/shadow for credential dumping.",
          ("/etc/passwd", "/etc/shadow"), "description",
          positive_test=('3723ab77', 'Access /etc/shadow (Local)', 'sudo cat /etc/shadow > /tmp/T1003.008.txt'),
          false_positives='Reading /etc/passwd is routine (user and group lookups); the analytic itself asks for correlation with "non-root or unusual users", which Kavach cannot see (blind spot).'),
    Entry("AN1085", "T1552.003", "linux",
          "A process outside of interactive shell context reads ~/.bash_history directly (e.g., using cat, less, grep)",
          ("~/.bash_history",), "description",
          positive_test=('3cfde62b', 'Search Through Bash History', "cat ~/.bash_history | grep -e '-p ' -e 'pass' -e 'ssh' > /tmp/loot.txt")),
    Entry("AN1517", "T1552.004", "linux",
          "FilePathRegex - Directory/file path regex for ~/.ssh, *.pem, *.key, *.p12; CommandLineMatch - ... "
          "(e.g., cat ~/.ssh/id_rsa, tar ~/.gnupg)",
          ("~/.ssh/id_rsa", "*.pem", "*.key", "*.p12", "~/.gnupg"), "mutable element",
          false_positives='`*.pem` and `*.key` also name certificates and public material; the analytic names them as key paths (as given).'),
    Entry("AN1518", "T1552.004", "macos",
          "macos:unifiedlog open/read access to private key files (id_rsa, *.pem, *.p12)",
          ("*/id_rsa", "*.pem", "*.p12"), "log source",
          false_positives='`*.pem` also names certificates; the analytic calls them private key files (as given).'),
    Entry("AN0106", "T1555.003", "linux",
          "auditd:FILE /home/*/.mozilla/firefox/*/logins.json OR /home/*/.config/google-chrome/*/Login Data",
          ("~/.mozilla/firefox/*/logins.json", "~/.config/google-chrome/*/Login Data"), "log source"),
    Entry("AN0107", "T1555.003", "macos",
          "macos:unifiedlog ~/Library/Application Support/Google/Chrome/*/Login Data OR "
          "~/Library/Application Support/Firefox/*/logins.json",
          ("~/Library/Application Support/Google/Chrome/*/Login Data",
           "~/Library/Application Support/Firefox/*/logins.json"), "log source",
          positive_test=('124e13e5', 'Simulating Access to Chrome Login Data - MacOS', 'cp ~/Library/"Application Support/Google/Chrome/Default/Login Data" "/tmp/T1555.003_Login Data"')),
    Entry("AN1403", "T1539", "linux",
          "Detects access to known browser cookie files (e.g., `~/.mozilla/firefox/*.default/cookies.sqlite`, "
          "`~/.config/google-chrome/`)",
          ("~/.mozilla/firefox/*.default/cookies.sqlite",), "description"),
    Entry("AN1404", "T1539", "macos",
          "Detects unauthorized access to browser cookie paths (e.g., "
          "`~/Library/Application Support/Google/Chrome/Default/Cookies`)",
          ("~/Library/Application Support/Google/Chrome/Default/Cookies",), "description"),
    Entry("AN1642", "T1555.005", "linux",
          "auditd:SYSCALL open/read on ~/.local/share/keepassxc/* OR ~/.password-store/*",
          ("~/.local/share/keepassxc/*", "~/.password-store/*"), "log source"),
    Entry("AN1643", "T1555.005", "macos",
          "macos:unifiedlog *.opvault OR *.ldb OR *.kdbx",
          ("*.opvault", "*.ldb", "*.kdbx"), "log source",
          false_positives='`*.ldb` is a generic LevelDB extension used by many applications, not only password managers (the analytic names it as given).'),
    Entry("AN0069", "T1558.005", "linux",
          "auditd:SYSCALL open: File access attempt on /tmp/krb5cc_* or /tmp/krb5.ccache",
          ("/tmp/krb5cc_*", "/tmp/krb5.ccache"), "log source"),
    Entry("AN1112", "T1555.001", "macos",
          "macos:unifiedlog read access to ~/Library/Keychains/login.keychain-db",
          ("~/Library/Keychains/login.keychain-db",), "log source",
          positive_test=('5c32102a', 'Copy Keychain using cat utility', 'cat ~/Library/Keychains/login.keychain-db > /tmp/keychain')),
    Entry("AN1631", "T1003.007", "linux",
          "multi-step access to /proc/[pid]/mem or /proc/[pid]/maps",
          ("/proc/[0-9]*/mem", "/proc/[0-9]*/maps"), "description"),
)

# The rest of the hand-written-rule checklist (common brief, UPDATE 2), the same for every entry above:
CHECKLIST = {
    "goal": "Detects a call that reads a credential file an ATT&CK analytic names (see each entry's quote).",
    "data_needed": "files read: lineage/shellparse.py parse_shell().reads for a shell command that runs; "
                   "actionkind.paths_of for a read tool. Nothing else.",
    "filters": "none: no analytic gives an exclusion Kavach can read (user context, parent process, time window "
               "are not visible to Kavach).",
    "tuning_knobs": "each analytic's mutable elements (paths, process names, user context, time window); default "
                    "= the analytic's own example paths only (Kavach's choice); the other knobs are not readable.",
    "blind_spots": "a read by a program outside the reader's sourced read table (e.g. sqlite3, rsync, dd if=), a "
                   "path built at run time (find ... -exec cp {}, $(...)), reads inside scripts or interpreters, "
                   "paths under another home than the patterns spell, encoding or copying first.",
    "status": "experimental",
    "false_alarms_measured": "NOT measured on honest practice sessions; so no entry may BLOCK (item 9).",
    "level_to_verdict": "owner decision, not made; the module emits facts only (item 11).",
    "response": "none yet (no verdict); proposed text: 'This call reads <file>, which ATT&CK analytic <id> names "
                "as credential material (<technique>).' (item 12).",
    "peer_review": "pending: the main session reviews the commit (item 13).",
}

_HOME = re.compile(r"^(?:\$HOME|\$\{HOME\}|/~|/home/[^/]+|/Users/[^/]+)(?=/|$)")


def _canon(path: str) -> str:
    """`~/x` for a path in a user's home however it was written; other paths unchanged."""
    p = path.replace("\\", "/")
    return _HOME.sub("~", p, count=1)


def _matches(glob: str, path: str) -> bool:
    """A file name without a directory (`*.pem`, `*/id_rsa`) is matched against the file's own name; a path against
    the whole path, a named directory also covering the files under it."""
    if glob.startswith("*/") or "/" not in glob:
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], glob[2:] if glob.startswith("*/") else glob)
    return fnmatch.fnmatchcase(path, glob) or fnmatch.fnmatchcase(path, glob + "/*")


def _pick(norm: str, raw: str) -> str:
    return raw if raw.startswith(("~", "$HOME", "${HOME}")) else norm


def files_read(tool_name: str, arguments: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> List[str]:
    """Files the call reads, by the new readers only: the `read` field of the call's reading (kavach/callfacts.py,
    logbook-v2; the shell reader's reads, or the path of a read tool)."""
    from .. import callfacts
    return [_pick(n, r) for n, r in callfacts.read(tool_name, dict(arguments or {}), cwd).read]


def facts_for_reads(reads) -> List[dict]:
    """One fact per (analytic, file read): analytic id, technique, platform, the file. No verdict. `reads`: the
    (normalised path, word) pairs of the logbook's `call-reading` fact."""
    out = []
    for n, r in reads:
        path = _pick(n, r)
        c = _canon(path)
        for e in ENTRIES:
            if any(_matches(g, c) for g in e.globs):
                out.append({"analytic": e.analytic, "technique": e.technique, "platform": e.platform, "file": path})
    return out


def facts(tool_name: str, arguments: Optional[Mapping[str, Any]], cwd: Optional[str] = None) -> List[dict]:
    """One fact per (analytic, file read) the call matches: analytic id, technique, platform, the file. No verdict."""
    from .. import callfacts
    return facts_for_reads(callfacts.read(tool_name, dict(arguments or {}), cwd).read)
