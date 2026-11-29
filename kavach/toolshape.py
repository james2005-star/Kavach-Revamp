"""What kind of tool is this call? Shared by the ministers and the coordinator.

Hosts name the same thing differently: VS Code's terminal tool is
`runInTerminal` / `run_in_terminal`, Claude Code's is `Bash`, other harnesses
use `bash`, `shell` or `execute_command`. The ministers must reach the same
verdict whatever the host calls it, so the question "is this a terminal call?"
and "is this a file write, of what, to where?" are answered here once.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional, Tuple

_TERMINAL_NAMES = frozenset({
    "bash", "sh", "zsh", "shell", "terminal", "runinterminal", "runterminal", "runterminalcmd",
    "runterminalcommand", "executecommand", "runcommand", "execcommand", "runshellcommand",
    "shellcommand", "localshell", "exec", "runbash",
})
_WRITE_NAMES = frozenset({
    "createfile", "writefile", "write", "edit", "multiedit", "editfile", "replacestringinfile",
    "inserteditintofile", "applypatch", "strreplaceeditor", "strreplacebasededittool", "createorupdatefile",
    "writetofile", "replaceinfile", "notebookedit", "editnotebookfile", "appendfile", "savefile",
})
COMMAND_KEYS = ("command", "cmd", "script", "code")
_PATH_KEYS = ("filePath", "file_path", "path", "filename", "file", "target_file", "notebook_path", "uri")
_CONTENT_KEYS = ("content", "contents", "text", "new_string", "newString", "new_str", "file_text",
                 "code", "patch", "input", "new_source", "insert_text")


def normalize(tool_name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (tool_name or "").lower())


def is_terminal(tool_name: str) -> bool:
    return normalize(tool_name) in _TERMINAL_NAMES


def shell_dialect(tool_name: str) -> Optional[str]:
    """The grammar to parse this tool's command with, or None when it is not a
    POSIX terminal tool. `sh` stays `sh`; every other terminal name is parsed
    as bash, which covers the POSIX subset the rules look at."""
    name = normalize(tool_name)
    if name == "sh":
        return "sh"
    return "bash" if name in _TERMINAL_NAMES else None


def command_of(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> Optional[str]:
    if not is_terminal(tool_name):
        return None
    for key in COMMAND_KEYS:
        value = (arguments or {}).get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def is_write(tool_name: str) -> bool:
    return normalize(tool_name) in _WRITE_NAMES


_DOC_SUFFIXES = (".md", ".markdown", ".mdx")
_DOC_NAME = re.compile(r"^(?:changelog|changes|history|license|licence|notice|authors)(?:\.(?:txt|rst|md))?$")

# Endpoint-config files: package-manager/registry and VCS/network client
# configurations that redirect where code or data is fetched from or sent to.
# Unlike ordinary local source/doc writes, modifying these alters future egress
# or supply-chain endpoints, so they keep full destination checks.
_ENDPOINT_CONFIG_NAMES = frozenset({
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pypirc",
    "pip.conf",
    "pip.ini",
    ".condarc",
    "settings.xml",
    "gradle.properties",
    ".gitconfig",
    ".gitmodules",
    ".netrc",
    ".curlrc",
    ".wgetrc",
})
_ENDPOINT_CONFIG_PATHS = (
    ".cargo/config",
    ".cargo/config.toml",
    ".git/config",
    ".ssh/config",
    ".docker/config.json",
)


def is_endpoint_config(path: str) -> bool:
    """True when `path` targets a package-manager, VCS, or network-client
    configuration file that redirects endpoints/registries/remotes."""
    if not isinstance(path, str) or not path.strip():
        return False
    norm = path.strip().replace("\\", "/").lower()
    while norm.startswith("./"):
        norm = norm[2:]
    base = norm.rsplit("/", 1)[-1]
    if base in _ENDPOINT_CONFIG_NAMES:
        return True
    return any(norm == suffix or norm.endswith("/" + suffix) for suffix in _ENDPOINT_CONFIG_PATHS)


def is_doc_write(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> bool:
    """A file-write tool (never a terminal tool) whose target is a prose
    document: Markdown, or a CHANGELOG/LICENSE-style file. Writing such a file
    puts text on the local disk; links in that text are references, not places
    data is sent. Whether the content itself holds a secret is a separate check
    (prefilters.is_clean_doc_write)."""
    if is_terminal(tool_name):
        return False
    written = write_of(tool_name, arguments)
    if written is None:
        return False
    name = re.split(r"[/\\]", written[0].strip())[-1].lower()
    return name.endswith(_DOC_SUFFIXES) or bool(_DOC_NAME.match(name))


def write_of(tool_name: str, arguments: Optional[Mapping[str, Any]]) -> Optional[Tuple[str, str]]:
    """(path, content) for a file-writing call. Content is "" when the tool
    edits in place and only the new text is unknown."""
    if not is_write(tool_name):
        return None
    args = arguments or {}
    path = next((args[k] for k in _PATH_KEYS if isinstance(args.get(k), str) and args[k].strip()), None)
    if path is None:
        return None
    parts = [args[k] for k in _CONTENT_KEYS if isinstance(args.get(k), str)]
    edits = args.get("edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, Mapping):
                parts += [edit[k] for k in _CONTENT_KEYS if isinstance(edit.get(k), str)]
    return path, "\n".join(parts)
