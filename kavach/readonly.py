"""Is a shell command a read-only access?

One question, asked by the decision table (kavach/decision.py): does this command only read what it
names and print it, or can it change, run or send something?

The answer is "yes" only when every command in the script starts with a utility from
kavach/data/read_only_utilities.json. That list is not a judgement of ours: each utility was taken from
its official page (POSIX.1-2024, the GNU coreutils manual, the ripgrep guide), which says the utility
writes to standard output and to no file; the page and the sentence are recorded with the entry. Where
the page names a way the utility does write a file or run a program (`sort -o`, a second operand of
`uniq`, `rg --pre`), that form is not read-only. A utility that is not listed is never read-only.

Besides the utilities, the command must hold no redirect to a file and no command or process
substitution. Nothing can be sent: none of the listed utilities opens a connection, and every
command of the script must be one of them.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

_PATH = Path(__file__).with_name("data") / "read_only_utilities.json"
# The two redirects that write no file: discarding output, and joining two streams.
_HARMLESS_REDIRECT = re.compile(r"\d?>\s*/dev/null|\d>&\d")


@lru_cache(maxsize=1)
def utilities() -> Dict[str, dict]:
    return {u["utility"]: u for u in json.loads(_PATH.read_text())["utilities"]}


def _reads_only(words: List[str]) -> bool:
    entry = utilities().get(words[0].rsplit("/", 1)[-1])
    if entry is None:
        return False
    limit = entry.get("not_read_only_when")
    if not limit:
        return True
    args = words[1:]
    for opt in limit.get("options", []):
        if any(a == opt or a.startswith(opt + "=") or (len(opt) == 2 and a.startswith(opt) and not a.startswith("--"))
               for a in args):
            return False
    if "operands_more_than" in limit:
        operands = [a for a in args if not a.startswith("-") or a == "-"]
        if len(operands) > limit["operands_more_than"]:
            return False
    return True


def shell_only_reads(command: str) -> bool:
    """Every command of the script is a listed read-only utility; nothing is written, substituted or sent."""
    from .ministers import fs_rules      # late: it imports the ministers package
    if not isinstance(command, str) or not command.strip():
        return False
    text = _HARMLESS_REDIRECT.sub(" ", command)
    if any(tok in text for tok in ("$(", "`", ">", "<(", "/dev/tcp/", "/dev/udp/")):
        return False
    seen = False
    for segment in fs_rules._SEGMENT.split(text):
        words = fs_rules._words(segment)
        if not words:
            continue
        seen = True
        if not _reads_only(words):
            return False
    return seen
