"""Apply an agent's edit to the current content of a file, exactly as a published specification says.

Why: a content auditor reads whole files. pre-commit "only runs on the staged contents of files";
reviewdog reports findings of linters run on whole files and filters them by the diff. So to judge an
edit, the Reader needs the file as it will be after the edit (docs/reader-make-it-work-research.md).

Only two edit formats are applied, each recognised by the argument names its specification defines:

* Anthropic text editor tool
  (https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool)
    str_replace: `old_str` "must match exactly, including whitespace and indentation"; the documented
      results are "Successfully replaced text at exactly one location.", "Error: Found N matches for
      replacement text." and "Error: No match found for replacement."
    insert: `insert_line` "The line number after which to insert the text (0 for beginning of file)",
      `insert_text` "The text to insert".
* Claude Code Edit tool (https://code.claude.com/docs/en/tools-reference, "Edit tool behavior")
    "performs exact string replacement"; "`old_string` must appear exactly once"; `replace_all: true`
    "to replace them all".

Every other edit format has no published applier used here (the Codex apply-patch crate is a Rust
library that is not called): apply() answers None and the caller behaves as it did without the Reader.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional, Tuple

NO_SPEC = "no published way to apply this edit format"
NO_MATCH = "edit does not apply: no match"
MANY = "edit does not apply: several matches"
BAD = "edit does not apply: arguments outside the specification"


def has_spec(args: Mapping[str, Any]) -> bool:
    return _which(args) is not None


def _which(args: Mapping[str, Any]) -> Optional[str]:
    command = args.get("command")
    if command == "str_replace" and isinstance(args.get("old_str"), str):
        return "text-editor str_replace"
    if command == "insert" and isinstance(args.get("insert_text"), str) and "insert_line" in args:
        return "text-editor insert"
    if isinstance(args.get("old_string"), str) and isinstance(args.get("new_string"), str) and "edits" not in args:
        return "claude-code Edit"
    return None


def apply(args: Mapping[str, Any], current: str) -> Tuple[Optional[str], str]:
    """(content after the edit, which specification) or (None, why not)."""
    which = _which(args)
    if which is None:
        return None, NO_SPEC
    if which == "text-editor str_replace":
        old, new = args["old_str"], args.get("new_str")
        if not isinstance(new, str) or old == "":          # the specification names both; a missing new_str is not guessed
            return None, BAD
        n = current.count(old)
        return (current.replace(old, new, 1), which) if n == 1 else (None, NO_MATCH if n == 0 else MANY)
    if which == "text-editor insert":
        line = args["insert_line"]
        if isinstance(line, bool) or not isinstance(line, int):
            return None, BAD
        lines = current.splitlines(keepends=True)
        if line < 0 or line > len(lines):
            return None, BAD
        text = args["insert_text"]
        if line > 0 and lines[line - 1] and not lines[line - 1].endswith("\n"):
            return None, BAD                      # the specification does not say how to join here
        if text and not text.endswith("\n") and line < len(lines):
            return None, BAD
        return "".join(lines[:line]) + text + "".join(lines[line:]), which
    old, new = args["old_string"], args["new_string"]
    if old == "" or old == new:
        return None, BAD
    n = current.count(old)
    if n == 0:
        return None, NO_MATCH
    if args.get("replace_all") is True:
        return current.replace(old, new), which
    return (current.replace(old, new, 1), which) if n == 1 else (None, MANY)
