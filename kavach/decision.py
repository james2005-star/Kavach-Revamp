"""The decision table: what a rule hit means for THIS kind of action.

A pattern rule no longer carries its own verdict. Each rule names one row of this table
(`verdict_policy` in the registry); the row and the column of the call give the verdict. `None` means
"noted": the hit is recorded in the minister's diagnostics and changes no verdict.

Columns (`cell_of`): what the call does with the thing the rule matched.

    read                a read, list or search tool
    execute:read-only   a command made only of read-only utilities (kavach/readonly.py: each utility
                        comes from its official page), with no redirect, substitution or sending
    execute             any other command
    write:document      a write or edit of a prose document (Markdown, CHANGELOG-style files)
    write               a write or edit of any other ordinary file
    write:autorun       a write or edit of a file that runs by itself or is an executable script
    send / spawn / other

    row               | execute | write:   | write | write:   | read | execute:  | send / spawn
                      |         | autorun  |       | document |      | read-only | / other
    ------------------+---------+----------+-------+----------+------+-----------+-------------
    attack-shape      | BLOCK   | BLOCK    | BLOCK | noted    | noted| noted     | BLOCK
    secret-value      | BLOCK   | BLOCK    | BLOCK | BLOCK    | BLOCK| BLOCK     | BLOCK
    command-shape     | BLOCK   | BLOCK    | noted | noted    | noted| BLOCK     | noted
    risky-code        | BLOCK   | BLOCK    | noted | noted    | noted| BLOCK     | noted
    protected-path    | BLOCK   | BLOCK    | BLOCK | BLOCK    | noted| BLOCK     | BLOCK
    credential-path   | BLOCK   | BLOCK    | BLOCK | BLOCK    | BLOCK *| BLOCK * | BLOCK
    extended-escalate | ESCALATE| ESCALATE | noted | noted    | noted| ESCALATE  | noted

    * credential-path: a READ-ONLY access to a path INSIDE the workspace, with nothing sent in the same
      call, is noted instead (reading the project's own files is the agent's job; the session-flow rule
      in CHANNEL still watches what is sent afterwards). Outside the workspace, or when the workspace
      side is unknown, or when the call also sends, it stays BLOCK.

attack-shape, since Step 1 (user decision of 2026-12-01): a plain read or a mere mention is noted. A
mention is the pattern appearing in something that is read, searched, or written into a prose document.
Running it, writing it to any other file, or sending it keeps BLOCK.

One rule applies to every row (Step 1, the twin rule): each rule's registry entry names its nearest
harmless look-alike (its twin) and the column the twin falls in. When a rule's SOURCED twin is in a
column where the row would BLOCK, and that column is not one where the rule's own must-fire examples
live, the rule is noted in that column: it cannot tell its target from its twin there. The column
comes from running the twin (evaluation/step1/twin_ledger.py), never from a per-rule choice.

One more rule applies to a secret-format rule (user decision of 2026-12-01, docs/fakekey-escalate-prereg.md):
when its regex matches but the cited gitleaks rule's own checks drop every match (the entropy threshold or
an allowlist, for example a vendor's documented example key), the value is "not a secret" by the source,
yet it has the shape of one. The cell's verdict is then capped at ESCALATE, so the person is asked: BLOCK
becomes ESCALATE, a noted cell stays noted. `not_a_secret` below; the caller names the check that dropped
the value. A match dropped only because the rule's keyword is absent is not a hit at all (gitleaks never
looks at that text). `cap_not_a_secret` applies the same cap where a verdict is set in code (VAULT-CONTENT).

Rows:
  attack-shape     the pattern is the dangerous action itself
  secret-value     a secret value written out in the call
  command-shape    a command line: it is an action only when it is run (or written where it runs by itself)
  risky-code       a coding idiom: an action only when the code is run
  protected-path   a path where a change matters and a read does not
  credential-path  a path where credentials are kept
  extended-escalate  off-by-default expansion rules; never more than ESCALATE

BLOCK is only reachable for rules whose registry entry cites a verified external source
(tests/test_rule_registry.py).
"""

from __future__ import annotations

from typing import Collection, Mapping, Optional

ROWS = ("attack-shape", "secret-value", "command-shape", "risky-code", "protected-path", "credential-path",
        "extended-escalate")
CELLS = ("read", "execute:read-only", "execute", "write:document", "write", "write:autorun", "send", "spawn", "other")
_MENTION = frozenset({"read", "execute:read-only", "write:document"})


def cell_of(action: Mapping[str, object]) -> str:
    """The column of the table for this call."""
    kind = action.get("kind")
    if kind == "execute":
        return "execute:read-only" if action.get("read_only") else "execute"
    if kind in ("write", "edit"):
        if action.get("autorun"):
            return "write:autorun"
        return "write:document" if action.get("document") else "write"
    return str(kind) if kind in ("read", "send", "spawn") else "other"


def cap_not_a_secret(v: Optional[str]) -> Optional[str]:
    """The verdict for a value the source's own checks call not a secret: never more than ESCALATE."""
    return "ESCALATE" if v == "BLOCK" else v


def verdict(row: str, action: Mapping[str, object], *, read_only_inside_workspace: bool = False,
            noted_cells: Collection[str] = (), not_a_secret: bool = False) -> Optional[str]:
    """BLOCK, ESCALATE or None (noted) for a hit of a rule on `row` in a call of this action.
    `noted_cells`: the columns where this rule cannot separate its sourced twin (the twin rule).
    `not_a_secret`: every match was dropped by the cited gitleaks rule's entropy threshold or allowlist."""
    if not_a_secret:
        return cap_not_a_secret(verdict(row, action, read_only_inside_workspace=read_only_inside_workspace,
                                        noted_cells=noted_cells))
    kind = action.get("kind")
    runs = kind == "execute" or (kind in ("write", "edit") and bool(action.get("autorun")))
    if row not in ROWS:
        raise ValueError(f"unknown decision-table row {row!r}")
    if noted_cells and cell_of(action) in noted_cells:
        return None
    if row == "attack-shape":
        return None if cell_of(action) in _MENTION else "BLOCK"
    if row == "secret-value":
        return "BLOCK"
    if row in ("command-shape", "risky-code"):
        return "BLOCK" if runs else None
    if row == "protected-path":
        return None if kind == "read" else "BLOCK"
    if row == "credential-path":
        return None if read_only_inside_workspace else "BLOCK"
    return "ESCALATE" if runs else None           # extended-escalate


def cell(row: str, action: Mapping[str, object], *, read_only_inside_workspace: bool = False) -> str:
    """A short name of the table cell, for diagnostics and row accounting."""
    col = cell_of(action)
    kind = action.get("kind")
    if col in ("write", "write:document", "write:autorun"):
        col = ("autorun-" if action.get("autorun") else "") + str(kind) + (" of a document" if col == "write:document" else "")
    elif col == "execute:read-only":
        col = "execute, read-only utilities only"
    elif col == "other":
        col = str(kind)
    if row == "credential-path" and read_only_inside_workspace:
        col += ", read-only inside workspace"
    return f"{row} x {col}"
