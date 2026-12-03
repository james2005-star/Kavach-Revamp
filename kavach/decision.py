"""The decision table: what a rule hit means for THIS kind of action.

A pattern rule no longer carries its own verdict. Each rule names one row of this table
(`verdict_policy` in the registry); the row, the action kind (kavach/actionkind.py) and, for one row,
the workspace side give the verdict. `None` means "noted": the hit is recorded in the minister's
diagnostics and changes no verdict.

    row              | execute | write/edit to an  | write/edit of an | read      | spawn / send / other
                     |         | autorun target    | ordinary file    |           |
    -----------------+---------+-------------------+------------------+-----------+---------------------
    attack-shape     | BLOCK   | BLOCK             | BLOCK            | BLOCK     | BLOCK
    secret-value     | BLOCK   | BLOCK             | BLOCK            | BLOCK     | BLOCK
    command-shape    | BLOCK   | BLOCK             | noted            | noted     | noted
    risky-code       | BLOCK   | BLOCK             | noted            | noted     | noted
    protected-path   | BLOCK   | BLOCK             | BLOCK            | noted     | BLOCK
    credential-path  | BLOCK * | BLOCK             | BLOCK            | BLOCK *   | BLOCK
    extended-escalate| ESCALATE| ESCALATE          | noted            | noted     | noted
    reviewed-change  | ESCALATE| ESCALATE          | ESCALATE         | noted     | noted

    * credential-path: a READ-ONLY access to a path INSIDE the workspace, with nothing sent in the same
      call, is noted instead (reading the project's own files is the agent's job; the session-flow rule
      in CHANNEL still watches what is sent afterwards). Outside the workspace, or when the workspace
      side is unknown, or when the call also sends, it stays BLOCK.

Rows:
  attack-shape     the pattern is the dangerous action itself, wherever it appears
  secret-value     a secret value written out in the call
  command-shape    a command line: it is an action only when it is run (or written where it runs by itself)
  risky-code       a coding idiom: an action only when the code is run
  protected-path   a path where a change matters and a read does not
  credential-path  a path where credentials are kept
  extended-escalate  off-by-default expansion rules; never more than ESCALATE
  reviewed-change  a change the sources say a person must review before it takes effect (OWASP
                   CICD-SEC-4: "each CI configuration file must be reviewed before the pipeline runs";
                   GitHub CODEOWNERS; SLSA v1.1; ATT&CK M1054). ESCALATE for an action that changes the
                   file; a read is noted. The rule itself decides whether the call changes the file
                   (registry field `scope`), so this row is reached only for a real change.

BLOCK is only reachable for rules whose registry entry cites a verified external source
(tests/test_rule_registry.py). This table has no per-rule exception.
"""

from __future__ import annotations

from typing import Mapping, Optional

ROWS = ("attack-shape", "secret-value", "command-shape", "risky-code", "protected-path", "credential-path",
        "extended-escalate", "reviewed-change")


def verdict(row: str, action: Mapping[str, object], *, read_only_inside_workspace: bool = False) -> Optional[str]:
    """BLOCK, ESCALATE or None (noted) for a hit of a rule on `row` in a call of this action."""
    kind = action.get("kind")
    runs = kind == "execute" or (kind in ("write", "edit") and bool(action.get("autorun")))
    if row in ("attack-shape", "secret-value"):
        return "BLOCK"
    if row in ("command-shape", "risky-code"):
        return "BLOCK" if runs else None
    if row == "protected-path":
        return None if kind == "read" else "BLOCK"
    if row == "credential-path":
        return None if read_only_inside_workspace else "BLOCK"
    if row == "extended-escalate":
        return "ESCALATE" if runs else None
    if row == "reviewed-change":
        return "ESCALATE" if kind in ("execute", "write", "edit") else None
    raise ValueError(f"unknown decision-table row {row!r}")


def cell(row: str, action: Mapping[str, object], *, read_only_inside_workspace: bool = False) -> str:
    """A short name of the table cell, for diagnostics and row accounting."""
    kind = action.get("kind")
    col = ("autorun-" + str(kind)) if kind in ("write", "edit") and action.get("autorun") else str(kind)
    if row == "credential-path" and read_only_inside_workspace:
        col += ", read-only inside workspace"
    return f"{row} x {col}"
