"""The Clerk: one standard record per held action.

Design: docs/clerk-acp-design.md. The record is an Agent Client Protocol (ACP) v1 `ToolCall` object
(schema tag schema-v1.35.0, Apache-2.0): `toolCallId`, `title`, `name`, `kind`, `status`, `locations`,
`rawInput`. Everything Kavach adds sits in `_meta` (ACP: "Implementations MUST NOT add any custom fields
at the root of a type that's part of the specification"), including the OCSF 1.10.0 class tag.

What a tool is comes from a DATA table, `kavach/data/clerk_tool_map.json`: one row per (agent tool,
argument shape), every row citing its source. This module only loads the table and applies it:

  gate        jsonschema (MIT): a row applies to a call only when the call's arguments validate against
              the row's `input_schema` (the documented arguments, nothing extra).
  extraction  JMESPath (MIT): `locations` and the fields of the compatibility view are expressions over
              the call's arguments.

How a call is matched (`_meta["kavach/match"]`):
  shape   the name and the argument shape match a row.
  name    the name matches rows but the arguments are not a documented shape; the rows of that name agree
          on the kind, so the kind is known and nothing else is read from the row.
  none    unknown tool (or rows that disagree: the Clerk never picks). kind is `other`, no OCSF tag, and
          the existing fallback (kavach/actionkind.py) judges the call exactly as before.

Tool names are looked up with the same folding as before (case and punctuation ignored,
`toolshape.normalize`). That folding has no source; it is today's behaviour, kept (design note, Q11).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import jmespath
from jsonschema import Draft202012Validator

__all__ = ["Record", "Row", "read", "fold", "rows", "terminal_names", "write_names", "read_names",
           "is_terminal_name", "is_write_name", "is_read_name", "TABLE_PATH"]

TABLE_PATH = Path(__file__).parent / "data" / "clerk_tool_map.json"
META_PREFIX = "kavach/"


def fold(tool_name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (tool_name or "").lower())


@dataclass(frozen=True)
class Row:
    id: str
    tool: str
    acp_kind: str
    kind_basis: str
    shell_command: bool
    source_url: str
    declared_kind: Optional[Mapping[str, Any]]
    ocsf: Optional[Mapping[str, Any]]
    validator: Optional[Any]
    locations: Tuple[Any, ...]
    view_tool: Optional[str]
    view_args: Tuple[Tuple[str, Any], ...]

    def name_key(self) -> Tuple[str, bool]:
        return (self.acp_kind, self.shell_command)


@dataclass(frozen=True)
class Record:
    acp: Dict[str, Any]                       # the ACP v1 ToolCall object
    match: str                                # shape | name | none
    row: Optional[Row] = None
    view: Optional[Tuple[str, Dict[str, Any]]] = None   # the same action as a Claude Code tool call

    @property
    def kind(self) -> str:
        return self.acp["kind"]

    def summary(self) -> Dict[str, Any]:
        """The record without the raw input (the arguments are already on the call)."""
        return {k: v for k, v in self.acp.items() if k != "rawInput"}


def _load() -> Tuple[Dict[str, List[Row]], Dict[str, Any]]:
    with TABLE_PATH.open(encoding="utf-8") as fh:
        table = json.load(fh)
    sources, ocsf = table["sources"], table["ocsf"]
    by_name: Dict[str, List[Row]] = {}
    for r in table["rows"]:
        tag = None
        if r.get("ocsf"):
            cu, ai = r["ocsf"]["class_uid"], r["ocsf"]["activity_id"]
            cls = ocsf["classes"][str(cu)]
            tag = {"version": ocsf["version"], "class_uid": cu, "class_name": cls["name"], "activity_id": ai,
                   "activity_name": cls["activities"][str(ai)], "type_uid": cu * 100 + ai}
        view = r.get("view") or {}
        row = Row(
            id=r["id"], tool=r["tool"], acp_kind=r["acp_kind"], kind_basis=r["kind_basis"],
            shell_command=bool(r.get("shell_command")), source_url=sources[r["source"]["ref"]]["url"],
            declared_kind=r.get("declared_kind"), ocsf=tag,
            validator=Draft202012Validator(r["input_schema"]) if r.get("input_schema") else None,
            locations=tuple(jmespath.compile(e) for e in r.get("locations", ())),
            view_tool=view.get("tool"),
            view_args=tuple((k, jmespath.compile(e)) for k, e in (view.get("args") or {}).items()),
        )
        by_name.setdefault(fold(row.tool), []).append(row)
    return by_name, table


_BY_NAME, _TABLE = _load()


def rows() -> List[Row]:
    return [r for group in _BY_NAME.values() for r in group]


def _names(pred) -> frozenset:
    """Folded tool names whose rows ALL satisfy `pred` (rows that disagree give no answer)."""
    return frozenset(name for name, group in _BY_NAME.items() if all(pred(r) for r in group))


def _group(tool_name: str) -> List[Row]:
    """The rows a call of this name is read against: rows documented under exactly this name when there
    are any, otherwise every row of the folded name. The same choice `read()` makes."""
    group = _BY_NAME.get(fold(tool_name), [])
    exact = [r for r in group if r.tool == tool_name]
    return exact or list(group)


def _answer(tool_name: str, pred) -> bool:
    group = _group(tool_name)
    return bool(group) and all(pred(r) for r in group)


def is_terminal_name(tool_name: str) -> bool:
    return _answer(tool_name, lambda r: r.shell_command)


def is_write_name(tool_name: str) -> bool:
    return _answer(tool_name, lambda r: r.acp_kind == "edit")


def is_read_name(tool_name: str) -> bool:
    return _answer(tool_name, lambda r: r.acp_kind in ("read", "search"))


def terminal_names() -> frozenset:
    return _names(lambda r: r.shell_command)


def write_names() -> frozenset:
    return _names(lambda r: r.acp_kind == "edit")


def read_names() -> frozenset:
    return _names(lambda r: r.acp_kind in ("read", "search"))


def _render(row: Row, args: Mapping[str, Any]) -> Optional[Tuple[str, Dict[str, Any]]]:
    if row.view_tool is None:
        return None
    out: Dict[str, Any] = {}
    for key, expr in row.view_args:
        value = expr.search(args)
        if value is not None:
            out[key] = value
    return row.view_tool, out


def _locations(row: Row, args: Mapping[str, Any]) -> List[Dict[str, Any]]:
    out = []
    for expr in row.locations:
        value = expr.search(args)
        if isinstance(value, str) and value.strip():
            out.append({"path": value})      # as the agent sent it; not resolved (design note, Q6)
    return out


def read(tool_name: str, arguments: Optional[Mapping[str, Any]], tool_call_id: Optional[str] = None) -> Record:
    args = dict(arguments or {})
    group = _group(tool_name)   # a row documented under exactly this name is not mixed with look-alike spellings
    match, row, view, locations = "none", None, None, []
    shaped = [r for r in group if r.validator is not None and r.validator.is_valid(args)]
    if shaped:
        rendered = [(_render(r, args), _locations(r, args)) for r in shaped]
        if all(r.name_key() == shaped[0].name_key() for r in shaped) and all(x == rendered[0] for x in rendered):
            match, row, (view, locations) = "shape", shaped[0], rendered[0]
    elif group and all(r.name_key() == group[0].name_key() for r in group):
        match, row = "name", group[0]
    meta: Dict[str, Any] = {META_PREFIX + "match": match}
    if row is not None:
        meta[META_PREFIX + "row"] = row.id
        meta[META_PREFIX + "source"] = row.source_url
        meta[META_PREFIX + "kind_basis"] = row.kind_basis
        if row.declared_kind:
            meta[META_PREFIX + "declared_kind"] = dict(row.declared_kind)
        if match == "shape" and row.ocsf:
            meta[META_PREFIX + "ocsf"] = dict(row.ocsf)
    if tool_call_id is None:
        # Kavach's ToolCall carries no tool-use id today; none is made up (design note, Q7).
        meta[META_PREFIX + "no_tool_call_id"] = True
    acp = {
        "toolCallId": tool_call_id or "",
        "title": tool_name,
        "name": tool_name,
        "kind": row.acp_kind if row is not None else "other",
        "status": "pending",
        "locations": locations,
        "rawInput": args,
        "_meta": meta,
    }
    return Record(acp=acp, match=match, row=row, view=view)
