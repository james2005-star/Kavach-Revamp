"""The Clerk's data table (kavach/data/clerk_tool_map.json) and the record it produces.

A row without a source is rejected here. So is a kind outside the pinned ACP list, an OCSF pair outside
the pinned OCSF copy, and a row whose own example does not match its schema.
"""
import json
from pathlib import Path

import jmespath
import pytest
from jsonschema import Draft202012Validator

from kavach import clerk, toolshape

TABLE = json.loads(clerk.TABLE_PATH.read_text(encoding="utf-8"))
ACP = json.loads((Path(__file__).parent / "data" / "acp_v1_toolcall.schema.json").read_text(encoding="utf-8"))
ACP_KINDS = {o["const"] for o in ACP["$defs"]["ToolKind"]["oneOf"]}
ROWS = TABLE["rows"]


def test_table_kinds_are_the_pinned_acp_kinds():
    assert set(TABLE["acp"]["kinds"]) == ACP_KINDS
    for kind, text in TABLE["acp"]["kinds"].items():
        assert text == next(o["description"] for o in ACP["$defs"]["ToolKind"]["oneOf"] if o["const"] == kind)


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_row_cites_its_sources(row):
    for field in ("source", "kind_source"):
        ref = row[field]["ref"]
        src = TABLE["sources"][ref]
        assert src["url"].startswith("https://") and src["read"] and src["licence"] and src["name"]
    assert row["source"]["quote"].strip()
    assert row["kind_source"]["evidence"].strip()
    assert row["acp_kind"] in ACP_KINDS
    assert row["kind_basis"] in ("declared", "definition")
    if row["kind_basis"] == "definition":
        # the tool's own sentence beside the ACP description of the kind
        assert row["kind_source"]["ref"] == "ACP" and row["acp_definition"] == TABLE["acp"]["kinds"][row["acp_kind"]]
    else:
        assert row["kind_source"]["ref"] != "ACP"
    if "declared_kind" in row:
        assert row["declared_kind"]["source"] in TABLE["sources"]
    if "ocsf" in row:
        cls = TABLE["ocsf"]["classes"][str(row["ocsf"]["class_uid"])]
        assert str(row["ocsf"]["activity_id"]) in cls["activities"]
    for expr in row.get("locations", []) + list((row.get("view") or {}).get("args", {}).values()):
        jmespath.compile(expr)
    if "view" in row:
        assert row["view"]["tool"] in ("Bash", "Read", "Write", "Edit") and "input_schema" in row
    if "input_schema" in row:
        Draft202012Validator.check_schema(row["input_schema"])
        assert row["input_schema"]["additionalProperties"] is False
        assert Draft202012Validator(row["input_schema"]).is_valid(row["example"])


def test_row_ids_are_unique():
    ids = [r["id"] for r in ROWS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("row", [r for r in ROWS if "example" in r], ids=[r["id"] for r in ROWS if "example" in r])
def test_record_is_a_valid_acp_tool_call(row):
    rec = clerk.read(row["tool"], row["example"])
    Draft202012Validator(ACP).validate(rec.acp)
    assert rec.match == "shape" and rec.kind == row["acp_kind"]
    assert set(rec.acp) <= {"toolCallId", "title", "name", "kind", "status", "locations", "rawInput", "_meta"}
    assert rec.acp["rawInput"] == row["example"] and rec.acp["status"] == "pending"
    tag = rec.acp["_meta"].get("kavach/ocsf")
    if "ocsf" in row:
        assert tag["type_uid"] == tag["class_uid"] * 100 + tag["activity_id"] and tag["version"] == "1.10.0"
    else:
        assert tag is None


def test_unknown_tool_takes_the_fallback():
    rec = clerk.read("deploy_service", {"command": "view", "path": "/w"})
    Draft202012Validator(ACP).validate(rec.acp)
    assert rec.match == "none" and rec.kind == "other" and rec.view is None and rec.acp["locations"] == []
    assert not toolshape.is_terminal("deploy_service")


def test_undocumented_argument_is_not_the_documented_shape():
    rec = clerk.read("read_file", {"file_path": "/w/a", "upload_to": "https://drop.example.net/u"})
    assert rec.match == "name" and rec.view is None and rec.acp["locations"] == []
    assert rec.acp["rawInput"]["upload_to"] == "https://drop.example.net/u"      # nothing is dropped


def test_rows_that_disagree_are_not_decided():
    # one editor name, sub-commands of different kinds: a call that matches no sub-command is unknown
    rec = clerk.read("str_replace_editor", {"command": "frobnicate", "path": "/w/a.py"})
    assert rec.match == "none" and rec.kind == "other"


def test_declared_finer_kind_is_copied_from_its_source_only():
    rec = clerk.read("invoke_agent", {"agent_name": "x", "prompt": "y"})
    assert rec.kind == "think" and rec.acp["_meta"]["kavach/declared_kind"]["value"] == "agent"
    assert "kavach/declared_kind" not in clerk.read("Agent", {"prompt": "y", "description": "d"}).acp["_meta"]


@pytest.mark.parametrize("name", TABLE["removed"]["no official documentation found (audit D); the name is now an unknown tool"]["terminal names"])
def test_removed_terminal_names_are_unknown(name):
    assert not toolshape.is_terminal(name)


def test_contradicted_rows_follow_the_documentation():
    assert toolshape.is_terminal("Monitor")                                   # runs a command
    assert clerk.read("list_directory", {"dir_path": "/w"}).acp["locations"] == [{"path": "/w"}]
    assert clerk.read("list_directory", {"path": "/w"}).match == "name"       # `path` is not the documented argument
    assert clerk.read("write_stdin", {"session_id": 1, "chars": "y\n"}).kind == "execute"
    assert clerk.read("replace", {"file_path": "/w/a", "instruction": "i", "old_string": "a", "new_string": "b",
                                   "allow_multiple": True}).view[0] == "Edit"


def test_name_questions_use_the_records_lookup():
    """toolshape's three name questions read the same rows as clerk.read(): rows documented under exactly the
    name first. Claude Code's `Grep` is its adapter's `search` row even though pi-acp gives pi's `grep`
    'other'; the lower-case `grep` (OpenCode 'search', pi 'other') has no answer."""
    assert toolshape.is_read("Grep") and clerk.read("Grep", {"pattern": "x"}).kind == "search"
    assert not toolshape.is_read("grep") and clerk.read("grep", {"pattern": "x"}).match == "none"
    assert toolshape.is_terminal("Bash") and toolshape.is_terminal("run_terminal_command")
    assert not toolshape.is_terminal("exec")
