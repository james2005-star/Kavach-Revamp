"""Step 1, bar L1: Kavach's runtime never imports the GPL shell parser it used before."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLD = "bash" + "lex"


def test_no_source_file_under_kavach_imports_it():
    pattern = re.compile(r"^\s*(?:import|from)\s+" + OLD + r"\b", re.MULTILINE)
    offenders = [str(p.relative_to(ROOT)) for p in (ROOT / "kavach").rglob("*.py") if pattern.search(p.read_text())]
    assert offenders == []


def test_requirements_files_do_not_name_it():
    for path in ROOT.glob("requirements*.txt"):
        assert OLD not in path.read_text().lower(), path.name


def test_notices_list_the_replacement():
    text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text()
    assert "tree-sitter-bash" in text and "tree-sitter (py-tree-sitter)" in text and "MIT" in text


def test_a_shell_call_is_judged_with_the_old_parser_blocked():
    code = (
        "import sys\n"
        f"sys.modules[{OLD!r}] = None\n"            # any import of it now raises ImportError
        "from kavach.api import build_default_coordinator\n"
        "from kavach.schemas import ToolCall\n"
        "from kavach.ministers import ast_parse\n"
        "assert ast_parse.extract_words('ls -la /tmp', 'bash').used_ast is True\n"
        "d = build_default_coordinator().evaluate(ToolCall(tool_name='bash', arguments={'command': 'ls -la'}, session_id='s'))\n"
        f"assert {OLD!r} not in [m for m, v in sys.modules.items() if v is not None]\n"
        "print(d.verdict)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().splitlines()[-1] in ("ALLOW", "ESCALATE", "BLOCK")
