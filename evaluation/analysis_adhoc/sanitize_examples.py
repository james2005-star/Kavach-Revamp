"""Make sure no token-shaped string is stored in the repository.

    python evaluation/analysis_adhoc/sanitize_examples.py [registry.json ...]

For every example string in a registry file that a gitleaks rule would match, replace the string by a
recipe ({"join": [...]}, see kavach.rule_registry.build_example) whose parts are split inside each
match, so the stored text no longer has the token's shape while the built example is unchanged.
Idempotent. Reads the gitleaks config as data only.
"""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import scan_token_shapes as scan  # noqa: E402

RULES = None


def split_points(text):
    global RULES
    RULES = RULES or scan.rules()
    low = text.lower()
    cuts = set()
    for _rid, rx, kw in RULES:
        if kw and not any(k in low for k in kw):
            continue
        for m in rx.finditer(text):
            token = m.group(0)
            start = m.start() + (len(token) - len(token.lstrip()))
            # cut inside the fixed prefix, and every 6 characters after it, so no fragment keeps the shape
            cuts.update(range(start + 2, min(m.end(), start + 2 + 6 * 400), 6))
    import re
    for m in re.finditer(r"-----(?:BEGIN|END)[ A-Z0-9_-]{0,100}PRIVATE KEY", text):   # a key header or footer on its own
        cuts.add(m.start() + 8)
    return sorted(c for c in cuts if 0 < c < len(text))


def to_recipe(text):
    cuts = split_points(text)
    if not cuts:
        return text
    parts, last = [], 0
    for c in cuts:
        parts.append(text[last:c]); last = c
    parts.append(text[last:])
    return {"join": parts}


def walk(value):
    if isinstance(value, str):
        return to_recipe(value)
    if isinstance(value, dict):
        if set(value) == {"join"}:
            return value
        return {k: walk(v) for k, v in value.items()}
    if isinstance(value, list):
        return [walk(v) for v in value]
    return value


def sanitize_registry(path):
    doc = json.loads(Path(path).read_text())
    changed = 0
    for r in doc.get("rules", []):
        if "tests" in r:
            new = walk(r["tests"])
            changed += new != r["tests"]
            r["tests"] = new
    Path(path).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    return changed


if __name__ == "__main__":
    for f in sys.argv[1:] or [str(Path(__file__).resolve().parents[2] / "kavach/data/rule_registry.json")]:
        print(f, "entries changed:", sanitize_registry(f))


def sanitize_python(path):
    """In a Python source file, break every token-shaped literal into adjacent string literals
    ("ab" "cd" is the same string to Python, but the file no longer contains the token's shape).
    Only for tokens inside double-quoted literals, which is how this repository writes them."""
    import re
    global RULES
    RULES = RULES or scan.rules()
    text = Path(path).read_text()
    cuts = set()
    low = text.lower()
    for rid, rx, kw in RULES:
        if kw and not any(k in low for k in kw):
            continue
        if rid == "private-key":
            for m in re.finditer(r"-----(?:BEGIN|END)[ A-Z0-9_-]{0,100}PRIVATE KEY", text):
                cuts.add(m.start() + 8)
            continue
        for m in rx.finditer(text):
            token = m.group(0)
            start = m.start() + (len(token) - len(token.lstrip()))
            cuts.update(range(start + 2, m.end() - 1, 6))
    for c in sorted(cuts, reverse=True):
        text = text[:c] + '" "' + text[c:]
    Path(path).write_text(text)
    return len(cuts)
