"""Scan for token-shaped strings with the regexes of the gitleaks default config (data only).

    python evaluation/analysis_adhoc/scan_token_shapes.py tree            # every tracked file at HEAD
    python evaluation/analysis_adhoc/scan_token_shapes.py range A..B      # lines ADDED by each commit in the range

Uses every gitleaks rule whose regex compiles in Python, except `generic-api-key` (a keyword-plus-value
rule that gitleaks itself only applies together with entropy and allow-lists; it is reported
separately with --generic). As in gitleaks, a rule is run only on text that contains one of its keywords. gitleaks' entropy thresholds and allow-lists are NOT applied, so this scan
is stricter than gitleaks. Prints file, line number, rule id and a masked match. Exit code 1 on any hit.
"""
import re, subprocess, sys, warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import standards  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def rules(generic=False):
    out = []
    for rid, g in standards.gitleaks().items():
        if not g["regex"] or (rid == "generic-api-key") != generic:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                kws = re.search(r"^keywords = \[(.*?)\]", g["text"], re.M | re.S)
                kw = [k.lower() for k in re.findall(r'"((?:[^"\\]|\\.)*)"', kws.group(1))] if kws else []
                out.append((rid, re.compile(g["regex"]), kw))
        except Exception:
            pass
    return out


def scan_text(text, where, rs):
    hits = []
    low = text.lower()
    for rid, rx, kw in rs:
        if kw and not any(k in low for k in kw):     # gitleaks' own pre-filter: a rule runs only where a keyword occurs
            continue
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            s = m.group(0).strip()
            hits.append((where, line, rid, s[:6] + "…" + f"({len(s)} chars)"))
    return hits


def main():
    rs = rules("--generic" in sys.argv)
    hits = []
    if sys.argv[1] == "tree":
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split("\n")
        for f in files:
            p = ROOT / f
            if not f or not p.is_file() or p.stat().st_size > 5_000_000 or p.suffix in (".png", ".pdf", ".pptx", ".docx", ".zip", ".vsix", ".jpg"):
                continue
            try:
                hits += scan_text(p.read_text(errors="strict"), f, rs)
            except UnicodeDecodeError:
                continue
    else:
        commits = subprocess.run(["git", "rev-list", "--reverse", sys.argv[2]], cwd=ROOT, capture_output=True, text=True).stdout.split()
        for c in commits:
            diff = subprocess.run(["git", "show", "--format=", "--unified=0", "--no-color", c], cwd=ROOT, capture_output=True,
                                  text=True, errors="replace").stdout
            cur, added = None, {}
            for line in diff.split("\n"):
                if line.startswith("+++ b/"):
                    cur = line[6:]
                elif line.startswith("+") and not line.startswith("+++") and cur:
                    added.setdefault(cur, []).append(line[1:])
            for f, lines in added.items():
                hits += scan_text("\n".join(lines), f"{c[:7]}:{f}", rs)
    for h in hits:
        print(*h, sep="\t")
    print(f"{len(rs)} rules, {len(hits)} hits")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
