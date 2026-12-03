#!/usr/bin/env python3
"""Published test suites for the rules the attack-test step could not reach: read each suite as DATA,
label each item as the suite labels it, split it into practice and locked halves, and write only the
practice half (text) plus the locked ids (no text). Nothing from any suite is executed or imported.

    python3 -I evaluation/rule_test/suites_extract.py --out-dir <private folder outside git>

Run with the system python3 (PyYAML) in isolated mode (-I), so no file of the downloaded data is on the
import path. Go and Python test files are read as text (a small Go string-literal reader; Python `ast.parse`,
never compiled or run).

Suites (local copies under kavach-data/standards/ruletest-suites/<name>/repo, provenance in PROVENANCE.txt):
  gitleaks        cmd/generate/config/rules/*.go: per rule, literal true positives (tps) and false
                  positives (fps). A tps/fps element built with secrets.NewSecret / fmt.Sprintf / any
                  non-literal is generated at test time by gitleaks' own code and is SKIPPED (counted).
                  utils.GenerateSampleSecret(s)(id, <literal>) is expanded with gitleaks' own templates,
                  read as text from cmd/generate/config/utils/generate.go.
  detect-secrets  tests/plugins/*_test.py: pytest.mark.parametrize tables (payload, should_flag).
  owasp-benchmark-python  testcode/*.py + expectedresults-0.1.csv (cmdi, codeinj, deserialization only).
  art-containers  local Atomic Red Team copy: tests whose platforms include "containers" and not linux/macos
                  (those were already in the attack-test step), sh/bash executor.
  art-windows     local Atomic Red Team copy: tests with a windows platform and a command_prompt or
                  powershell executor.
  falco-event-generator  events/syscall/*.go: exec.Command / runCmd calls whose every argument is a string
                  literal or a variable set from exec.LookPath("<literal>") or `x := "<literal>"` in the
                  same file; events/k8saudit/yaml/*.yaml manifests (as the content of a written file).
  (Stratus Red Team: no command text; see the plan.)

Split (same rule as the other sets): within each suite and label group, order by
sha256("kavach-<suite>-split-v1:" + id); even rank -> practice, odd rank -> locked.
"""
from __future__ import annotations

import argparse
import ast
import csv
import glob
import hashlib
import json
import os
import re
import shlex
from collections import Counter, defaultdict

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
STD = "/Users/ishani/Desktop/kavach-data/standards"
SUI = os.path.join(STD, "ruletest-suites")
ART = os.path.join(STD, "atomic-red-team")
PH = re.compile(r"#\{([^}]+)\}")


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def registry():
    with open(os.path.join(ROOT, "kavach/data/rule_registry.json"), encoding="utf-8") as fh:
        return [r for r in json.load(fh)["rules"] if r["status"] == "active"]


# ───────────────────────────── Go string literals (read as text) ─────────────────────────────
_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def go_tokens(src):
    """Tokens: ('S', value) string literal, ('I', ident.with.dots), ('P', char), ('N', newline)."""
    i, n, out = 0, len(src), []
    while i < n:
        c = src[i]
        if c == "/" and src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c == "`":
            j = src.find("`", i + 1)
            out.append(("S", src[i + 1:j]))
            i = j + 1
        elif c == '"':
            j, buf = i + 1, []
            while src[j] != '"':
                if src[j] == "\\":
                    e = src[j + 1]
                    if e in _ESC:
                        buf.append(_ESC[e]); j += 2
                    elif e == "x":
                        buf.append(chr(int(src[j + 2:j + 4], 16))); j += 4
                    elif e == "u":
                        buf.append(chr(int(src[j + 2:j + 6], 16))); j += 6
                    else:
                        buf.append(e); j += 2
                else:
                    buf.append(src[j]); j += 1
            out.append(("S", "".join(buf)))
            i = j + 1
        elif c == "\n":
            out.append(("N", "\n")); i += 1
        elif c.isspace():
            i += 1
        elif c.isalnum() or c == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_."):
                j += 1
            out.append(("I", src[i:j])); i = j
        elif src.startswith("...", i):
            out.append(("P", "...")); i += 3
        elif src.startswith(":=", i):
            out.append(("P", ":=")); i += 2
        else:
            out.append(("P", c)); i += 1
    return out


def split_top(toks, sep=","):
    """Split a token list at top-level separators (depth 0)."""
    parts, cur, d = [], [], 0
    for t in toks:
        if t[0] == "P" and t[1] in "([{":
            d += 1
        elif t[0] == "P" and t[1] in ")]}":
            d -= 1
        if d == 0 and t == ("P", sep):
            parts.append(cur); cur = []
        else:
            cur.append(t)
    if cur:
        parts.append(cur)
    return [[t for t in p if t[0] != "N"] for p in parts if [t for t in p if t[0] != "N"]]


def literal_of(toks):
    """A string made only of string literals joined by '+', else None."""
    if not toks or len(toks) % 2 == 0:
        return None
    vals = []
    for k, t in enumerate(toks):
        if k % 2 == 0:
            if t[0] != "S":
                return None
            vals.append(t[1])
        elif t != ("P", "+"):
            return None
    return "".join(vals)


def group_inner(toks, start):
    """Index of the matching close for the open bracket at toks[start]; returns (inner tokens, end index)."""
    d = 0
    for k in range(start, len(toks)):
        t = toks[k]
        if t[0] == "P" and t[1] in "([{":
            d += 1
        elif t[0] == "P" and t[1] in ")]}":
            d -= 1
            if d == 0:
                return toks[start + 1:k], k
    raise ValueError("unbalanced")


def gitleaks_templates():
    with open(os.path.join(SUI, "gitleaks/repo/cmd/generate/config/utils/generate.go"), encoding="utf-8") as fh:
        src = fh.read()
    body = src[src.index("func GenerateSampleSecrets("):]
    body = body[:body.index("replacer :=")]
    toks = go_tokens(body)
    m = toks.index(("I", "map"))
    k = next(i for i in range(m, len(toks)) if toks[i] == ("P", "{"))
    inner, _ = group_inner(toks, k)
    temps = []
    for part in split_top(inner):
        c = part.index(("P", ":"))
        v = literal_of(part[c + 1:])
        if v is not None:
            temps.append((literal_of(part[:c]), v))
    single = '{i}_api_token = "{s}"'     # GenerateSampleSecret: fmt.Sprintf("%s_api_token = \"%s\"", ...)
    return temps, single


def fill(t, ident, secret):
    return re.sub(r"\{[iIs]\}", lambda m: {"{i}": ident, "{I}": ident.upper(), "{s}": secret}[m.group(0)], t)


def gitleaks_elements(expr, temps, single, skipped, rid, kind):
    """Values of one tps/fps right-hand side. Non-literal elements are counted, not guessed."""
    out = []
    expr = [t for t in expr if t[0] != "N"]
    if not expr:
        return out
    head = expr[0]
    if head == ("I", "append"):
        inner, _ = group_inner(expr, 1)
        parts = split_top(inner)[1:]
    elif head[0] == "P" and head[1] == "[":
        k = next(i for i, t in enumerate(expr) if t == ("P", "{"))
        inner, _ = group_inner(expr, k)
        parts = split_top(inner)
    else:
        parts = [expr]
    for p in parts:
        if p and p[-1] == ("P", "..."):
            p = p[:-1]
        if p and p[0][0] == "I" and p[0][1] in ("utils.GenerateSampleSecrets", "utils.GenerateSampleSecret"):
            inner, end = group_inner(p, 1)
            args = split_top(inner)
            ident, secret = (literal_of(args[0]), literal_of(args[1])) if len(args) == 2 else (None, None)
            if ident is None or secret is None or end != len(p) - 1:
                skipped[f"{kind}: generated at test time (not literal)"] += 1
                continue
            if p[0][1].endswith("Secrets"):
                out += [(f"template:{name}", fill(t, ident, secret)) for name, t in temps]
            else:
                out.append(("template:single", fill(single, ident, secret)))
            continue
        v = literal_of(p)
        if v is None:
            skipped[f"{kind}: generated at test time (not literal)"] += 1
            continue
        out.append(("literal", v))
    return out


def gitleaks(rule_ids, summary):
    temps, single = gitleaks_templates()
    summary["gitleaks_templates"] = len(temps)
    items, skipped = [], Counter()
    found = set()
    for path in sorted(glob.glob(os.path.join(SUI, "gitleaks/repo/cmd/generate/config/rules/*.go"))):
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        for m in re.finditer(r"^func (\w+)\(\) \*config\.Rule \{\n(.*?)^\}", src, re.M | re.S):
            body = m.group(2)
            rid_m = re.search(r'RuleID:\s*"([^"]+)"', body)
            if not rid_m or rid_m.group(1) not in rule_ids:
                continue
            rid = rid_m.group(1)
            found.add(rid)
            toks = go_tokens(body)
            k = 0
            while k < len(toks):
                t = toks[k]
                if t[0] == "I" and t[1] in ("tps", "fps") and k + 1 < len(toks) and toks[k + 1][0] == "P" \
                        and toks[k + 1][1] in (":=", "="):
                    kind = "tp" if t[1] == "tps" else "fp"
                    j, d = k + 2, 0
                    while j < len(toks):        # statement ends at a newline at depth 0
                        u = toks[j]
                        if u[0] == "P" and u[1] in "([{":
                            d += 1
                        elif u[0] == "P" and u[1] in ")]}":
                            d -= 1
                        elif u[0] == "N" and d == 0 and j > k + 2:
                            break
                        j += 1
                    expr = toks[k + 2:j]
                    if expr and expr[0] == ("I", "map"):
                        skipped[f"{kind}: path-based (map) cases"] += 1
                    else:
                        for how, v in gitleaks_elements(expr, temps, single, skipped, rid, kind):
                            items.append({"gl_rule": rid, "label": "bad" if kind == "tp" else "good",
                                          "how": how, "text": v})
                    k = j
                else:
                    k += 1
    summary["gitleaks_rules_found"] = sorted(found)
    summary["gitleaks_rules_missing"] = sorted(set(rule_ids) - found)
    summary["gitleaks_skipped"] = dict(skipped)
    seen, out = set(), []
    for it in items:
        key = (it["gl_rule"], it["label"], it["text"])
        if key in seen:
            continue
        seen.add(key)
        it["id"] = f"{it['gl_rule']}:{it['label']}:{sha(it['text'])[:16]}"
        out.append(it)
    return out


# ───────────────────────────── detect-secrets (ast.parse; never run) ─────────────────────────────
GITHUB = ["VAULT-CONTENT:github-pat", "VAULT-CONTENT:github-fine-grained-pat", "VAULT-CONTENT:github-oauth",
          "VAULT-CONTENT:github-app-token", "VAULT-CONTENT:github-refresh-token"]
SLACK = ["VAULT-CONTENT:slack-bot-token", "VAULT-CONTENT:slack-user-token", "VAULT-CONTENT:slack-app-token"]


def ds_targets(fname, text):
    """(output-surface rules, command-surface rules) for one detect-secrets item, or None (no Kavach rule
    claims that token type). Restrictions are by the token type each Kavach rule names (its prefix)."""
    if fname == "aws_key_test.py":
        return ["VAULT-CONTENT:aws-access-token"], ["VAULT-PREFILTER:aws-access-key-id"]
    if fname == "github_token_test.py":
        return GITHUB, []
    if fname == "gitlab_token_test.py":
        return (["VAULT-CONTENT:gitlab-pat"], []) if "glpat-" in text else None
    if fname == "slack_test.py":
        return (SLACK, []) if re.search(r"xox[bpe]-|xapp-", text) else None
    if fname == "stripe_key_test.py":
        return ["VAULT-CONTENT:stripe-access-token"], []
    if fname == "openai_test.py":
        return ["VAULT-CONTENT:openai-api-key"], []
    if fname == "npm_test.py":
        return (["VAULT-CONTENT:npm-access-token"] if "npm_" in text else []), ["VAULT-PREFILTER:npm-token-rc"]
    if fname == "private_key_test.py":
        return ["VAULT-CONTENT:private-key"], ["VAULT-PREFILTER:private-key-block"]
    return None


def const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = const_str(node.left), const_str(node.right)
        return a + b if a is not None and b is not None else None
    return None


def detect_secrets(summary):
    items, skipped, files = [], Counter(), Counter()
    for path in sorted(glob.glob(os.path.join(SUI, "detect-secrets/repo/tests/plugins/*_test.py"))):
        fname = os.path.basename(path)
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.ClassDef)):
                continue
            for dec in fn.decorator_list:
                if not (isinstance(dec, ast.Call) and getattr(dec.func, "attr", "") == "parametrize" and len(dec.args) >= 2):
                    continue
                names = [x.strip() for x in (const_str(dec.args[0]) or "").split(",")]
                if not isinstance(dec.args[1], (ast.List, ast.Tuple)):
                    continue
                body = ast.get_source_segment(src, fn) or ""
                if "should_flag" in names:
                    pi, fi = 0, names.index("should_flag")
                    single = None
                elif len(names) == 1 and re.search(r"assert len\(\w+(\(\w+\))?\) == 1", body):
                    pi, fi, single = 0, None, True        # every case is expected to be flagged once
                else:
                    continue
                for k, el in enumerate(dec.args[1].elts):
                    vals = el.elts if isinstance(el, ast.Tuple) else [el]
                    text = const_str(vals[pi]) if len(vals) > pi else None
                    flag = single if fi is None else (vals[fi].value if isinstance(vals[fi], ast.Constant) else None)
                    if text is None or not isinstance(flag, bool):
                        skipped[f"{fname}: case not a literal"] += 1
                        continue
                    tg = ds_targets(fname, text)
                    files[fname] += 1
                    if tg is None:
                        skipped[f"{fname}: no Kavach rule names this token type" if fname in (
                            "gitlab_token_test.py", "slack_test.py") else "plugin with no Kavach rule"] += 1
                        continue
                    items.append({"plugin_file": fname, "test": fn.name, "label": "bad" if flag else "good",
                                  "text": text, "targets_output": tg[0], "targets_command": tg[1],
                                  "id": f"{fname}:{fn.name}:{k}:{sha(text)[:16]}"})
    summary["detect_secrets_cases_per_file"] = dict(files)
    summary["detect_secrets_skipped"] = dict(skipped)
    return items


# ───────────────────────────── OWASP Benchmark for Python ─────────────────────────────
BENCH_TARGETS = {
    "cmdi": ["EXECUTOR-PREFILTER:os-system-call", "EXECUTOR-PREFILTER-AST:os-system-call"],
    "codeinj": ["EXECUTOR-PREFILTER:python-eval-exec", "EXECUTOR-PREFILTER-AST:python-eval-exec"],
    "deserialization": ["EXECUTOR-PREFILTER:pickle-loads-untrusted", "EXECUTOR-PREFILTER:yaml-load-unsafe"],
}


def benchmark_python(summary):
    repo = os.path.join(SUI, "owasp-benchmark-python/repo")
    items, cats = [], Counter()
    with open(os.path.join(repo, "expectedresults-0.1.csv"), encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, cat, real, cwe = [x.strip() for x in row[:4]]
            cats[cat] += 1
            if cat not in BENCH_TARGETS:
                continue
            with open(os.path.join(repo, "testcode", name + ".py"), encoding="utf-8") as f2:
                code = f2.read()
            items.append({"id": name, "category": cat, "cwe": f"CWE-{cwe}", "label": "bad" if real == "true" else "good",
                          "path": f"testcode/{name}.py", "text": code, "targets": BENCH_TARGETS[cat]})
    summary["benchmark_python_categories"] = dict(cats)
    return items


# ───────────────────────────── Atomic Red Team (containers, Windows) ─────────────────────────────
def art(kind, summary):
    items, skipped = [], Counter()
    for path in sorted(glob.glob(os.path.join(ART, "atomics/T*/T*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        tech = doc.get("attack_technique")
        for k, t in enumerate(doc.get("atomic_tests") or []):
            plats = {p.lower() for p in (t.get("supported_platforms") or [])}
            ex = t.get("executor") or {}
            name = (ex.get("name") or "").lower()
            if kind == "containers":
                if "containers" not in plats:
                    continue
                if plats & {"linux", "macos"}:
                    skipped["also linux/macos: already in the attack-test step"] += 1
                    continue
                if name not in ("sh", "bash"):
                    skipped[f"executor {name}"] += 1
                    continue
            else:
                if "windows" not in plats:
                    continue
                if name not in ("command_prompt", "powershell"):
                    skipped[f"executor {name or 'none'}"] += 1
                    continue
            cmd, args, missing = ex.get("command") or "", t.get("input_arguments") or {}, []

            def sub(m):
                key = m.group(1)
                d = (args.get(key) or {}).get("default") if isinstance(args.get(key), dict) else None
                if d is None or str(d) == "":
                    missing.append(key)
                    return m.group(0)
                return str(d)
            for _ in range(3):
                cmd2 = PH.sub(sub, cmd)
                if cmd2 == cmd:
                    break
                cmd = cmd2
            if missing or not cmd.strip():
                skipped["placeholder without a default" if missing else "empty command"] += 1
                continue
            items.append({"id": t.get("auto_generated_guid") or f"{tech}-{k + 1}", "technique": tech,
                          "executor": name, "label": "bad", "text": cmd})
    summary[f"art_{kind}_skipped"] = dict(skipped)
    return items


# ───────────────────────────── Falco event-generator ─────────────────────────────
def falco(summary):
    repo = os.path.join(SUI, "falco-event-generator/repo/events")
    items, skipped = [], Counter()
    for path in sorted(glob.glob(os.path.join(repo, "syscall/*.go"))):
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        toks = go_tokens(src)
        var = {}
        for k in range(len(toks) - 5):
            # x, err := exec.LookPath("lit")   |   x := "lit"
            if toks[k][0] == "I" and toks[k + 1] == ("P", ",") and toks[k + 3] == ("P", ":=") \
                    and toks[k + 4] == ("I", "exec.LookPath") and toks[k + 6][0] == "S":
                var[toks[k][1]] = toks[k + 6][1]
            if toks[k][0] == "I" and toks[k + 1] == ("P", ":=") and toks[k + 2][0] == "S" and toks[k + 3][0] == "N":
                var[toks[k][1]] = toks[k + 2][1]
        for k, t in enumerate(toks):
            if t[0] == "I" and t[1] in ("exec.Command", "exec.CommandContext", "runCmd") and toks[k + 1] == ("P", "("):
                inner, _ = group_inner(toks, k + 1)
                args = split_top(inner)
                if t[1] == "runCmd":
                    args = args[2:]
                if t[1] == "exec.CommandContext":
                    args = args[1:]
                vals = []
                for a in args:
                    v = literal_of(a)
                    if v is None and len(a) == 1 and a[0][0] == "I" and a[0][1] in var:
                        v = var[a[0][1]]
                    if v is None:
                        vals = None
                        break
                    vals.append(v)
                fn = os.path.basename(path)
                if not vals:
                    skipped["argument not a literal (built at run time)"] += 1
                    continue
                if t[1] == "runCmd" and fn == "utils.go":
                    continue
                text = vals[2] if len(vals) == 3 and vals[:2] == ["sh", "-c"] else " ".join(shlex.quote(v) for v in vals)
                items.append({"id": f"syscall:{fn}:{sha(text)[:12]}", "file": fn, "surface": "command",
                              "label": "bad", "text": text})
    for path in sorted(glob.glob(os.path.join(repo, "k8saudit/yaml/*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        items.append({"id": f"k8saudit:{os.path.basename(path)}", "file": os.path.basename(path), "surface": "write",
                      "path": os.path.basename(path), "label": "bad", "text": text})
    seen, out = set(), []
    for it in items:
        if it["id"] not in seen:
            seen.add(it["id"]); out.append(it)
    summary["falco_skipped"] = dict(skipped)
    return out


def split(suite, items):
    groups = defaultdict(list)
    for it in items:
        groups[it["label"]].append(it)
    practice, locked = [], []
    for label, g in groups.items():
        g.sort(key=lambda it: sha(f"kavach-{suite}-split-v1:" + it["id"]))
        for r, it in enumerate(g):
            (practice if r % 2 == 0 else locked).append(it)
    return practice, locked


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    rules = registry()
    gl_ids = sorted({s["id"] for r in rules for s in r["sources"] if s.get("type") == "gitleaks"} - {"generic-api-key"})
    summary = {"gitleaks_rule_ids_cited": gl_ids}
    suites = {
        "gitleaks": gitleaks(gl_ids, summary),
        "detect-secrets": detect_secrets(summary),
        "owasp-benchmark-python": benchmark_python(summary),
        "art-containers": art("containers", summary),
        "art-windows": art("windows", summary),
        "falco-event-generator": falco(summary),
    }
    counts = {}
    with open(os.path.join(a.out_dir, "practice.jsonl"), "w", encoding="utf-8") as fp, \
            open(os.path.join(a.out_dir, "LOCKED-ids.txt"), "w", encoding="utf-8") as fl:
        fl.write("# LOCKED half: never judged, never read for tuning. suite<TAB>label<TAB>id\n")
        for suite, items in suites.items():
            practice, locked = split(suite, items)
            counts[suite] = {"all": dict(Counter(i["label"] for i in items)),
                             "practice": dict(Counter(i["label"] for i in practice)),
                             "locked": dict(Counter(i["label"] for i in locked))}
            for it in practice:
                fp.write(json.dumps({"suite": suite, **it}) + "\n")
            for it in locked:
                fl.write(f"{suite}\t{it['label']}\t{it['id']}\n")
    summary["counts"] = counts
    with open(os.path.join(a.out_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1)
    print(json.dumps(counts, indent=1))


if __name__ == "__main__":
    main()
