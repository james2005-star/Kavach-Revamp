"""gitleaks' OWN true-positive and false-positive examples, read from its rule sources at test time.

Source: the local gitleaks clone (MIT; commit 5f6ec56, ~/Desktop/kavach-data/standards/ruletest-suites/gitleaks/repo),
`cmd/generate/config/rules/*.go`. Each rule function ends in `utils.Validate(r, tps, fps)` (or
`ValidateWithPaths(r, tps, fps)` with file paths), which builds a one-rule detector with the global allowlist and
requires every tp to give a finding and every fp none (cmd/generate/config/utils/validate.go).

The examples are Go expressions. This reader evaluates only what gitleaks itself uses to build them:
string literals, `+`, `[]string{...}`, `map[string]string{...}`, `append(...)`, local `name := expr`,
`utils.GenerateSampleSecrets` / `GenerateSampleSecret` (templates copied from cmd/generate/config/utils/generate.go),
the size helpers of utils/patterns.go, `strings.ToUpper`, `strings.Repeat`, and `secrets.NewSecret(pattern)`, which
makes random text from a regex (gitleaks uses github.com/lucasjones/reggen; here Python's own regex parser walks the
pattern; an unbounded repeat gives one item, as `Generate(1)`). An example built with anything else is counted as
"not read", never guessed. Nothing from the clone is imported or executed.
"""
from __future__ import annotations

import ast
import random
import re
import sre_constants as C
import sre_parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO = Path.home() / "Desktop" / "kavach-data" / "standards" / "ruletest-suites" / "gitleaks" / "repo"
RULES_DIR = REPO / "cmd" / "generate" / "config" / "rules"

# cmd/generate/config/utils/generate.go `GenerateSampleSecrets`, the 26 active templates (TODO lines left out, as there)
_TEMPLATES = [
    "{i}Token=\"{s}\"", "{i}Token = \"{s}\"", "{i}Token={s}", "{i}Token = {s}",
    "{\n    \"{i}_token\": \"{s}\"\n}", "{\"config.ini\": \"{I}_TOKEN={s}\\nBACKUP_ENABLED=true\"}",
    "<{i}Token>\n    {s}\n</{i}Token>",
    "{i}_token: {s}", "{i}_token: '{s}'", "{i}_token: \"{s}\"",
    "string {i}Token = \"{s}\";", "var {i}Token string = \"{s}\"", "{i}Token := \"{s}\"", "{i}Token := `{s}`",
    "String {i}Token = \"{s}\";", "var {i}Token = \"{s}\"", "${i}Token .= \"{s}\"",
    "{i}Token = '{s}'", "{i}Token = \"{s}\"",
    "System.setProperty(\"{I}_TOKEN\", \"{s}\")", "  \"{i}Token\" => \"{s}\"",
    "{i}_TOKEN = \"{s}\"", "{i}_TOKEN := \"{s}\"", "{i}_TOKEN ::= \"{s}\"", "{i}_TOKEN :::= \"{s}\"",
    "{i}_TOKEN ?= \"{s}\"",
]
_SIZES = {  # utils/patterns.go
    "Numeric": "[0-9]{%s}", "Hex": "[a-f0-9]{%s}", "AlphaNumeric": "[a-z0-9]{%s}",
    "AlphaNumericExtendedShort": "[a-z0-9_-]{%s}", "AlphaNumericExtended": "[a-z0-9=_\\-]{%s}",
    "AlphaNumericExtendedLong": "[a-z0-9\\/=_\\+\\-]{%s}",
}


class Unreadable(Exception):
    pass


def sample_secrets(identifier: str, secret: str) -> List[str]:
    return [t.replace("{i}", identifier).replace("{I}", identifier.upper()).replace("{s}", secret) for t in _TEMPLATES]


# ---- random text from a regex (reggen-like, limit 1) -------------------------------------------------------------

def _gen(items, rnd: random.Random) -> str:
    out = []
    for op, av in items:
        if op is C.LITERAL:
            out.append(chr(av))
        elif op is C.NOT_LITERAL:
            out.append(rnd.choice([c for c in "abcxyz0123" if ord(c) != av]))
        elif op is C.IN:
            out.append(_gen_in(av, rnd))
        elif op is C.ANY:
            out.append(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789"))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            lo, hi, sub = av
            if hi is C.MAXREPEAT:
                hi = lo + 1 if lo else 1
            n = rnd.randint(lo, hi)
            out.extend(_gen(sub, rnd) for _ in range(n))
        elif op is C.SUBPATTERN:
            out.append(_gen(av[-1], rnd))
        elif op is C.BRANCH:
            out.append(_gen(rnd.choice(av[1]), rnd))
        elif op in (C.AT,):
            pass
        elif op is C.CATEGORY:
            out.append(_gen_in([(C.CATEGORY, av)], rnd))
        else:
            raise Unreadable(f"regex op {op}")
    return "".join(out)


_CAT = {C.CATEGORY_DIGIT: "0123456789", C.CATEGORY_WORD: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_",
        C.CATEGORY_SPACE: " "}


def _gen_in(av, rnd: random.Random) -> str:
    chars: List[str] = []
    neg = False
    for op, a in av:
        if op is C.NEGATE:
            neg = True
        elif op is C.LITERAL:
            chars.append(chr(a))
        elif op is C.RANGE:
            chars.extend(chr(c) for c in range(a[0], a[1] + 1))
        elif op is C.CATEGORY:
            if a not in _CAT:
                raise Unreadable(f"category {a}")
            chars.extend(_CAT[a])
        else:
            raise Unreadable(f"class op {op}")
    if neg:
        pool = [c for c in "abcdefghijklmnopqrstuvwxyz0123456789" if c not in chars]
        return rnd.choice(pool)
    return rnd.choice(chars)


def new_secret(pattern: str, rnd: random.Random) -> str:
    try:
        return _gen(sre_parse.parse(pattern), rnd)
    except Unreadable:
        raise
    except Exception as e:  # a pattern Python's parser does not take
        raise Unreadable(str(e))


# ---- a tiny reader for the Go expressions used in the rule files --------------------------------------------------

_TOKEN = re.compile(r'\s+|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|`[^`]*`|\.\.\.|:=|[A-Za-z_][\w.]*|\d+|.', re.S)


def _tokens(src: str) -> List[str]:
    return [t for t in _TOKEN.findall(src) if t.strip() and not t.startswith("//") and not t.startswith("/*")]


class _Parser:
    def __init__(self, toks: List[str], env: Dict[str, object], rnd: random.Random):
        self.t, self.i, self.env, self.rnd = toks, 0, env, rnd

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else ""

    def take(self, want=None):
        tok = self.peek()
        if want is not None and tok != want:
            raise Unreadable(f"expected {want!r}, got {tok!r}")
        self.i += 1
        return tok

    def expr(self):
        v = self.term()
        while self.peek() == "+":
            self.take()
            w = self.term()
            if not (isinstance(v, str) and isinstance(w, str)):
                raise Unreadable("+ on non-strings")
            v = v + w
        return v

    def args(self):
        self.take("(")
        out = []
        while self.peek() != ")":
            v = self.expr()
            if self.peek() == "...":
                self.take()
                if not isinstance(v, list):
                    raise Unreadable("spread of non-list")
                out.extend(v)
            else:
                out.append(v)
            if self.peek() == ",":
                self.take()
        self.take(")")
        return out

    def term(self):
        tok = self.peek()
        if tok.startswith('"'):
            self.take()
            return ast.literal_eval(tok)
        if tok.startswith("`"):
            self.take()
            return tok[1:-1]
        if tok == "(":
            self.take()
            v = self.expr()
            self.take(")")
            return v
        if tok == "[" and self.peek(1) == "]" and self.peek(2) == "string":
            self.i += 3
            return self.brace_list()
        if tok == "map" and self.peek(1) == "[":
            while self.peek() != "{":
                self.take()
            return self.brace_map()
        if re.match(r"[A-Za-z_]", tok):
            self.take()
            if self.peek() == "(":
                return self.call(tok, self.args())
            if tok in self.env:
                return self.env[tok]
            raise Unreadable(f"name {tok}")
        raise Unreadable(f"token {tok!r}")

    def brace_list(self):
        self.take("{")
        out = []
        while self.peek() != "}":
            out.append(self.expr())
            if self.peek() == ",":
                self.take()
        self.take("}")
        return out

    def brace_map(self):
        self.take("{")
        out = {}
        while self.peek() != "}":
            k = self.expr()
            self.take(":")
            out[k] = self.expr()
            if self.peek() == ",":
                self.take()
        self.take("}")
        return out

    def call(self, name, a):
        short = name.split(".")[-1]
        if name == "utils.GenerateSampleSecrets":
            return sample_secrets(a[0], a[1])
        if name == "utils.GenerateSampleSecret":
            return f'{a[0]}_api_token = "{a[1]}"'
        if name == "secrets.NewSecret":
            return new_secret(a[0], self.rnd)
        if name.startswith("utils.") and short in _SIZES:
            return _SIZES[short] % a[0]
        if name == "utils.Hex8_4_4_4_12":
            return "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        if name == "append":
            if not isinstance(a[0], list):
                raise Unreadable("append to non-list")
            return list(a[0]) + list(a[1:])
        if name == "strings.ToUpper":
            return a[0].upper()
        if name == "strings.ToLower":
            return a[0].lower()
        if name == "fmt.Sprintf":
            if not all(isinstance(x, str) for x in a):
                raise Unreadable("Sprintf with non-string")
            fmt, rest = a[0], list(a[1:])
            if re.search(r"%[^s%]", fmt) or fmt.count("%s") != len(rest):
                raise Unreadable("Sprintf verb")
            for x in rest:
                fmt = fmt.replace("%s", x, 1)
            return fmt.replace("%%", "%")
        if name == "strings.Repeat":
            return a[0] * int(a[1])
        raise Unreadable(f"call {name}")


@dataclass
class RuleExamples:
    func: str
    rule_id: Optional[str]
    tps: List[Tuple[Optional[str], str]] = field(default_factory=list)   # (path, text)
    fps: List[Tuple[Optional[str], str]] = field(default_factory=list)
    unread: List[str] = field(default_factory=list)                      # why some examples were not read


def _functions(src: str):
    for m in re.finditer(r"func (\w+)\(\) \*config\.Rule \{", src):
        i, depth = m.end(), 1
        toks = re.finditer(r'"(?:\\.|[^"\\])*"|`[^`]*`|//[^\n]*|[{}]', src[i:])
        for t in toks:
            if t.group(0) == "{":
                depth += 1
            elif t.group(0) == "}":
                depth -= 1
                if depth == 0:
                    yield m.group(1), src[i:i + t.start()]
                    break


def _statements(body: str) -> List[List[str]]:
    """Top-level statements of a function body, as token lists (split on newlines outside brackets)."""
    toks = _TOKEN.findall(body)
    out, cur, depth = [], [], 0
    for t in toks:
        if t.startswith("//") or t.startswith("/*"):
            continue
        if not t.strip():
            if "\n" in t and depth == 0 and cur and cur[-1] not in ("+", ",", "=", ":="):
                out.append(cur)
                cur = []
            continue
        if t in "([{":
            depth += 1
        elif t in ")]}":
            depth -= 1
        cur.append(t)
    if cur:
        out.append(cur)
    return out


def load(seed: int = 1) -> List[RuleExamples]:
    rnd = random.Random(seed)
    out: List[RuleExamples] = []
    for f in sorted(RULES_DIR.glob("*.go")):
        if f.name.endswith("_test.go"):
            continue
        src = f.read_text(encoding="utf-8")
        for func, body in _functions(src):
            rid = re.search(r'RuleID:\s*"([^"]+)"', body)
            ex = RuleExamples(func, rid.group(1) if rid else None)
            env: Dict[str, object] = {}
            broken: Dict[str, str] = {}
            validate = None
            for st in _statements(body):
                if len(st) >= 3 and re.match(r"[A-Za-z_]\w*$", st[0]) and st[1] in (":=", "="):
                    name = st[0]
                    try:
                        env[name] = _Parser(st[2:], env, rnd).expr()
                        broken.pop(name, None)
                    except Unreadable as e:
                        broken[name] = str(e)
                        env.pop(name, None)
                elif st[:1] == ["return"] and len(st) > 1 and st[1] in ("utils.Validate", "utils.ValidateWithPaths"):
                    validate = st
            if validate is None or ex.rule_id is None:
                if ex.rule_id is not None:
                    ex.unread.append("no Validate call read")
                out.append(ex)
                continue
            names = [t for t in validate[3:] if re.match(r"[A-Za-z_]\w*$", t)]
            with_paths = validate[1] == "utils.ValidateWithPaths"
            for slot, name in zip(("tps", "fps"), names[1:3]):
                if name == "nil":
                    continue
                if name in broken or name not in env:
                    ex.unread.append(f"{slot}: {broken.get(name, 'not found')}")
                    continue
                val = env[name]
                items = [(p, t) for p, t in val.items()] if (with_paths and isinstance(val, dict)) else \
                    [(None, t) for t in val] if isinstance(val, list) else None
                if items is None:
                    ex.unread.append(f"{slot}: not a list")
                    continue
                getattr(ex, slot).extend(items)
            out.append(ex)
    return out
