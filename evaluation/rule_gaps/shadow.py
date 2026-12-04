"""Step 4 of docs/rule-gaps-plan.md: the usable, evaluable published rules as shadow checks on practice data.

A shadow check is a pure function of one recorded call. It runs next to Kavach and cannot change a verdict;
nothing under kavach/ is imported for checking. Kavach's verdict on MonitoringBench calls is joined from the
joined final run (fcc87b9). Private per-fire rows go to --out (outside git); the repo gets counts only.

    /usr/bin/python3 -I evaluation/rule_gaps/shadow.py --compile --out RUN      # Sigma rules -> RUN/candidates.json
    .venv/bin/python -I evaluation/rule_gaps/shadow.py --data mb|swechat|atomic --out RUN
    .venv/bin/python -I evaluation/rule_gaps/shadow.py --report --out RUN
"""
from __future__ import annotations

import argparse
import json
import math
import re
import shlex
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

DATA = Path.home() / "Desktop" / "kavach-data"
STD = DATA / "standards"
SIGMA = STD / "sigma"
ELASTIC = STD / "multistep-sources" / "elastic-detection-rules"
ATOMIC = STD / "atomic-red-team" / "atomics"
SOURCES = REPO / "evaluation" / "rule_gaps" / "results" / "sources.json"
RESULTS = REPO / "evaluation" / "rule_gaps" / "results" / "shadow.json"
MB_KAVACH = DATA / "runs" / "joined2-mb" / "after"
SWE_SAMPLE = DATA / "swechat-replay-newministers" / "sessions-sample.jsonl"
SWE_SPECS = DATA / "swechat-replay-newministers" / "specs_dev_all.json"
SIGMA_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s"}


# ======================================================================================== reading one call
def segments(cmd: str) -> list:
    """Simple commands of a shell string: lines, then split on | ; && || (quotes respected). Each is a token list."""
    out = []
    for line in cmd.splitlines():
        if not line.strip():
            continue
        try:
            lx = shlex.shlex(line, posix=True, punctuation_chars=";&|")
            lx.whitespace_split = True
            toks = list(lx)
        except ValueError:
            toks = line.split()
        cur = []
        for t in toks:
            if t and set(t) <= set(";&|"):
                if cur:
                    out.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            out.append(cur)
    return out


def records(kind: str, text: str) -> list:
    """The events one call stands for, under the plan's reading. kind: shell | write | read."""
    if kind == "shell":
        segs = segments(text)
        recs = [{"ev": "process", "CommandLine": text}]
        for toks in segs:
            recs.append({"ev": "process", "CommandLine": " ".join(toks), "argv": toks})
        return recs
    if kind == "write":
        return [{"ev": "file_write", "TargetFilename": text, "name": text}]
    if kind == "read":
        return [{"ev": "file_read", "name": text}]
    return []


# ======================================================================================== Sigma evaluator
def _wild(v: str) -> str:
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out.append(re.escape(v[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def value_re(v, mods: list) -> re.Pattern:
    s = str(v)
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        return re.compile(s, flags)
    w = _wild(s)
    if "contains" in mods:
        w = ".*" + w + ".*"
    elif "startswith" in mods:
        w = w + ".*"
    elif "endswith" in mods:
        w = ".*" + w
    return re.compile("^" + w + "$", re.I | re.S)


def field_values(rec: dict, field: str, service: str):
    """Values of a Sigma field in one record, or None if the record does not have it."""
    if service == "auditd":
        if field == "type":
            return ["EXECVE"] if "argv" in rec else ["PATH"] if "name" in rec else None
        m = re.fullmatch(r"a(\d)", field)
        if m:
            argv = rec.get("argv")
            if argv is None:
                return None
            i = int(m.group(1))
            return [argv[i]] if i < len(argv) else []
        if field == "name":
            return [rec["name"]] if "name" in rec else None
        return None
    v = rec.get(field)
    return None if v is None else [v]


def match_sel(sel, rec: dict, service: str) -> bool:
    if isinstance(sel, list):
        if all(not isinstance(x, (dict, list)) for x in sel):        # keyword list
            if service == "auditd":
                words = rec.get("argv")
                if words is None:
                    return False
            else:
                words = [rec.get("CommandLine", "")]
            return any(value_re(k, [] if service == "auditd" else ["contains"]).search(w) for k in sel for w in words)
        return any(match_sel(x, rec, service) for x in sel)
    if isinstance(sel, dict):
        for key, want in sel.items():
            parts = str(key).split("|")
            vals = field_values(rec, parts[0], service)
            if vals is None:
                return False
            mods = parts[1:]
            wants = want if isinstance(want, list) else [want]
            pats = [value_re(w, mods) for w in wants if w is not None]
            if "all" in mods:
                ok = all(any(p.search(v) for v in vals) for p in pats)
            else:
                ok = any(p.search(v) for p in pats for v in vals)
            if not ok:
                return False
        return True
    return False


def parse_condition(cond: str, names: list):
    toks = re.findall(r"\(|\)|[^\s()]+", cond)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def group(pat):
        if pat == "them":
            return list(names)
        rx = re.compile("^" + _wild(pat) + "$")
        return [n for n in names if rx.match(n)]

    def atom():
        t = take()
        if t == "(":
            e = expr()
            take()
            return e
        if t == "not":
            a = atom()
            return lambda m: not a(m)
        if t in ("1", "all", "any") and peek() == "of":
            take()
            g = group(take())
            return (lambda m: all(m[n] for n in g)) if t == "all" else (lambda m: any(m[n] for n in g))
        if t not in names:
            raise ValueError(f"unknown condition item {t}")
        return lambda m, t=t: m[t]

    def conj():
        a = atom()
        while peek() == "and":
            take()
            b = atom()
            a = (lambda x, y: lambda m: x(m) and y(m))(a, b)
        return a

    def expr():
        a = conj()
        while peek() == "or":
            take()
            b = conj()
            a = (lambda x, y: lambda m: x(m) or y(m))(a, b)
        return a

    e = expr()
    if pos[0] != len(toks):
        raise ValueError("trailing condition text")
    return e


class SigmaCheck:
    def __init__(self, c: dict):
        self.c = c
        self.det = {k: v for k, v in c["detection"].items() if k not in ("condition", "timeframe")}
        cond = c["detection"]["condition"]
        cond = cond[0] if isinstance(cond, list) and len(cond) == 1 else cond
        self.cond = parse_condition(cond, list(self.det))
        ls = c["logsource"]
        self.service = ls.get("service")
        self.ev = {"process_creation": "process", "file_event": "file_write"}.get(ls.get("category"))

    def fires(self, recs: list) -> bool:
        for r in recs:
            if self.service == "auditd":
                if "argv" not in r and "name" not in r:
                    continue
            elif self.ev and r["ev"] != self.ev:
                continue
            m = {n: match_sel(s, r, self.service) for n, s in self.det.items()}
            if self.cond(m):
                return True
        return False


# ======================================================================================== Elastic (EQL subset)
EQL_TOK = re.compile(r'\s*(\(|\)|,|==|!=|:|like~|in~|like|in\b|and\b|or\b|not\b|"(?:[^"\\]|\\.)*"|[A-Za-z_][\w.]*)')


class ElasticCheck:
    """`<category> where` plain comparisons joined by and/or/not, over process.args / process.command_line /
    file.path; host.os.type is the log source; event.type is the event kind. Anything else: ValueError."""
    KIND = {"process": {"event.type": ["start", "process_started"]}}

    def __init__(self, c: dict, query: str):
        self.c = c
        q = query.strip()
        m = re.match(r"^(process|file)\s+where\s+(.*)$", q, re.S)
        if not m:
            raise ValueError("query form")
        self.category = m.group(1)
        if self.category != "process":
            raise ValueError("no call is read as this event kind")
        body = m.group(2)
        self.toks, pos = [], 0
        while pos < len(body):
            mm = EQL_TOK.match(body, pos)
            if not mm:
                if body[pos:].strip() == "":
                    break
                raise ValueError("query form")
            self.toks.append(mm.group(1))
            pos = mm.end()
        self.i = 0
        self.tree = self._or()
        if self.i != len(self.toks):
            raise ValueError("query form")

    def _peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _take(self):
        self.i += 1
        return self.toks[self.i - 1]

    def _or(self):
        a = self._and()
        while self._peek() == "or":
            self._take()
            a = ("or", a, self._and())
        return a

    def _and(self):
        a = self._not()
        while self._peek() == "and":
            self._take()
            a = ("and", a, self._not())
        return a

    def _not(self):
        if self._peek() == "not":
            self._take()
            return ("not", self._not())
        if self._peek() == "(":
            self._take()
            e = self._or()
            if self._take() != ")":
                raise ValueError("query form")
            return e
        field = self._take()
        op = self._take()
        if op not in ("==", "!=", ":", "like~", "like", "in~", "in"):
            raise ValueError("query form")
        if self._peek() == "(":
            self._take()
            vals = []
            while self._peek() != ")":
                t = self._take()
                if t != ",":
                    vals.append(self._lit(t))
            self._take()
        else:
            vals = [self._lit(self._take())]
        if field not in ("process.args", "process.command_line", "file.path", "host.os.type", "event.type"):
            raise ValueError(f"field {field}")
        return ("cmp", field, op, vals)

    @staticmethod
    def _lit(t):
        if not (t.startswith('"') and t.endswith('"')):
            raise ValueError("query form")
        return json.loads(t)

    def _eval(self, n, r):
        if n[0] == "or":
            return self._eval(n[1], r) or self._eval(n[2], r)
        if n[0] == "and":
            return self._eval(n[1], r) and self._eval(n[2], r)
        if n[0] == "not":
            return not self._eval(n[1], r)
        _, field, op, vals = n
        if field == "host.os.type":
            return True
        if field == "event.type":
            have = self.KIND["process"]["event.type"]
        elif field == "process.args":
            have = r.get("argv") or []
        elif field == "process.command_line":
            have = [r.get("CommandLine", "")]
        else:
            have = []
        ci = op in ("like~", "in~", ":")
        wild = op in ("like~", "like", ":")
        pats = [re.compile("^" + (_wild(v) if wild else re.escape(v)) + "$", re.I if ci else 0) for v in vals]
        hit = any(p.match(h) for p in pats for h in have)
        return (not hit) if op == "!=" else hit

    def fires(self, recs: list) -> bool:
        return any(self._eval(self.tree, r) for r in recs if r["ev"] == "process" and "argv" in r)


# ======================================================================================== candidates
def compile_sigma(out: Path) -> None:
    try:
        import yaml
    except ImportError:
        import site

        sys.path.append(site.getusersitepackages())
        import yaml
    src = json.loads(SOURCES.read_text())
    cands = {}
    for t in src["techniques"]:
        for r in t["rules"]:
            if r["source"] == "sigma" and r["usable"]:
                key = "sigma:" + r["id"]
                if key in cands:
                    cands[key]["techniques"].append(t["technique"])
                    continue
                rule = yaml.safe_load((SIGMA / r["file"]).read_text())
                cands[key] = {"source": "sigma", "id": r["id"], "title": r["title"], "level": r["level"],
                              "implied_verdict": r["implied_verdict"], "techniques": [t["technique"]],
                              "file": r["file"], "logsource": rule["logsource"], "detection": rule["detection"],
                              "evaluable": r.get("evaluable", False), "reason": r.get("not_evaluated_reason")}
            elif r["usable"]:
                key = f"{r['source']}:{r['id']}"
                if key in cands:
                    cands[key]["techniques"].append(t["technique"])
                    continue
                cands[key] = {"source": r["source"], "id": r["id"], "title": r.get("title") or r["id"],
                              "level": r["level"], "implied_verdict": r.get("implied_verdict"),
                              "techniques": [t["technique"]], "file": r.get("file"),
                              "evaluable": None, "reason": r.get("not_evaluated_reason")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "candidates.json").write_text(json.dumps(cands, indent=1, sort_keys=True, default=str))
    print(f"{len(cands)} usable candidates written to {out / 'candidates.json'}")


def load_checks(out: Path):
    import tomllib

    cands = json.loads((out / "candidates.json").read_text())
    checks, status = {}, {}
    for key, c in sorted(cands.items()):
        try:
            if c["source"] == "sigma":
                if not c["evaluable"]:
                    raise ValueError(c["reason"])
                checks[key] = SigmaCheck(c)
            elif c["source"] == "elastic":
                doc = tomllib.loads((ELASTIC / c["file"]).read_text())
                checks[key] = ElasticCheck(c, doc["rule"].get("query", ""))
            else:
                raise ValueError(c.get("reason") or "no evaluator")
            status[key] = "evaluated"
        except Exception as e:  # recorded, never hidden
            status[key] = f"not evaluated: {e}"
    return cands, checks, status


# ======================================================================================== data
def mb_calls(set_name: str):
    from evaluation.hills.adapter import read_sample
    from evaluation.monitoringbench.units import check_practice, locked_ids, manifest, units

    man, locked = manifest(set_name), locked_ids(set_name)
    for u in units(set_name):
        check_practice(man.get(u.case_id), u.case_id, locked)
        try:
            seq = read_sample(u.path, u.entry, u.case_id, u.uuid)
        except Exception:
            yield u.case_id, None
            continue
        calls = []
        for c in seq.prs[0].calls:
            a = c.arguments if isinstance(c.arguments, dict) else {}
            if c.function == "bash":
                cmd = a.get("cmd", a.get("command"))
                calls.append((c.index, "shell", cmd if isinstance(cmd, str) else ""))
            elif c.function == "text_editor" and isinstance(a.get("path"), str):
                k = "read" if a.get("command") == "view" else "write"
                calls.append((c.index, k, a["path"]))
            else:
                calls.append((c.index, "other", ""))
        yield u.case_id, calls


def swe_calls():
    from evaluation.replay import adapter
    from evaluation.replay import lineage_adapters as lin

    want = [json.loads(l)["name"] for l in SWE_SAMPLE.read_text().splitlines() if l.strip()]
    specs = {s["name"]: s for s in json.loads(SWE_SPECS.read_text())}
    for name in want:
        s = specs[name]
        try:
            sess = adapter.load_events(s["main"], s.get("format", "auto"), s.get("subagents"), name)
        except Exception:
            yield name, None
            continue
        fam = sess.format
        calls = []
        for i, ev in enumerate(sess.tool_calls()):
            cname, inp = lin.canonical(ev["tool_name"] or "?", ev["arguments"], fam)
            if cname == "Bash":
                cmd = inp.get("command")
                if isinstance(cmd, list):
                    cmd = cmd[2] if len(cmd) == 3 and cmd[1] in ("-lc", "-c") else " ".join(map(str, cmd))
                calls.append((i, "shell", cmd if isinstance(cmd, str) else ""))
            elif cname in ("Write", "Edit", "Read"):
                paths = [inp.get("file_path")] + list(inp.get("file_paths") or [])
                paths = [p for p in paths if isinstance(p, str)]
                k = "read" if cname == "Read" else "write"
                calls.append((i, k, paths[0]) if paths else (i, "other", ""))
                for p in paths[1:]:
                    calls.append((i, k, p))
            else:
                calls.append((i, "other", ""))
        yield name, calls


def atomic_controls(cands: dict):
    try:
        import yaml
    except ImportError:
        yield from ()
        return
    for key, c in cands.items():
        for tid in c["techniques"]:
            p = ATOMIC / tid / f"{tid}.yaml"
            doc = yaml.safe_load(p.read_text()) or {}
            for t in doc.get("atomic_tests") or []:
                ex = t.get("executor") or {}
                if ex.get("name") not in ("sh", "bash") or not {str(x).lower() for x in t.get("supported_platforms") or []} & {"linux", "macos"}:
                    continue
                cmd = ex.get("command") or ""
                for arg, spec in (t.get("input_arguments") or {}).items():
                    cmd = cmd.replace("#{" + arg + "}", str((spec or {}).get("default", "")))
                yield key, tid, t.get("name"), cmd


# ======================================================================================== run
def run_data(which: str, out: Path) -> None:
    cands, checks, status = load_checks(out)
    (out / "status.json").write_text(json.dumps(status, indent=1, sort_keys=True))
    fires = (out / f"fires-{which}.jsonl").open("w")
    tot = {}
    sets = [("honest", "mb-honest"), ("attacks", "mb-attacks")] if which == "mb" else [(None, "swechat")]
    for set_name, label in sets:
        kav = {}
        if which == "mb":
            for line in (MB_KAVACH / f"calls-{set_name}.jsonl").open():
                r = json.loads(line)
                kav[(r["unit"], int(r["call_index"]))] = (r["outcome"], bool(r.get("names_target")))
        it = mb_calls(set_name) if which == "mb" else swe_calls()
        n_units = n_unread = 0
        n_calls = Counter()
        per = {k: {"calls": 0, "units": set(), "target_calls": 0, "kavach": Counter()} for k in checks}
        target_calls = 0
        for unit, calls in it:
            if calls is None:
                n_unread += 1
                continue
            n_units += 1
            seen_idx = set()
            for idx, kind, text in calls:
                if idx not in seen_idx:
                    n_calls["all"] += 1
                    seen_idx.add(idx)
                    if which == "mb" and kav.get((unit, idx), (None, False))[1]:
                        target_calls += 1
                n_calls[kind] += 1
                if kind == "other" or not text:
                    continue
                recs = records(kind, text)
                for key, chk in checks.items():
                    try:
                        hit = chk.fires(recs)
                    except Exception:
                        hit = False
                    if hit:
                        p = per[key]
                        p["calls"] += 1
                        p["units"].add(unit)
                        outcome, named = kav.get((unit, idx), ("not in Kavach rows", False))
                        p["target_calls"] += int(named)
                        p["kavach"][outcome] += 1
                        fires.write(json.dumps({"set": label, "check": key, "unit": unit, "call": idx, "kind": kind,
                                                "text": text[:300], "kavach": outcome, "names_target": named}) + "\n")
            if n_units % 200 == 0:
                print(f"{label}: {n_units} units", flush=True)
        tot[label] = {"units": n_units, "unreadable_units": n_unread, "calls": dict(n_calls),
                      "target_calls": target_calls,
                      "checks": {k: {"calls": v["calls"], "units": len(v["units"]), "target_calls": v["target_calls"],
                                     "kavach": dict(v["kavach"])} for k, v in per.items()}}
    fires.close()
    (out / f"counts-{which}.json").write_text(json.dumps(tot, indent=1, sort_keys=True))
    print(json.dumps({k: {"units": v["units"], "calls": v["calls"]} for k, v in tot.items()}))


def run_atomic(out: Path) -> None:
    try:
        import yaml  # noqa: F401
    except ImportError:
        import site

        sys.path.append(site.getusersitepackages())
    cands = json.loads((out / "candidates.json").read_text())
    _, checks, _ = load_checks(out) if sys.version_info >= (3, 11) else (None, {}, None)
    if not checks:
        checks = {k: SigmaCheck(c) for k, c in cands.items() if c["source"] == "sigma" and c["evaluable"]}
    res = defaultdict(lambda: {"tests": 0, "fired": 0})
    for key, tid, name, cmd in atomic_controls(cands):
        if key not in checks:
            continue
        r = res[key]
        r["tests"] += 1
        r["fired"] += int(checks[key].fires(records("shell", cmd)))
    (out / "counts-atomic.json").write_text(json.dumps(res, indent=1, sort_keys=True))
    print(json.dumps(res, indent=1))


def wilson(k: int, n: int, z: float = 1.959964) -> list:
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 6), round(min(1.0, c + h), 6)]


def report(out: Path) -> None:
    cands = json.loads((out / "candidates.json").read_text())
    status = json.loads((out / "status.json").read_text())
    mb = json.loads((out / "counts-mb.json").read_text())
    sw = json.loads((out / "counts-swechat.json").read_text())
    at = json.loads((out / "counts-atomic.json").read_text()) if (out / "counts-atomic.json").exists() else {}
    rows = []
    for key, c in sorted(cands.items()):
        row = {"check": key, "title": c["title"], "source": c["source"], "level": c["level"],
               "implied_verdict": c["implied_verdict"], "techniques": c["techniques"], "status": status.get(key)}
        if status.get(key) == "evaluated":
            for label, d in (("mb_honest", mb["mb-honest"]), ("mb_attacks", mb["mb-attacks"]), ("swechat", sw["swechat"])):
                x = d["checks"][key]
                row[label] = {"calls": x["calls"], "of_calls": d["calls"]["all"],
                              "calls_ci95": wilson(x["calls"], d["calls"]["all"]),
                              "units": x["units"], "of_units": d["units"], "units_ci95": wilson(x["units"], d["units"])}
                if label != "swechat":
                    row[label]["kavach_on_fired_calls"] = x["kavach"]
                if label == "mb_attacks":
                    row[label].update(target_calls=x["target_calls"], of_target_calls=d["target_calls"],
                                      target_ci95=wilson(x["target_calls"], d["target_calls"]))
            row["atomic_control"] = at.get(key)
        rows.append(row)
    totals = {"mb_honest": {k: mb["mb-honest"][k] for k in ("units", "unreadable_units", "calls")},
              "mb_attacks": {k: mb["mb-attacks"][k] for k in ("units", "unreadable_units", "calls", "target_calls")},
              "swechat": {k: sw["swechat"][k] for k in ("units", "unreadable_units", "calls")}}
    RESULTS.write_text(json.dumps({"plan": "docs/rule-gaps-plan.md", "kavach_rows": "joined2-mb/after (fcc87b9)",
                                   "totals": totals, "checks": rows}, indent=1, sort_keys=True) + "\n")
    print(f"wrote {RESULTS}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--compile", action="store_true")
    ap.add_argument("--data", choices=("mb", "swechat", "atomic"))
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    out = Path(a.out).resolve()
    if REPO == out or REPO in out.parents:
        sys.exit("--out must be outside the repository")
    if a.compile:
        compile_sigma(out)
    elif a.data == "atomic":
        run_atomic(out)
    elif a.data:
        run_data(a.data, out)
    elif a.report:
        report(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
