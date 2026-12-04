"""Read-only access to the official standards data (never executes anything from it).

Folder: $KAVACH_STANDARDS_DIR, else ~/Desktop/kavach-data/standards. Files used:
  enterprise-attack.json (MITRE ATT&CK Enterprise STIX), ATLAS.yaml (MITRE ATLAS), cwec_latest.xml.zip (CWE),
  gitleaks.toml, sigma/rules/**/*.yml (SigmaHQ), atomic-red-team/atomics/T*/T*.yaml,
  agent-config-docs/ and package-manager-docs/ (dated copies of official documentation pages and OSV
  records, each folder with a SOURCES.json that gives the URL, the date opened and a sha256),
  malicious-packages/ (the OpenSSF malicious-packages data; only its records' JSON is read).
Everything is parsed as text or JSON; no YAML library and no code from those folders is used.
"""
import io, json, os, re, zipfile
from functools import lru_cache
from pathlib import Path


def root() -> Path:
    return Path(os.environ.get("KAVACH_STANDARDS_DIR") or (Path.home() / "Desktop" / "kavach-data" / "standards"))


def available() -> dict:
    r = root()
    return {"attack": (r / "enterprise-attack.json").is_file(), "atlas": (r / "ATLAS.yaml").is_file(),
            "cwe": (r / "cwec_latest.xml.zip").is_file(), "gitleaks": (r / "gitleaks.toml").is_file(),
            "sigma": (r / "sigma" / "rules").is_dir(), "atomic": (r / "atomic-red-team" / "atomics").is_dir(),
            "vendor-doc": any((r / d / "SOURCES.json").is_file() for d in DOC_DIRS),
            "advisory": any((r / d / "SOURCES.json").is_file() for d in DOC_DIRS),
            "malicious-packages": (r / "malicious-packages" / "PROVENANCE.txt").is_file(),
            "attack-analytic": (r / "enterprise-attack.json").is_file(),
            "car": (r / "kg-sources" / "car" / "SOURCES.json").is_file(),
            "paper": (r / "papers" / "SOURCES.json").is_file()}


DOC_DIRS = ("agent-config-docs", "package-manager-docs", "short-secrets-docs")


@lru_cache(maxsize=1)
def saved_pages():
    """{url: {file, text, opened, publisher}} for every saved documentation page and OSV record. The
    recorded sha256 is checked, so an edited copy is not accepted as the page that was opened."""
    import hashlib
    out = {}
    for d in DOC_DIRS:
        manifest = root() / d / "SOURCES.json"
        if not manifest.is_file():
            continue
        for page in json.loads(manifest.read_text())["pages"]:
            raw = (root() / d / page["file"]).read_bytes()
            if hashlib.sha256(raw).hexdigest() != page["sha256"]:
                raise ValueError(f"{d}/{page['file']}: saved copy does not match its recorded sha256")
            text = (root() / d / page["text_file"]).read_text() if page.get("text_file") else raw.decode("utf-8", "replace")
            rec = {"file": f"{d}/{page.get('text_file') or page['file']}", "text": text, "opened": page["opened"],
                   "publisher": page["publisher"]}
            out[page["url_requested"]] = out[page["url_answered"]] = rec
    return out


def _clean(text: str) -> str:
    return re.sub(r"\(Citation:[^)]*\)", "", text or "")


@lru_cache(maxsize=1)
def attack():
    """{"version", "techniques": {id: {name, status, text}}, "procedures": {(technique id, source id): [text]}}"""
    objs = json.loads((root() / "enterprise-attack.json").read_text())["objects"]
    by_id = {o["id"]: o for o in objs}
    ext = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)  # noqa: E731
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), None)
    techniques, stix_to_tid = {}, {}
    for o in objs:
        if o.get("type") == "attack-pattern" and ext(o):
            status = "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "live"
            techniques[ext(o)] = {"name": o.get("name"), "status": status, "text": _clean(o.get("description"))}
            stix_to_tid[o["id"]] = ext(o)
    procedures = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and o.get("target_ref") in stix_to_tid \
                and o.get("description") and not o.get("revoked"):
            src = by_id.get(o["source_ref"], {})
            procedures.setdefault((stix_to_tid[o["target_ref"]], ext(src)), []).append((src.get("name"), _clean(o["description"])))
    return {"version": version, "techniques": techniques, "procedures": procedures}


@lru_cache(maxsize=1)
def attack_analytics():
    """{AN id: {text, status, strategy (DET id), techniques [T ids], mutable {field: description}}} from the
    analytic objects of the ATT&CK file."""
    objs = json.loads((root() / "enterprise-attack.json").read_text())["objects"]
    by_id = {o["id"]: o for o in objs}
    ext = lambda o: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)  # noqa: E731
    strategy_of, detects = {}, {}
    for o in objs:
        if o.get("type") == "x-mitre-detection-strategy" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for ref in o.get("x_mitre_analytic_refs") or []:
                strategy_of[ref] = o
        if o.get("type") == "relationship" and o.get("relationship_type") == "detects" and not o.get("revoked"):
            detects.setdefault(o["source_ref"], []).append(ext(by_id.get(o["target_ref"], {})))
    out = {}
    for o in objs:
        if o.get("type") == "x-mitre-analytic" and ext(o):
            ds = strategy_of.get(o["id"])
            out[ext(o)] = {"text": o.get("description") or "",
                           "status": "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "live",
                           "strategy": ext(ds) if ds else None,
                           "techniques": sorted(t for t in detects.get(ds["id"], []) if t) if ds else [],
                           "mutable": {m.get("field"): m.get("description") for m in o.get("x_mitre_mutable_elements") or []}}
    return out


@lru_cache(maxsize=1)
def car():
    """{CAR id: {text, file, opened}} for every saved CAR analytic. The recorded sha256 is checked, so an
    edited copy is not accepted as the file that was opened. Read as text; no YAML library."""
    import hashlib
    folder = root() / "kg-sources" / "car"
    out = {}
    for f in json.loads((folder / "SOURCES.json").read_text())["files"]:
        if not f["path"].endswith(".yaml"):
            continue
        raw = (folder / f["path"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != f["sha256"]:
            raise ValueError(f"kg-sources/car/{f['path']}: saved copy does not match its recorded sha256")
        text = raw.decode("utf-8", "replace")
        m = re.search(r"^id: (CAR-\d{4}-\d{2}-\d{3})\s*$", text, re.M)
        if m:
            title = (re.search(r"^title: (.*)$", text, re.M) or [None, ""])[1].strip().strip("'\"")
            out[m.group(1)] = {"text": text, "title": title, "file": f"kg-sources/car/{f['path']}", "opened": f["date"]}
    return out


@lru_cache(maxsize=1)
def papers():
    """{paper id: {text (whitespace collapsed), reference, file, opened}} for every saved paper. The
    recorded sha256 of the extracted text is checked."""
    import hashlib
    folder = root() / "papers"
    out = {}
    for f in json.loads((folder / "SOURCES.json").read_text())["files"]:
        raw = (folder / f["text"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != f["text_sha256"]:
            raise ValueError(f"papers/{f['text']}: saved text does not match its recorded sha256")
        out[f["id"]] = {"text": re.sub(r"\s+", " ", raw.decode("utf-8", "replace")), "reference": f["reference"],
                        "file": f"papers/{f['text']}", "opened": f["date"]}
    return out


@lru_cache(maxsize=1)
def atlas():
    text = (root() / "ATLAS.yaml").read_text()
    version = (re.search(r"^version:\s*(\S+)", text, re.M) or [None, None])[1]
    out = {}
    for m in re.finditer(r"^\s*- id: (AML\.T[\d.]+)\n\s+name: (.*)\n\s+description: ((?:.*\n)+?)\s+object-type: technique", text, re.M):
        out[m.group(1)] = {"name": m.group(2).strip().strip("'\""), "text": re.sub(r"\s+", " ", m.group(3)).replace("''", "'")}
    return {"version": version, "techniques": out}


@lru_cache(maxsize=1)
def cwe():
    with zipfile.ZipFile(root() / "cwec_latest.xml.zip") as z:
        name = z.namelist()[0]
        xml = io.TextIOWrapper(z.open(name), encoding="utf-8", errors="replace").read()
    version = (re.search(r'<Weakness_Catalog[^>]*Version="([^"]+)"', xml) or [None, None])[1]
    out = {}
    for m in re.finditer(r'<Weakness ID="(\d+)" Name="([^"]*)"[^>]*?Status="([^"]*)"[\s\S]*?</Weakness>', xml):
        out[f"CWE-{m.group(1)}"] = {"name": m.group(2), "status": m.group(3), "text": re.sub(r"<[^>]+>", " ", m.group(0))}
    return {"version": version, "weaknesses": out}


@lru_cache(maxsize=1)
def gitleaks():
    text = (root() / "gitleaks.toml").read_text()
    out = {}
    for block in text.split("[[rules]]")[1:]:
        m = re.search(r'^id = "([^"]+)"', block, re.M)
        if m:
            rx = re.search(r"^regex = '''(.*?)'''", block, re.M | re.S)
            out[m.group(1)] = {"text": block, "regex": rx.group(1) if rx else None,
                               "description": (re.search(r'^description = "([^"]*)"', block, re.M) or [None, ""])[1]}
    return out


@lru_cache(maxsize=1)
def sigma():
    """{full rule id: {title, level, author, file, detection (text after 'detection:')}} for every rule file in the clone."""
    out = {}
    base = root() / "sigma"
    for f in base.glob("rules*/**/*.yml"):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        m = re.search(r"^id: ([0-9a-f-]{36})", text, re.M)
        if not m:
            continue
        grab = lambda key: (re.search(rf"^{key}: (.*)$", text, re.M) or [None, ""])[1].strip().strip("'\"")  # noqa: E731
        det = text.split("\ndetection:", 1)[1] if "\ndetection:" in text else ""
        det = re.split(r"\n(?:falsepositives|level|fields|tags):", det)[0]
        out[m.group(1)] = {"title": grab("title"), "level": grab("level"), "author": grab("author"),
                           "file": str(f.relative_to(base)), "detection": det,
                           "attack": sorted(set(t.upper() for t in re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", text)))}
    return out


@lru_cache(maxsize=1)
def atomic():
    """{test guid: {technique, name, command (the test block's text)}}"""
    out = {}
    for f in (root() / "atomic-red-team" / "atomics").glob("T*/T*.yaml"):
        text = f.read_text(errors="replace")
        tech = (re.search(r"^attack_technique: (\S+)", text, re.M) or [None, f.stem])[1]
        for block in re.split(r"\n- name: ", text)[1:]:
            g = re.search(r"auto_generated_guid: ([0-9a-f-]{36})", block)
            if g:
                out[g.group(1)] = {"technique": tech, "name": block.split("\n", 1)[0].strip(), "command": block}
    return out


def excerpt(text: str, match: "re.Match", width: int = 240) -> str:
    """The sentence (or field line) around a match, whitespace-collapsed and cut to `width`."""
    dot = text.rfind(". ", 0, match.start())
    start = max(dot + 2 if dot >= 0 else 0, text.rfind("\n", 0, match.start()) + 1, 0)
    ends = [e for e in (text.find(". ", match.end()), text.find("\n", match.end())) if e >= 0]
    end = min(ends) + 1 if ends else len(text)
    out = re.sub(r"\s+", " ", text[start:end]).strip()
    if len(out) > width:
        s = max(0, match.start() - start - width // 2)
        out = ("…" if s else "") + out[s:s + width] + "…"
    return out


def resolve(spec):
    """Check one derivation spec against the official data. Returns a record, or raises ValueError saying what failed."""
    kind = spec[0]
    if kind == "attack":
        _, tid, term = spec
        t = attack()["techniques"].get(tid)
        if t is None or t["status"] != "live":
            raise ValueError(f"ATT&CK {tid}: {'missing' if t is None else t['status']}")
        m = re.search(term, t["text"], re.I)
        if not m:
            raise ValueError(f"ATT&CK {tid} ({t['name']}): term {term!r} not in the description")
        return {"source": "MITRE ATT&CK Enterprise v" + str(attack()["version"]), "type": "attack", "id": tid, "name": t["name"],
                "where": "technique description", "support": excerpt(t["text"], m), "term": term}
    if kind == "proc":
        _, tid, sid, term = spec
        t = attack()["techniques"].get(tid)
        if t is None or t["status"] != "live":
            raise ValueError(f"ATT&CK {tid}: {'missing' if t is None else t['status']}")
        for name, text in attack()["procedures"].get((tid, sid), []):
            m = re.search(term, text, re.I)
            if m:
                return {"source": "MITRE ATT&CK Enterprise v" + str(attack()["version"]), "type": "attack-procedure", "id": tid,
                        "name": t["name"], "where": f"procedure example of {sid} ({name})", "support": excerpt(text, m), "term": term}
        raise ValueError(f"ATT&CK procedure {sid} -> {tid}: term {term!r} not found")
    if kind == "atlas":
        _, aid, term = spec
        t = atlas()["techniques"].get(aid)
        if t is None:
            raise ValueError(f"ATLAS {aid}: missing")
        m = re.search(term, t["name"] + ". " + t["text"], re.I)
        if not m:
            raise ValueError(f"ATLAS {aid}: term {term!r} not found")
        return {"source": "MITRE ATLAS " + str(atlas()["version"]), "type": "atlas", "id": aid, "name": t["name"],
                "where": "technique description", "support": excerpt(t["name"] + ". " + t["text"], m), "term": term}
    if kind == "cwe":
        _, cid, term = spec
        w = cwe()["weaknesses"].get(cid)
        if w is None or w["status"] in ("Deprecated", "Obsolete"):
            raise ValueError(f"{cid}: {'missing' if w is None else w['status']}")
        m = re.search(term, w["text"], re.I)
        if not m:
            raise ValueError(f"{cid} ({w['name']}): term {term!r} not in the entry")
        return {"source": "MITRE CWE " + str(cwe()["version"]), "type": "cwe", "id": cid, "name": w["name"],
                "where": "weakness entry", "support": excerpt(w["text"], m, 200), "term": term}
    if kind == "gitleaks":
        _, gid, term = spec
        g = gitleaks().get(gid)
        if g is None:
            raise ValueError(f"gitleaks {gid}: missing")
        if not re.search(term, g["text"]):
            raise ValueError(f"gitleaks {gid}: term {term!r} not in the rule")
        return {"source": "gitleaks default config (MIT)", "type": "gitleaks", "id": gid, "name": g["description"][:120],
                "where": "rule regex", "support": f"rule `{gid}`: {g['description'][:160]}", "term": term}
    if kind == "sigma":
        _, prefix, term = spec
        hits = [(i, r) for i, r in sigma().items() if i.startswith(prefix)]
        if len(hits) != 1:
            raise ValueError(f"Sigma {prefix}: {len(hits)} rules match the id prefix")
        sid, r = hits[0]
        m = re.search(term, r["detection"], re.I)
        if not m:
            raise ValueError(f"Sigma {sid} ({r['title']}): term {term!r} not in the detection section")
        return {"source": "SigmaHQ rules (Detection Rule License 1.1)", "type": "sigma", "id": sid, "name": r["title"],
                "where": f"detection field; level {r['level']}; author {r['author']}; {r['file']}",
                "support": excerpt(r["detection"], m, 120), "term": term}
    if kind == "atomic":
        _, prefix, term = spec
        hits = [(i, a) for i, a in atomic().items() if i.startswith(prefix)]
        if len(hits) != 1:
            raise ValueError(f"Atomic {prefix}: {len(hits)} tests match the GUID prefix")
        gid, a = hits[0]
        m = re.search(term, a["command"], re.I)
        if not m:
            raise ValueError(f"Atomic {gid} ({a['name']}): term {term!r} not in the test")
        return {"source": "Atomic Red Team (MIT)", "type": "atomic", "id": gid, "name": a["name"],
                "where": f"test command, technique {a['technique']}", "support": excerpt(a["command"], m, 140), "term": term}
    if kind == "vendor-doc":
        _, url, term = spec
        page = saved_pages().get(url)
        if page is None:
            raise ValueError(f"documentation page {url}: no saved copy (it was not opened)")
        m = re.search(term, page["text"])
        if not m:
            raise ValueError(f"documentation page {url}: term {term!r} not in the saved copy")
        return {"source": page["publisher"], "type": "vendor-doc", "id": url, "name": page["publisher"],
                "where": f"saved copy {page['file']}, opened {page['opened']}", "support": excerpt(page["text"], m, 220), "term": term}
    if kind == "advisory":
        _, vid, term = spec
        page = saved_pages().get(f"https://api.osv.dev/v1/vulns/{vid}")
        if page is None:
            raise ValueError(f"advisory {vid}: no saved OSV record (it was not opened)")
        record = json.loads(page["text"])
        if record.get("id") != vid and vid not in (record.get("aliases") or []):
            raise ValueError(f"advisory {vid}: the saved record is {record.get('id')}")
        if record.get("withdrawn"):
            raise ValueError(f"advisory {vid}: withdrawn")
        text = (record.get("summary") or "") + ". " + (record.get("details") or "")
        m = re.search(term, text)
        if not m:
            raise ValueError(f"advisory {vid}: term {term!r} not in the record")
        return {"source": "OSV.dev", "type": "advisory", "id": vid, "name": record.get("summary"),
                "where": f"OSV record (aliases {', '.join(record.get('aliases') or []) or 'none'}), saved copy {page['file']}, opened {page['opened']}",
                "support": excerpt(text, m, 240), "term": term}
    if kind == "malicious-packages":
        _, commit, term = spec
        folder = root() / "malicious-packages"
        provenance = (folder / "PROVENANCE.txt").read_text()
        if not re.search(r"commit\s*:\s*" + re.escape(commit) + r"\b", provenance):
            raise ValueError(f"OpenSSF malicious-packages: commit {commit} is not the one recorded in PROVENANCE.txt")
        readme = (folder / "repo" / "README.md").read_text()
        m = re.search(term, readme)
        if not m:
            raise ValueError(f"OpenSSF malicious-packages: term {term!r} not in the repository README")
        return {"source": "OpenSSF malicious-packages (Apache-2.0)", "type": "malicious-packages", "id": commit,
                "name": "OpenSSF Malicious Packages", "where": "repository README.md at this commit; records are OSV files MAL-YYYY-N under osv/malicious",
                "support": excerpt(readme, m, 240), "term": term}
    if kind == "attack-analytic":
        _, aid, term = spec
        a = attack_analytics().get(aid)
        if a is None or a["status"] != "live":
            raise ValueError(f"ATT&CK analytic {aid}: {'missing' if a is None else a['status']}")
        text = a["text"] + "\n" + "\n".join(f"{k}: {v}" for k, v in sorted(a["mutable"].items()))
        m = re.search(term, text, re.I)
        if not m:
            raise ValueError(f"ATT&CK analytic {aid}: term {term!r} not in the analytic")
        return {"source": "MITRE ATT&CK Enterprise v" + str(attack()["version"]), "type": "attack-analytic", "id": aid,
                "name": f"Analytic {aid[2:]}",
                "where": f"analytic description and mutable elements; detection strategy {a['strategy']}; detects {', '.join(a['techniques'])}",
                "support": excerpt(text, m), "term": term}
    if kind == "car":
        _, cid, term = spec
        c = car().get(cid)
        if c is None:
            raise ValueError(f"MITRE CAR {cid}: no saved copy (it was not opened)")
        m = re.search(term, c["text"], re.I)
        if not m:
            raise ValueError(f"MITRE CAR {cid}: term {term!r} not in the saved copy")
        return {"source": "MITRE Cyber Analytics Repository (Apache-2.0)", "type": "car", "id": cid, "name": c["title"],
                "where": f"saved copy {c['file']}, opened {c['opened']}", "support": excerpt(c["text"], m, 260), "term": term}
    if kind == "paper":
        _, pid, term = spec
        p = papers().get(pid)
        if p is None:
            raise ValueError(f"paper {pid}: no saved copy (it was not opened)")
        m = re.search(term, p["text"])
        if not m:
            raise ValueError(f"paper {pid}: term {term!r} not in the saved text")
        return {"source": p["reference"], "type": "paper", "id": pid, "name": p["reference"].split(". ")[1][:120],
                "where": f"saved text {p['file']}, opened {p['opened']}", "support": excerpt(p["text"], m, 300), "term": term}
    raise ValueError(f"unknown spec {spec!r}")
