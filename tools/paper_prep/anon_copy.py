#!/usr/bin/env python3
"""Anonymous code copy for double-blind review.

    python tools/paper_prep/anon_copy.py --commit COMMIT --out OUT_FOLDER [--names-file FILE]

Given a commit, it writes OUT/kavach-anon/ (a clean folder with no git history) and OUT/kavach-anon.zip,
with identifying strings replaced, plus OUT/anon-report.json and OUT/anon-report.md that list every
replacement (file, line, kind; never the value). A final scan of the finished copy must find nothing;
if it finds something the zip is deleted and the script stops with exit code 3.

It uploads nothing and contacts no network. See tools/paper_prep/README.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- what is left out of the copy
# Folders and files left out by default, each with the reason. Change with --exclude and --keep.
DEFAULT_EXCLUDES = (
    ("deliverables/", "college report, poster and slides: they name the university and the team"),
    ("paper/", "the paper itself (reviewers get it separately)"),
    ("docs/paper/", "the paper's drafts and notes"),
    ("docs/report/", "college report text"),
    ("review/", "the team's internal review notes"),
    ("HANDOFF.md", "the team's internal working notes"),
    ("supabase/", "the public website's database set-up; not part of the measured system"),
    ("web/", "the public download page; it links to the team's site"),
    ("render.yaml", "hosting set-up for the public page"),
    (".github/", "repository plumbing (workflows, agent settings)"),
    (".vscode/", "editor settings"),
    ("evaluation/live/results/", "recordings and screenshots of the team's own live sessions"),
    ("tools/paper_prep/", "these paper-preparation tools: they list the strings to remove"),
    ("tests/test_paper_prep_tools.py", "tests of these tools"),
)
# Files that cannot be read as text are left out unless named with --keep-binary: a picture or a document
# can show a name or carry author metadata that a text scan cannot see.
PLACEHOLDER = {
    "name": "[name removed]", "email": "anon@example.invalid", "institution": "[institution removed]",
    "city": "[city removed]", "project-id": "[project id removed]", "student-id": "[id removed]",
    "own-repository": "anonymous/kavach", "home-path": "user", "machine-name": "[machine removed]",
    "link": "[link removed]", "token": "[token removed]", "extra-term": "[removed]",
}

# ---------------------------------------------------------------- fixed patterns (no personal values here)
EMAIL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# Addresses that are not a person's: reserved example domains and a few service addresses.
EMAIL_OK_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|invalid|test|localhost|local)$", re.I)
EMAIL_OK_EXACT = {"noreply@anthropic.com", "git@github.com", "noreply@github.com", "anon@example.invalid"}
FIXED = (
    ("institution", re.compile(r"\bPES\s+University\b|\bPESU\b|\bPES\b(?!_)|\bpes\.edu\b|\bpesu\.pes\.edu\b", 0)),
    ("student-id", re.compile(r"\bPES[12]UG\d{2}[A-Z]{2}\d{3}\b")),
    ("city", re.compile(r"\bBengaluru\b|\bBangalore\b", re.I)),
    ("project-id", re.compile(r"\bPW\d{2}_[A-Z]{2,3}_\d{2}\b", re.I)),
    ("home-path", re.compile(r"(?<![\w.])(/Users/|/home/|[A-Za-z]:\\+Users\\+)(?!user\b|Shared\b)([A-Za-z0-9._-]+)")),
    ("machine-name", re.compile(r"\b[\w-]*(?:MacBook|iMac|Mac-?mini|Mac-?Studio)[\w-]*\b")),
    ("link", re.compile(
        r"(?:https?://)?(?:[\w-]+\.)*(?:overleaf\.com|youtu\.be|youtube\.com|loom\.com|vimeo\.com|"
        r"drive\.google\.com|docs\.google\.com|onrender\.com|vercel\.app|netlify\.app|supabase\.co)"
        r"/[^\s\"'<>)\]*\\]{3,}(?![^\s\"'<>)\]]*\*)", re.I)),
    ("link", re.compile(r"(?:https?://)?claude\.ai/(?:code|chat|share)/[\w-]+", re.I)),
)
# Shapes of well-known access tokens. The patterns are generic; none of them is itself token-shaped.
TOKENS = tuple(re.compile(p) for p in (
    r"\bAKIA[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
    r"\bsk-(?:ant-|or-|proj-)?[A-Za-z0-9_-]{32,}\b",
    r"\bxox[abprs]-[A-Za-z0-9-]{20,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bhf_[A-Za-z0-9]{30,}\b",
    r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}",
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{64,}",
))
# A link to the team's own repository: any GitHub address whose repository name holds the system's name,
# or whose owner is one of the known owners (taken from the git remotes and the names file).
OWN_REPO = r"(?:https?://|git@)?(?:www\.)?(?:raw\.githubusercontent\.com|github\.com)[/:](?!anonymous/kavach(?![\w.-]))({owners}/[\w.-]+|[\w.-]+/[\w.-]*kavach[\w.-]*)"


class Terms:
    """The personal strings to look for. They come from the git history and from a file the owner keeps
    outside the repository; none is written in this script."""

    def __init__(self, names=(), emails=(), owners=(), extra=(), allow=(), name_min_len: int = 4,
                 strict: bool = False):
        self.strict = strict
        self.allow = {a.lower() for a in allow}
        self.emails = {e.lower() for e in emails}
        self.owners = sorted({o for o in owners if o and o.lower() not in self.allow}, key=len, reverse=True)
        self.extra = sorted({x for x in extra if x and x.lower() not in self.allow}, key=len, reverse=True)
        words: set[str] = set()
        for name in names:
            name = name.strip()
            if not name or name.lower() in self.allow:
                continue
            parts = [p for p in re.split(r"[\s._-]+", name) if p]
            words.add(r"[\s._-]*".join(re.escape(p) for p in parts))           # the full name, any separator
            for part in parts:
                if len(part) >= name_min_len and part.lower() not in self.allow:
                    words.add(re.escape(part))
        self.name_re = (re.compile(r"(?<![A-Za-z])(?:" + "|".join(sorted(words, key=len, reverse=True))
                                   + r")(?![a-z])", re.I) if words else None)
        owners = "|".join(re.escape(o) for o in self.owners) or r"(?!x)x"
        self.own_repo_re = re.compile(OWN_REPO.format(owners="(?:" + owners + ")"), re.I)
        self.owner_re = (re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(o) for o in self.owners)
                                    + r")(?:\.github\.io)?(?![\w-])", re.I) if self.owners else None)
        self.extra_re = (re.compile("|".join(re.escape(x) for x in self.extra), re.I) if self.extra else None)

    def is_known(self, text: str) -> bool:
        """Does this string hold a known name, login or extra term?"""
        return any(p is not None and p.search(text) for p in (self.name_re, self.owner_re, self.extra_re))

    def email_kind(self, address: str) -> str | None:
        """'email' = the team's (replace); 'email?' = nobody we know (list for a person to check); None = fine."""
        low = address.lower()
        if low in self.emails or self.is_known(low) or re.search(r"(?:^|[@.])pes(?:u)?\.(?:edu|ac\.in)", low):
            return "email"
        if low in EMAIL_OK_EXACT or low in self.allow or EMAIL_OK_DOMAIN.search(low.rsplit("@", 1)[1]):
            return None
        return "email" if self.strict else "email?"

    def home_kind(self, user: str) -> str | None:
        if self.is_known(user):
            return "home-path"
        if user.lower() in self.allow:
            return None
        return "home-path" if self.strict else "home-path?"


def find_hits(text: str, terms: Terms) -> list[tuple[int, int, str, str]]:
    """Every identifying string in `text`: (start, end, kind, replacement). No overlaps; earliest and
    longest first. A kind that ends in "?" is an address or a home folder of nobody we know (usually a
    made-up one in a test): it is listed for a person to check and is not replaced, unless --strict."""
    found: list[tuple[int, int, str, str]] = []
    for match in terms.own_repo_re.finditer(text):
        found.append((match.start(1), match.end(1), "own-repository", PLACEHOLDER["own-repository"]))
    for match in EMAIL.finditer(text):
        kind = terms.email_kind(match.group(0))
        if kind:
            found.append((match.start(), match.end(), kind, PLACEHOLDER["email"]))
    for kind, pattern in FIXED:
        for match in pattern.finditer(text):
            if match.group(0).lower() in terms.allow:
                continue
            if kind == "home-path":
                home = terms.home_kind(match.group(2))
                if home:
                    found.append((match.start(2), match.end(2), home, PLACEHOLDER["home-path"]))
            else:
                found.append((match.start(), match.end(), kind, PLACEHOLDER[kind]))
    for pattern in TOKENS:
        for match in pattern.finditer(text):
            found.append((match.start(), match.end(), "token", PLACEHOLDER["token"]))
    for kind, pattern in (("name", terms.name_re), ("own-repository", terms.owner_re), ("extra-term", terms.extra_re)):
        if pattern is not None:
            for match in pattern.finditer(text):
                word = "anonymous" if kind == "own-repository" else PLACEHOLDER[kind]
                found.append((match.start(), match.end(), kind, word))
    found.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    kept, end = [], -1
    for hit in found:
        if hit[0] >= end:
            kept.append(hit)
            end = hit[1]
    return kept


def review_items(text: str, terms: Terms) -> list[tuple[int, str]]:
    """(line, kind) of the strings left in place for a person to check."""
    return [(text.count("\n", 0, h[0]) + 1, h[2][:-1]) for h in find_hits(text, terms) if h[2].endswith("?")]


def clean_text(text: str, terms: Terms) -> tuple[str, list[tuple[int, str]]]:
    """Replace every hit. Returns the new text and a list of (line number, kind)."""
    hits = [h for h in find_hits(text, terms) if not h[2].endswith("?")]
    if not hits:
        return text, []
    out, last, where = [], 0, []
    for start, end, kind, word in hits:
        out.append(text[last:start])
        out.append(word)
        where.append((text.count("\n", 0, start) + 1, kind))
        last = end
    out.append(text[last:])
    return "".join(out), where


# ---------------------------------------------------------------- reading the repository

def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


def terms_from_git(repo: Path) -> dict:
    """Author and committer names and addresses from the whole history, and the owners in the remotes."""
    names, emails, owners = set(), set(), set()
    for line in git(repo, "log", "--all", "--format=%an%x09%ae%x09%cn%x09%ce").splitlines():
        parts = line.split("\t")
        if len(parts) == 4:
            names.update((parts[0], parts[2]))
            emails.update((parts[1], parts[3]))
    for line in git(repo, "log", "--all", "--format=%(trailers:key=Signed-off-by,valueonly)").splitlines():
        match = re.match(r"\s*(.+?)\s*<([^>]+)>\s*$", line)
        if match:
            names.add(match.group(1))
            emails.add(match.group(2))
    for line in git(repo, "remote", "-v").splitlines():
        match = re.search(r"github\.com[/:]([\w.-]+)/", line)
        if match:
            owners.add(match.group(1))
    # Tool and service identities are not people on the team.
    not_people = re.compile(r"claude|github|dependabot|\bbot\b|actions|anthropic|noreply", re.I)
    names = {n for n in names if n and not not_people.search(n)}
    emails = {e for e in emails if e and not not_people.search(e)}
    for address in emails:               # the part before @ is usually a login name
        local = re.sub(r"^\d+\+", "", address.split("@", 1)[0])
        if len(local) >= 5 and not EMAIL_OK_DOMAIN.search(address.rsplit("@", 1)[1]):
            owners.add(local)
    return {"names": sorted(names), "emails": sorted(emails), "owners": sorted(owners)}


def read_names_file(path: Path | None) -> dict:
    """The owner's private list, kept OUTSIDE the repository. One entry per line:
        name: A Person          (also the guide's name)
        owner: github-login
        term: anything else to remove (a machine name, a team name)
        allow: a string that must not be treated as a hit
    A line without a prefix is a name. Lines starting with # are ignored."""
    out = {"names": [], "owners": [], "extra": [], "allow": []}
    if path is None:
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "name" and value:
            out["names"].append(value)
        elif key == "owner" and value:
            out["owners"].append(value)
        elif key == "term" and value:
            out["extra"].append(value)
        elif key == "allow" and value:
            out["allow"].append(value)
        else:
            out["names"].append(line)
    return out


def is_excluded(path: str, excludes: list[str]) -> str | None:
    for rule in excludes:
        if path == rule or (rule.endswith("/") and path.startswith(rule)):
            return rule
    return None


def export(repo: Path, sha: str, target: Path) -> None:
    target.mkdir(parents=True)
    archive = subprocess.Popen(["git", "-C", str(repo), "archive", sha], stdout=subprocess.PIPE)
    subprocess.run(["tar", "-x", "-C", str(target)], stdin=archive.stdout, check=True)
    if archive.wait() != 0:
        raise RuntimeError("git archive failed")


def firm_hits(text: str, terms: Terms) -> list[tuple[int, int, str, str]]:
    return [h for h in find_hits(text, terms) if not h[2].endswith("?")]


def gzip_text(path: Path) -> str | None:
    """The text inside a gzip file, or None if it is not gzip or not text. Used to scan packed data files."""
    import gzip
    try:
        with gzip.open(path, "rb") as stream:
            data = stream.read()
        return data.decode("utf-8")
    except (OSError, EOFError, UnicodeDecodeError):
        return None


def read_text(path: Path) -> str | None:
    data = path.read_bytes()
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- the copy

def build_copy(repo: Path, commit: str, out: Path, terms: Terms, excludes: list[str], keep_binary: set[str],
               check_only: bool = False) -> dict:
    sha = git(repo, "rev-parse", "--verify", commit + "^{commit}").strip()
    work = out / "kavach-anon"
    if work.exists():
        shutil.rmtree(work)
    export(repo, sha, work)

    report = {"commit": sha, "left_out": {}, "binary_left_out": [], "path_left_out": [], "changes": [], "check_by_hand": [],
              "fingerprints_changed": [], "files_kept": 0, "kept_by_hand": sorted(keep_binary)}
    files = sorted(p for p in work.rglob("*") if p.is_file() or p.is_symlink())
    for path in files:
        rel = path.relative_to(work).as_posix()
        rule = is_excluded(rel, excludes)
        if rule:
            report["left_out"][rule] = report["left_out"].get(rule, 0) + 1
            path.unlink()
            continue
        if path.is_symlink():
            report["path_left_out"].append({"file": rel, "why": "a link, not a file"})
            path.unlink()
            continue
        if firm_hits(rel, terms):
            # The file's own name is identifying. Leave it out rather than guess a new name.
            report["path_left_out"].append({"file": clean_text(rel, terms)[0], "why": "identifying file name"})
            path.unlink()
            continue
        text = read_text(path)
        if text is None:
            packed = gzip_text(path)
            if rel in keep_binary or (packed is not None and not firm_hits(packed, terms)):
                report["files_kept"] += 1       # a packed text file with nothing to replace is kept unchanged
            else:
                report["binary_left_out"].append(rel)
                path.unlink()
            continue
        new_text, where = clean_text(text, terms)
        report["files_kept"] += 1
        for line, kind in review_items(text, terms):
            report["check_by_hand"].append({"file": rel, "line": line, "kind": kind})
        if where:
            for line, kind in where:
                report["changes"].append({"file": rel, "line": line, "kind": kind})
            if not check_only:
                path.write_text(new_text, encoding="utf-8", newline="")
            if (path.parent / (path.name.rsplit(".", 1)[0] + ".sha256")).exists() or \
                    (path.parent / (path.name + ".sha256")).exists():
                report["fingerprints_changed"].append({"file": rel, "new_sha256": sha256_text(new_text)})
    for folder in sorted((p for p in work.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        if not any(folder.iterdir()):
            folder.rmdir()

    by_kind: dict[str, int] = {}
    for change in report["changes"]:
        by_kind[change["kind"]] = by_kind.get(change["kind"], 0) + 1
    report["counts_by_kind"] = dict(sorted(by_kind.items()))
    report["files_changed"] = len({c["file"] for c in report["changes"]})
    by_hand: dict[str, int] = {}
    for item in report["check_by_hand"]:
        by_hand[item["kind"]] = by_hand.get(item["kind"], 0) + 1
    report["check_by_hand_counts"] = dict(sorted(by_hand.items()))

    if check_only:
        shutil.rmtree(work)
        report["final_scan_hits"] = None
        return report

    (work / "ANONYMIZED.md").write_text(note_for_reviewers(report), encoding="utf-8")
    report["final_scan"] = final_scan(work, terms, keep_binary)
    report["final_scan_hits"] = len(report["final_scan"])
    zip_path = out / "kavach-anon.zip"
    if zip_path.exists():
        zip_path.unlink()
    if report["final_scan_hits"] == 0:
        write_zip(work, zip_path)
        report["zip_sha256"] = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    return report


def final_scan(work: Path, terms: Terms, keep_binary: set[str]) -> list[dict]:
    """Scan the finished copy again, file names included. Packed text files are unpacked for the scan.
    A file named with --keep-binary is not scanned: the person who named it has checked it by hand."""
    hits = []
    for path in sorted(p for p in work.rglob("*") if p.is_file()):
        rel = path.relative_to(work).as_posix()
        if rel in keep_binary:
            continue
        for _start, _end, kind, _word in firm_hits(rel, terms):
            hits.append({"file": rel, "line": 0, "kind": kind + " (in the file name)"})
        text = read_text(path)
        if text is None:
            text = gzip_text(path) or path.read_bytes().decode("latin-1")
        for start, _end, kind, _word in firm_hits(text, terms):
            hits.append({"file": rel, "line": text.count("\n", 0, start) + 1, "kind": kind})
    return hits


def write_zip(work: Path, zip_path: Path) -> None:
    """A zip with fixed dates and no user names, so the archive itself says nothing about who made it."""
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in work.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo("kavach-anon/" + path.relative_to(work).as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if path.stat().st_mode & 0o100 else 0o644) << 16
            archive.writestr(info, path.read_bytes())


def note_for_reviewers(report: dict) -> str:
    lines = ["# About this copy", "",
             "This is an anonymous copy of the code, made for double-blind review by a script.",
             "Names, addresses, links and similar strings were replaced with placeholders such as",
             "`[name removed]`. Some folders that are not part of the measured system were left out.", "",
             f"- Files in this copy: {report['files_kept']} (plus this note)",
             f"- Files with at least one replacement: {report['files_changed']}", ""]
    if report["fingerprints_changed"]:
        lines += ["Some files have a recorded SHA-256 fingerprint next to them (a `.sha256` file). A replacement",
                  "changes a file's fingerprint. For these files the recorded fingerprint is of the original text;",
                  "the fingerprint of the text in this copy is:", ""]
        lines += [f"- `{item['file']}`: `{item['new_sha256']}`" for item in report["fingerprints_changed"]]
        lines.append("")
    return "\n".join(lines)


def report_markdown(report: dict, excludes_with_reasons: list[tuple[str, str]]) -> str:
    lines = ["# Anonymous copy: report", "", f"- Commit: `{report['commit']}`",
             f"- Files kept: {report['files_kept']}", f"- Files changed: {report['files_changed']}",
             f"- Replacements: {len(report['changes'])}",
             "- Final scan of the finished copy: "
             + ("not run (check only)" if report["final_scan_hits"] is None else f"{report['final_scan_hits']} hits"),
             "", "## Replacements by kind", "", "| Kind | Count |", "|---|---|"]
    lines += [f"| {kind} | {count} |" for kind, count in report["counts_by_kind"].items()]
    lines += ["", "## Left out", "", "| Folder or file | Files | Why |", "|---|---|---|"]
    reasons = dict(excludes_with_reasons)
    lines += [f"| `{rule}` | {count} | {reasons.get(rule, 'asked for with --exclude')} |"
              for rule, count in sorted(report["left_out"].items())]
    lines += [f"| files that are not text | {len(report['binary_left_out'])} | cannot be scanned as text |",
              f"| files with an identifying name or links | {len(report['path_left_out'])} | see the JSON report |", ""]
    if report["binary_left_out"]:
        lines += ["Files that are not text and were left out: " + ", ".join(f"`{f}`" for f in report["binary_left_out"]), ""]
    if report["kept_by_hand"]:
        lines += ["Kept without scanning because a person checked them (`--keep-binary`): "
                  + ", ".join(f"`{f}`" for f in report["kept_by_hand"]), ""]
    if report["check_by_hand"]:
        lines += ["## Left in place, for a person to check", "",
                  "These are e-mail addresses and home folders of nobody the script knows. In this code they are",
                  "almost always made-up values in tests and rule data, and replacing them would break the code,",
                  "so they stay. Look through them once (the JSON report has file and line). If one belongs to",
                  "the team, add the name to the names file and run again, or run with `--strict` to replace all.",
                  "", "| Kind | Count |", "|---|---|"]
        lines += [f"| {kind} | {count} |" for kind, count in report["check_by_hand_counts"].items()]
        lines.append("")
    if report["fingerprints_changed"]:
        lines += [f"{len(report['fingerprints_changed'])} file(s) with a recorded fingerprint were changed; "
                  "the copy's `ANONYMIZED.md` lists their new fingerprints.", ""]
    lines += ["Every replacement (file, line, kind) is in `anon-report.json`. Values are never written.", ""]
    return "\n".join(lines)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Write an anonymous copy of the code for double-blind review.")
    parser.add_argument("--commit", required=True, help="the commit to copy")
    parser.add_argument("--repo", default=str(HERE.parents[1]), help="the git repository (default: this one)")
    parser.add_argument("--out", required=True, help="output folder; must be outside the repository")
    parser.add_argument("--names-file", help="private list of names, logins and terms, kept outside the repository")
    parser.add_argument("--exclude", action="append", default=[], help="another folder (end with /) or file to leave out")
    parser.add_argument("--keep", action="append", default=[], help="a default exclusion to keep after all")
    parser.add_argument("--keep-binary", action="append", default=[], help="a non-text file to keep (checked by hand)")
    parser.add_argument("--name-min-len", type=int, default=4, help="shortest name part searched on its own")
    parser.add_argument("--strict", action="store_true",
                        help="also replace every e-mail address and home folder the script does not know")
    parser.add_argument("--check-only", action="store_true", help="count what would be replaced; write no copy")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    repo = Path(args.repo).expanduser().resolve()
    out = Path(args.out).expanduser().resolve()
    if out == repo or repo in out.parents:
        sys.exit("Refused: the output folder must be outside the repository.")
    names_path = Path(args.names_file).expanduser().resolve() if args.names_file else None
    if names_path is not None and (names_path == repo or repo in names_path.parents):
        sys.exit("Refused: keep the names file outside the repository.")
    from_git, private = terms_from_git(repo), read_names_file(names_path)
    terms = Terms(names=from_git["names"] + private["names"], emails=from_git["emails"],
                  owners=from_git["owners"] + private["owners"], extra=private["extra"], allow=private["allow"],
                  name_min_len=args.name_min_len, strict=args.strict)
    excludes = [rule for rule, _ in DEFAULT_EXCLUDES if rule not in args.keep] + args.exclude
    out.mkdir(parents=True, exist_ok=True)
    report = build_copy(repo, args.commit, out, terms, excludes, set(args.keep_binary), args.check_only)
    report["terms_used"] = {"names_from_git": len(from_git["names"]), "emails_from_git": len(from_git["emails"]),
                            "owners_from_git": len(from_git["owners"]), "names_from_file": len(private["names"]),
                            "owners_from_file": len(private["owners"]), "terms_from_file": len(private["extra"])}
    (out / "anon-report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (out / "anon-report.md").write_text(report_markdown(report, list(DEFAULT_EXCLUDES)), encoding="utf-8")
    print(f"Replacements: {len(report['changes'])} in {report['files_changed']} files. Kept {report['files_kept']} files.")
    for kind, count in report["counts_by_kind"].items():
        print(f"  {kind}: {count}")
    if report["check_by_hand"]:
        print(f"Left in place for a person to check: {report['check_by_hand_counts']}")
    if args.check_only:
        print("Check only: no copy written.")
        return 0
    if report["final_scan_hits"]:
        print(f"STOPPED: the final scan found {report['final_scan_hits']} hit(s). No zip was written. "
              f"See {out / 'anon-report.json'} (final_scan).")
        return 3
    print(f"Final scan: 0 hits. Wrote {out / 'kavach-anon'} and {out / 'kavach-anon.zip'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
