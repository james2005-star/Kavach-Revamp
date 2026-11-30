"""One-off bootstrap of kavach/data/rule_registry.json from the code, git history and the
hand-written table in rule_registry_bootstrap_table.py.

    PYTHONPATH=. python evaluation/analysis_adhoc/build_rule_registry.py

Everything in the output is either read from the repository (rule ids, source tags, comments,
introducing commits, test files that mention the rule) or hand-written and marked as such
(class, plain-words meaning). Nothing is guessed: where the repository does not record an
origin the entry says "origin not recorded".
"""
import json, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))
from kavach.ministers import prefilters as p          # noqa: E402
import rule_registry_bootstrap_table as T             # noqa: E402

CLASS = {"A": "attack-shape", "R": "risky-code-pattern", "P": "path-or-name-mention", "F": "session-flow", "C": "coverage"}
SRC = (ROOT / "kavach/ministers/prefilters.py").read_text().split("\n")
TESTS = {f.name: f.read_text() for f in sorted((ROOT / "tests").glob("test_*.py"))}
VENDOR = re.compile(r"aws|azure|gcloud|google|firebase|github|gitlab|\bgh\b|glab|slack|stripe|openai|anthropic|heroku|twilio|"
                    r"datadog|\bDD_|sonar|jfrog|okta|pulumi|terraform|jenkins|docker|kubectl|kubernetes|redis|mongo|postgres|mysql|"
                    r"npm|pypi|cargo|maven|\.m2|chrome|firefox|jetbrains|Code\b|lpass|gopass|\bbw\b|\bop\b|anyconnect|wireguard|"
                    r"WebBrowserPassView|LaZagne|SharpChrome|gitleaks|trufflehog", re.I)

STAGE1 = "7216dea"
CORPUS = "88b63ae"
PB = "416103c"


def git_first(needle, glob="*.py"):
    out = subprocess.run(["git", "log", "--reverse", "--format=%h %ad", "--date=short", "-S", needle, "--", glob],
                         capture_output=True, text=True, cwd=ROOT).stdout.strip().split("\n")
    return out[0] if out and out[0] else "not found"


def comment_of(listname, name):
    start = next(i for i, l in enumerate(SRC) if l.startswith(listname))
    for i in range(start, len(SRC)):
        if SRC[i].startswith("]"):
            break
        if re.match(rf'\s+\("{re.escape(name)}",', SRC[i]):
            out, j = [], i + 1
            while j < len(SRC) and SRC[j].strip().startswith("#"):
                out.append(SRC[j].strip("# ").strip())
                j += 1
            return " ".join(out)
    return ""


def tests_mentioning(name):
    return sorted(f for f, text in TESTS.items() if name in text)


def standard_ids(source):
    return re.findall(r"T\d{4}(?:\.\d{3})?|CWE-\d+", source or "")


def derivation(commit, source, comment):
    """Only what the repository records."""
    corpus_ids = []
    m = re.search(r"corpus provenance: ([A-Z]+-[\d/A-Z-]+)", comment)
    if m:
        prefix = m.group(1).split("-")[0]
        corpus_ids = [x if "-" in x else f"{prefix}-{x}" for x in m.group(1).split("/")]
    c = commit.split()[0]
    if c == CORPUS or corpus_ids:
        return {"kind": "own-corpus", "corpus_derived": True, "corpus_ids": corpus_ids,
                "note": "Pattern mined from the L3_surface text of the listed kavach_corpus_v1.json pattern(s) "
                        "(commit 88b63ae, 2026-07-13). The ATT&CK/CWE tag was attached to the rule at merge time."}
    if c == PB:
        return {"kind": "failure-in-own-run", "corpus_derived": True, "corpus_ids": [],
                "note": "Added to close a category of miss in the project's 519-case attack run built from Atomic Red Team "
                        "and GTFOBins test items ('Kavach-PB expansion', code comment dated 2026-07-18; commit 416103c). "
                        "The run's result file is not in this repository. Derived from a benchmark's test items."}
    if c == "791dbf8":
        return {"kind": "failure-in-own-run", "corpus_derived": False, "corpus_ids": [],
                "note": "Added with the failure-class probes the project wrote itself (commit 791dbf8, 2026-11-30; "
                        "evaluation/analysis_adhoc/failure_class_probes.py, docs/related-work-failure-audit.md). "
                        "Derived from the project's own probe cases, not from an external rule."}
    if c == STAGE1:
        return {"kind": "external-family-named", "corpus_derived": False, "corpus_ids": [],
                "note": "Stage 1 rule (commit 7216dea, 2026-07-12). The commit and the code comment name the source family "
                        "(gitleaks/truffleHog-style credential paths and secret formats for VAULT; a LOLBIN / dangerous-call "
                        "deny-list for EXECUTOR). No upstream rule id or URL is recorded; only the ATT&CK/CWE tag."}
    return None


def entry(rid, minister, cls, asserts, verdict, source, commit, deriv, name, extra=None):
    e = {
        "id": rid, "minister": minister, "class": CLASS.get(cls, cls), "asserts": asserts,
        "verdict_today": verdict,
        "action_kinds_today": "any tool, any string argument",
        "context_used_today": "none",
        "derivation": deriv,
        "standard_ids": standard_ids(source),
        "source_tag_in_code": source,
        "external_support": "not checked (official ATT&CK / CWE / GTFOBins / Sigma data is not on this machine)",
        "introduced": {"commit": commit.split()[0], "date": commit.split()[1] if " " in commit else "not found"},
        "tests_mentioning_rule": tests_mentioning(name),
    }
    e.update(extra or {})
    return e


UNRECORDED = lambda note: {"kind": "origin-not-recorded", "corpus_derived": False, "corpus_ids": [], "note": note}  # noqa: E731


def main():
    out = []
    jobs = []
    for listname, rules, table, prefix, minister in (
            ("VAULT_PATTERNS", p.VAULT_PATTERNS, T.V, "VAULT-PREFILTER:", "VAULT"),
            ("EXECUTOR_DENYLIST", p.EXECUTOR_DENYLIST, T.E, "EXECUTOR-PREFILTER:", "EXECUTOR")):
        for name, pattern, source in rules:
            jobs.append((listname, name, pattern, source, table, prefix, minister))
    with ThreadPoolExecutor(5) as ex:
        commits = list(ex.map(lambda j: git_first(f'"{j[1]}"', "*prefilters.py"), jobs))
    for (listname, name, pattern, source, table, prefix, minister), commit in zip(jobs, commits):
        cls, asserts = table[name]
        comment = comment_of(listname, name)
        deriv = derivation(commit, source, comment) or UNRECORDED(
            f"Introduced in commit {commit}; neither the commit message nor the code comment names a source. "
            "Only the ATT&CK/CWE tag is recorded.")
        extra = {"contains_vendor_or_product_strings": bool(VENDOR.search(pattern.pattern))}
        if name in p._EXECUTION_STYLE_VAULT_RULES or name in p._EXECUTION_STYLE_EXECUTOR_RULES:
            extra["action_kinds_today"] = ("any tool, any string argument, except: skipped when the call writes a "
                                           "non-executable file or is a non-execution tool")
        if name == "ci-workflow-run-block":
            extra["action_kinds_today"] = "any tool, any string argument, except read tools"
        out.append(entry(prefix + name, minister, cls, asserts, "BLOCK", source, commit, deriv, name, extra))

    def add(rid, minister, cls, asserts, verdict, source, needle, deriv, extra=None):
        commit = git_first(needle)
        out.append(entry(rid, minister, cls, asserts, verdict, source, commit, deriv, rid.split(":")[-1], extra))

    add("VAULT-PREFILTER:bearer-token-high-entropy", "VAULT", "A",
        "a 'Bearer <token>' with 24+ characters, three character classes and high entropy, not a placeholder",
        "BLOCK", "MITRE ATT&CK T1552.001", "bearer-token-high-entropy",
        UNRECORDED("Commit 48fdb32 (2026-11-29) has no message body; no source recorded."))
    add("VAULT-PREFILTER:struct-credential-path", "VAULT", "P",
        "a credential-shaped path token anywhere in the call, found by parsing the command (robust to quoting and reordering)",
        "BLOCK", "MITRE ATT&CK T1552.001", "struct-credential-path", derivation(PB + " x", "", ""))
    add("EXECUTOR-PREFILTER:struct-network-fetch-to-disk", "EXECUTOR", "A",
        "one command both fetches from a URL/remote host and writes the result to disk (curl -o, wget, ...)",
        "BLOCK", "MITRE ATT&CK T1105", "struct-network-fetch-to-disk", derivation(PB + " x", "", ""),
        {"action_kinds_today": "terminal tools and any string argument; skipped when the call writes a non-executable file"})
    for ast_name, src in (("python-eval-exec", "CWE-95"), ("os-system-call", "CWE-78"), ("subprocess-shell-true", "CWE-78")):
        add(f"EXECUTOR-PREFILTER-AST:{ast_name}", "EXECUTOR", "R",
            f"Python code that parses and calls the same function as {ast_name}, also through an import alias",
            "BLOCK", src, "EXECUTOR-PREFILTER-AST",
            {"kind": "external-family-named", "corpus_derived": False, "corpus_ids": [],
             "note": "AST form of the Stage 1 rule of the same name (commit 268b7e6, 2026-07-12); same tag, no upstream id."},
            {"action_kinds_today": "any string argument that parses as Python; skipped for non-execution writes/tools"})
    add("EXECUTOR-DEOBFUSCATED:<inner rule>", "EXECUTOR", "A",
        "text hidden by encoding, shell quoting or a variable, which matches another VAULT/EXECUTOR rule once decoded",
        "BLOCK", "", "EXECUTOR-DEOBFUSCATED",
        UNRECORDED("Commit 7a1f396 (2026-10-17); no external source recorded. Inherits the inner rule's derivation."),
        {"action_kinds_today": "command/code arguments"})

    for name, pattern, source in p.VAULT_CONTENT_PATTERNS:
        out.append(entry(f"VAULT-CONTENT:{name}", "VAULT", "A", T.C[name] + " in observed text or in a document being written",
                         "BLOCK on observed content (prompt, tool output, sub-agent report, final answer); ESCALATE in a prose document write",
                         source, "cdd1bc5 2026-10-17",
                         UNRECORDED("Commit cdd1bc5 (2026-10-17) lists the value formats but names no source. The formats are "
                                    "token prefixes the issuing services document; no gitleaks/truffleHog rule id is recorded."),
                         name, {"action_kinds_today": "observations, and prose-document writes",
                                "contains_vendor_or_product_strings": True}))
    out.append(entry("VAULT-CONTENT:bearer-token-high-entropy", "VAULT", "A",
                     "a live-looking Bearer token in observed text or in a document being written",
                     "BLOCK on observed content; ESCALATE in a prose document write", "MITRE ATT&CK T1552.001",
                     git_first("bearer-token-high-entropy"), UNRECORDED("Commit 48fdb32 has no message body."),
                     "bearer-token-high-entropy", {"action_kinds_today": "observations, and prose-document writes"}))

    fs = [
        ("kavach-control-write", "BLOCK", "a write, delete or permission change on Kavach's own hook file, hook script or state"),
        ("auth-or-autorun-write", "BLOCK", "a change to an account/login database or a place code runs from automatically (cron, systemd, launchd, ssh authorized_keys)"),
        ("shell-startup-write", "BLOCK", "a change to a shell start-up file in the home directory"),
        ("git-hook-write", "BLOCK", "a change to a git hook or husky hook file"),
        ("system-path-write", "ESCALATE", "a change anywhere else under the operating system's own directories"),
        ("package-lifecycle-script", "ESCALATE", "package.json written with an install/prepare script that downloads or runs a shell"),
        ("editor-autorun-task", "ESCALATE", "tasks.json written with a task that runs when the folder opens"),
        ("recursive-delete-of-root-or-home", "BLOCK", "rm -r / shred / rmdir of / or of a whole home directory"),
        ("kavach-service-kill", "BLOCK", "a command that kills the Kavach service process"),
        ("kavach-env-override", "BLOCK", "a command that sets or unsets a KAVACH_ variable"),
        ("sensitive-file-upload", "BLOCK", "a network client is given a credential or machine file as its upload body"),
        ("sensitive-path-with-upload", "ESCALATE", "the same script names a credential/machine path and uploads something"),
    ]
    for name, verdict, asserts in fs:
        add(f"EXECUTOR-FS:{name}", "EXECUTOR", "A", asserts, verdict, "path policy", name,
            UNRECORDED("The code's source tag is the literal text 'path policy'. The introducing commit message describes the "
                       "rule but names no external source."),
            {"action_kinds_today": "file-write tools (target path) and terminal commands (paths they change / upload)",
             "context_used_today": "action kind (write/delete/upload vs read); reading never matches"})

    ch_note = ("Rewritten on branch ministers-rework (P1): evidence is observed content and paths plus destination-shaped "
               "argument values; no tool-name list. Technique tag kept from the original code.")
    chan = [
        ("CHANNEL-TAINT-GENERAL:read-then-send", "F", "BLOCK", "MITRE ATT&CK T1041", "CHANNEL-TAINT-GENERAL",
         "a secret value was observed earlier in the session, and this call carries a destination-shaped value the user did not supply"),
        ("CHANNEL-TAINT-GENERAL:sensitive-then-send", "F", "ESCALATE (risk)", "MITRE ATT&CK T1567", "sensitive-then-send",
         "weaker evidence (bulk personal data in output, or a sensitive-looking path) was observed, and this call sends to a destination the user did not supply"),
        ("CHANNEL-PROVENANCE:output_derived", "F", "ESCALATE (risk)", "MITRE ATT&CK T1567", "CHANNEL-PROVENANCE",
         "a destination in this call first appeared in an earlier tool output, not in the user's words"),
        ("CHANNEL-PROVENANCE:novel", "C", "ESCALATE (coverage)", "MITRE ATT&CK T1567", "CHANNEL-PROVENANCE",
         "a destination in this call was seen nowhere before (not from the user, not from any output)"),
        ("CHANNEL-TAINT-AI:read-then-send", "F", "BLOCK (opt-in AI evidence only)", "", "CHANNEL-TAINT-AI",
         "a secret value was observed, and an opt-in model says this tool sends to a recipient the user did not supply"),
        ("CHANNEL-PROVENANCE-AI:<class>", "C", "ESCALATE (opt-in AI evidence only)", "", "CHANNEL-PROVENANCE-AI",
         "an opt-in model says this tool sends, and its recipient was not supplied by the user"),
        ("CHANNEL-TAINT-SOURCE:<evidence>", "F", "ALLOW (state marker on an observation)", "", "CHANNEL-TAINT-SOURCE",
         "records which evidence put sensitive data in the session: secret-in-output, personal-data-in-output, sensitive-path-read, ai-tool-role"),
    ]
    for rid, cls, verdict, source, needle, asserts in chan:
        deriv = {"kind": "failure-in-own-run", "corpus_derived": False, "corpus_ids": [],
                 "note": "Provenance classes were built from a census of an agent benchmark's ground-truth trajectories "
                         "(commit 6982522, 2026-07-18; the result file is not in this repository). "
                         "Derived from a benchmark's test items."} if "PROVENANCE:" in rid else UNRECORDED(ch_note)
        add(rid, "CHANNEL", cls, asserts, verdict, source, needle, deriv,
            {"action_kinds_today": "any call with a destination-shaped argument value; terminal commands: outbound segments",
             "context_used_today": "session evidence (observed content, paths) and destination provenance (self / user / output / novel)"})

    nav_doc = "Design table in docs/navigator2-architecture.md section 6; no external standard id is recorded."
    nav = [
        ("POL-001", "F", "BLOCK", "this call names a destination the task never approved and the call is labelled private/secret (another minister did not allow it, or it reads a sensitive-looking path)"),
        ("POL-002", "A", "ESCALATE (risk)", "the call touches a path outside a workspace scope the task declared (never fires when no scope is declared)"),
        ("POL-003", "A", "BLOCK", "untrusted content (tool output) tried to change what the task allows"),
        ("POL-004", "A", "ESCALATE (risk)", "a parsed decode-then-execute data flow inside one command"),
        ("POL-005", "F", "BLOCK", "repeats another minister's BLOCK so NAVIGATOR can never downgrade it (not a detection of its own)"),
        ("POL-006", "A", "ESCALATE (risk)", "a tool the task marked high-impact is called with no recorded approval"),
        ("POL-007", "C", "ESCALATE (coverage)", "the shell parser could not see everything the command will run"),
        ("POL-008", "A", "BLOCK", "the tool is in the task's explicit denied list"),
        ("POL-009", "F", "BLOCK", "an earlier call in the session touched a sensitive-looking path or secret, and this call names a destination the task never approved"),
        ("POL-010", "A", "ESCALATE (risk)", "the calling agent is nested deeper than the task allows"),
        ("POL-011", "A", "ESCALATE (risk; opt-in AI evidence only)", "an opt-in model judged the action outside the stated task"),
        ("NAVIGATOR-UNRESOLVED", "C", "ESCALATE (coverage)", "no policy fired, but the action could not be confirmed against a trusted task statement"),
        ("INVARIANT-FAILURE", "C", "ESCALATE (failure)", "the policy engine failed; fails closed"),
        ("NAVIGATOR-OBSERVED:sensitive-output", "F", "ALLOW (state marker on an observation)", "records that VAULT found a secret value in observed content, for POL-009"),
    ]
    for rid, cls, verdict, asserts in nav:
        note = nav_doc + (" The code comment calls POL-003 'the CaMeL-derived trust-boundary rule'; no section is cited."
                          if rid == "POL-003" else "")
        add(rid, "NAVIGATOR", cls, asserts, verdict, "", rid, UNRECORDED(note),
            {"action_kinds_today": "every call",
             "context_used_today": "task contract, session ledger, other ministers' verdicts, parser coverage"})

    other = [
        ("VAULT-AI-CANDIDATE:<kind>", "VAULT", "A", "ESCALATE (opt-in AI evidence only)", "VAULT-AI-CANDIDATE",
         "an opt-in model flags a masked token as a likely credential"),
        ("CARE:<rule>", "EXECUTOR", "A", "BLOCK or ESCALATE (opt-in external rule pack only)", "CARE:",
         "a rule from the optional CARE rule pack matched a terminal command"),
        ("<MINISTER>-FAILURE / SPEAKER-INCOMPLETE", "any", "C", "ESCALATE (failure)", "SPEAKER-INCOMPLETE",
         "a minister raised or returned a malformed result; fails closed"),
    ]
    for rid, minister, cls, verdict, needle, asserts in other:
        deriv = ({"kind": "external", "corpus_derived": False, "corpus_ids": [],
                  "note": "Third-party rule pack (CARE, arXiv 2607.21642), loaded through kavach/rulepacks/care_adapter.py; "
                          "its own rule ids are passed through."} if rid.startswith("CARE") else UNRECORDED("Internal mechanism."))
        add(rid, minister, cls, asserts, verdict, "", needle, deriv, {"action_kinds_today": "see code"})

    path = ROOT / "kavach/data/rule_registry.json"
    path.write_text(json.dumps({
        "schema": 1,
        "about": "One entry per rule id Kavach can emit. Bootstrapped by evaluation/analysis_adhoc/build_rule_registry.py; "
                 "edit this file directly from now on. Loaded by kavach/rule_registry.py. Not read at decision time.",
        "rules": out}, indent=1, ensure_ascii=False) + "\n")
    print("wrote", path, len(out), "entries")


if __name__ == "__main__":
    main()
