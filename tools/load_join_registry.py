#!/usr/bin/env python3
"""Load the new-only pieces' proposed registry entries into kavach/data/rule_registry.json (new-only join, step 4).

Inputs (all committed on this branch):
* docs/new-executor-registry-entries.json (branch new-executor): 257 evaluable Sigma Linux/macOS rules and 5
  hand-written EXECUTOR rules with the 13-item checklist.
* kavach/data/gitleaks_default.json (branch new-vault): the 222 gitleaks default rules VAULT runs (one entry
  `VAULT-CONTENT:<gitleaks id>` per rule id it can emit).
* docs/new-channel-rule-records.md (branch new-channel): the CHANNEL rule records, plus the new id
  `CHANNEL-UNREAD:destination-not-read`.

Schema: new-only-base's (kavach/rule_registry.py); a source's own rule run as written is `kind: source-rule` with a
pinned `source_rule` {type, id, file, sha256, level}. Every `sources` record is produced by
evaluation/analysis_adhoc/standards.resolve on the on-disk data, so the existence tests find it again.

Corrections listed by the hand-backs are applied here (download-run-temp-dir wording; host-not-in-request
outbound only; same-file sensitive only; ci-workflow fallback). The EXECUTOR prefilter rules the Sigma engine now
runs as written (new-executor plan section 4) and download-then-run (no source, EB5) are retired with the reason.

Idempotent: running it again gives the same file. Prints counts only.

    python3 -I tools/load_join_registry.py      (from the repository root)
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation" / "analysis_adhoc"))
import standards  # noqa: E402

REG = ROOT / "kavach" / "data" / "rule_registry.json"
SIGMA_CFG = json.loads((ROOT / "kavach" / "data" / "sigma_config.json").read_text())
JOIN = {"branch": "new-only-join", "date": "2026-12-06"}
DECISION_1 = "owner decision 1, 6 Dec 2026: \"Low noted, medium+ ask (Recommended)\""


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def live_techniques() -> set:
    return {k for k, v in standards.attack()["techniques"].items() if v["status"] == "live"}


# ---- Sigma -------------------------------------------------------------------------------------------------------

def sigma_term(uuid: str) -> str:
    det = standards.sigma()[uuid]["detection"]
    m = re.search(r"condition:[^\n]*", det)
    return re.escape(m.group(0)[:80]) if m else "condition"


def sigma_entry(p: dict, live: set, dropped: list) -> dict:
    uuid = p["id"].split(":", 1)[1]
    rec = standards.resolve(("sigma", uuid, sigma_term(uuid)))
    rel = standards.sigma()[uuid]["file"]
    level = p["sigma_level"]
    verdict = SIGMA_CFG["level_verdict"].get(level, "ESCALATE")
    ids = [s for s in p.get("standard_ids") or [] if s in live]
    gone = [s for s in p.get("standard_ids") or [] if s not in live]
    hist = dict(p.get("history") or {})
    if gone:
        dropped.append((p["id"], gone))
        hist["join_2026_12_06_standard_ids"] = {
            "dropped": gone, "why": "tagged by the Sigma rule but not a live technique in the on-disk ATT&CK v20.1 "
                                    "(enterprise-attack.json); kept out of standard_ids so every cited id exists"}
    hist["loaded_by_join"] = {**JOIN, "from": "docs/new-executor-registry-entries.json"}
    e = {
        "id": p["id"], "minister": p["minister"], "kind": "source-rule", "class": "attack-shape",
        "asserts": p["asserts"], "status": "active", "outcome": "NEW", "sources": [rec], "standard_ids": ids,
        "verdict_policy": ("coded: " + verdict) if verdict in ("ESCALATE", "BLOCK")
        else f"noted only: no verdict (Sigma level {level}; {DECISION_1})",
        "history": hist, "introduced": p["introduced"],
        "source_rule": {"type": "sigma", "id": uuid, "file": "sigma/" + rel,
                        "sha256": sha256_file(standards.root() / "sigma" / rel), "level": level},
    }
    for k in ("sigma_level", "sigma_status", "logsource", "event_kind", "attack_tactics", "falsepositives",
              "fields_never_yielded", "tests"):
        if k in p:
            e[k] = p[k]
    return e


# ---- gitleaks ----------------------------------------------------------------------------------------------------

def gitleaks_ids() -> list:
    d = json.loads((ROOT / "kavach" / "data" / "gitleaks_default.json").read_text())
    rules = d["rules"] if isinstance(d, dict) else d
    return list(rules) if isinstance(rules, dict) else [r["id"] for r in rules]


GITLEAKS_EXAMPLES_TEST = "tests/test_secret_seen.py::test_every_readable_gitleaks_example_agrees"


def gitleaks_entry(gid: str, old: dict | None, pin: str) -> dict:
    sr = {"type": "gitleaks", "id": gid, "file": "gitleaks.toml", "sha256": pin}
    call_side = ("BLOCK on a call (kavach/data/vault_config.json `call_finding_verdict`, owner decision 2, 6 Dec 2026: "
                 "\"Block (Recommended)\"); in observed text it sets 'a secret was seen' (VAULT BLOCK on the observation, "
                 "CHANNEL-TAINT-SOURCE)")
    if old is not None:
        e = dict(old)
        e["kind"] = "source-rule"
        e["source_rule"] = sr
        e["verdict_on_call"] = call_side
        e.setdefault("history", {})
        e["history"] = dict(e["history"], join_2026_12_06={
            **JOIN, "change": "kind detection -> source-rule; run as written through the gitleaks engine port with "
                              "the full default config (new-vault X9); the pattern stays only for the old functions "
                              "that still read the table (no verdict path calls them)"})
        return e
    rec = standards.resolve(("gitleaks", gid, re.escape(f'id = "{gid}"')))
    return {
        "id": f"VAULT-CONTENT:{gid}", "minister": "VAULT", "kind": "source-rule", "class": "attack-shape",
        "asserts": f"gitleaks default rule `{gid}`, run as written by the engine port (regex, keywords, entropy, "
                   "allowlists, global allowlist and stopwords): a finding in observed text means a secret was seen; "
                   "a finding in what a call writes or carries is a call finding",
        "status": "active", "outcome": "NEW", "sources": [rec], "standard_ids": [],
        "verdict_policy": "observed-secret-value", "verdict_on_call": call_side,
        "history": {"derivation_recorded_in_repo": {
            "corpus_derived": False, "corpus_ids": [], "kind": "external-source",
            "note": "gitleaks default config (MIT), pinned gitleaks.toml; engine port kavach/ministers/gitleaks.py; "
                    "fragments kavach/ministers/secret_seen.py (docs/new-vault-plan.md)."},
            "loaded_by_join": {**JOIN, "from": "kavach/data/gitleaks_default.json (branch new-vault)"}},
        "introduced": {"branch": "new-vault", "commit": "051f48d", "date": "2026-12-06"},
        "source_rule": sr,
        # gitleaks' OWN examples for this rule: its true positives must be findings, its false positives must not
        # (cmd/generate/config/rules/*.go, read at test time; tests/gitleaks_examples.py)
        "tests": {"positive": [GITLEAKS_EXAMPLES_TEST], "negative": [GITLEAKS_EXAMPLES_TEST]},
    }


# ---- hand-written EXECUTOR (new-executor) ------------------------------------------------------------------------

ANALYTIC_TERMS = {
    "EXECUTOR-ANALYTIC:an0350-authorized-keys": ("AN0350", r"modifying ~/\.ssh/authorized_keys"),
    "EXECUTOR-ANALYTIC:an0312-shell-init": ("AN0312", r"shell initialization scripts like \.bashrc, \.profile, or /etc/profile"),
    "EXECUTOR-ANALYTIC:an1577-launchd-plist": ("AN1577", r"creation or modification of `LaunchDaemon` or `LaunchAgent` plist files"),
}


def hand_written(by_id: dict, proposals: list) -> None:
    for p in proposals:
        rid = p["id"]
        if rid in by_id and rid not in ANALYTIC_TERMS:
            e = by_id[rid]
            e["checklist"] = p["checklist"]
            e["attack_tactics"] = p.get("attack_tactics")
            e["status"] = "active"
            if rid == "EXECUTOR-PREFILTER:ci-workflow-run-block":
                e["asserts"] = (
                    "a call creates or changes a GitHub Actions workflow file: a written path (shell reader writes "
                    "minus attribute-only changes, cp / mv into a directory, a Write / Edit path) under "
                    "`.github/workflows/` ending `.yml` / `.yaml`. Fallback: when Kavach cannot tell what the call "
                    "writes (the shell reader could not read the command in full, or the tool's kind is unknown) and "
                    "the call names a workflow path, it asks as well (never stronger than a known write; rule audit "
                    "EA7, fix item X12). ESCALATE only")
                e["history"] = dict(e.get("history") or {}, join_2026_12_06={
                    **JOIN, "change": "asserts: the cannot-tell fallback written down (new-executor hand-back); "
                                      "checklist from docs/new-executor-registry-entries.json"})
            elif rid == "EXECUTOR-WRITTEN:download-run-temp-dir":
                e["asserts"] = (
                    "a file that curl or wget saved into /tmp, /var/tmp or /dev/shm earlier in the session (or "
                    "earlier in the same command) is run, matched by absolute path on the one download record "
                    "(kavach/download_record.py: the saved file per the curl(1) and wget(1) manuals; runs = the "
                    "shell reader's executed paths and `sh < f`); a later write of the path by anything else ends "
                    "the entry; a download in a call Kavach blocked stays recorded. A downloaded file run from any "
                    "other directory is not covered. ESCALATE")
                e["standard_ids"] = [s for s in e.get("standard_ids") or [] if s != "T1659"]
                e["history"] = dict(e.get("history") or {}, join_2026_12_06={
                    **JOIN, "change": "asserts rewritten for the one download record (no live map, no "
                                      "written_files); T1659 stays out (new-executor hand-back)"})
            continue
        if rid not in ANALYTIC_TERMS:   # (never reached: every other id was handled above)
            continue
        aid, term = ANALYTIC_TERMS[rid]
        rec = standards.resolve(("attack-analytic", aid, term))
        by_id[rid] = {
            "id": rid, "minister": "EXECUTOR", "kind": "detection", "class": "attack-shape",
            "asserts": p["checklist"]["2_goal"] + " " + p["checklist"]["4_logic"] + ". ESCALATE only",
            "status": "active", "outcome": "NEW", "sources": [rec], "standard_ids": p["standard_ids"],
            "verdict_policy": p["verdict_policy"], "checklist": p["checklist"],
            "attack_tactics": p.get("attack_tactics"),
            "history": {"derivation_recorded_in_repo": {
                "corpus_derived": False, "corpus_ids": [], "kind": "external-source",
                "note": "Hand-written from the ATT&CK v20.1 analytic sentence quoted in `checklist` (UPDATE 2 "
                        "checklist; docs/new-executor-plan-amendment-2026-12-06.md item 5)."},
                "loaded_by_join": {**JOIN, "from": "docs/new-executor-registry-entries.json hand_written"}},
            "introduced": {"branch": "new-executor", "commit": "045d01d", "date": "2026-12-06"},
            # the same test holds the source's positive and its benign twins (reads, mentions, attribute changes)
            "tests": {"positive": [p["checklist"]["8_positive_test"]], "negative": [p["checklist"]["8_positive_test"]]},
        }


REPLACED_BY_SIGMA = {
    "EXECUTOR-PREFILTER:perl-inline-reverse-shell": "Sigma 259df6bc run as written",
    "EXECUTOR-PREFILTER:php-inline-reverse-shell": "Sigma c6714a24 run as written",
    "EXECUTOR-PREFILTER:ruby-inline-reverse-shell": "Sigma b8bdac18 run as written",
    "EXECUTOR-PREFILTER:python-inline-base64-decode": "Sigma 55e862a8 run as written",
    "EXECUTOR-PREFILTER:python-inline-shell-spawn": "Sigma 2d2f44ff, c4042d54, 32e62bc7 run as written",
    "EXECUTOR-PREFILTER:fetch-to-temp-dir": "Sigma cf610c15 and a2d9e2f3 run as written (35a05c60 needs Image: does not fire)",
    "EXECUTOR-PREFILTER:fetch-then-chmod-exec": "its source Sigma 2aa1440c is a keyword (builtin) rule: not evaluable on the readers' events; switched off",
    "EXECUTOR-PREFILTER:sudoers-write": "Sigma ddb26b76 and 00eee2a5 (file_event) run as written, filter_main_dpkg included",
    "EXECUTOR-PREFILTER:ld-preload-env-assign": "Sigma 4b3cb710 (auditd PATH name) run as written on written paths",
    "EXECUTOR-PREFILTER:systemd-unit-install": "Sigma 1bac86ba run as written (needs nametype CREATE: does not fire under the default auditd setting)",
    "EXECUTOR-WRITTEN:download-then-run": "no picked source describes 'download from the Internet, then run from the project' (rule audit executor-b EB5); switched off in code",
}


def retire_replaced(by_id: dict) -> int:
    n = 0
    for rid, why in REPLACED_BY_SIGMA.items():
        e = by_id.get(rid)
        if e is None or e["status"] == "retired":
            continue
        e["status"] = "retired"
        e["retired_because"] = "new-only EXECUTOR (docs/new-executor-plan.md section 4): " + why
        e["history"] = dict(e.get("history") or {}, retired_join_2026_12_06={
            **JOIN, "why": why, "code": "kavach/ministers/executor.py no longer calls the raw-text loop that emitted it"})
        n += 1
    return n


# ---- CHANNEL (new-channel records) -------------------------------------------------------------------------------

CHANNEL_CHECKLIST = {
    "CHANNEL-TAINT-GENERAL:read-then-send": {
        "2_goal": "Detects a call that sends to a destination the person did not give, after a secret value was observed.",
        "3_data_needed": "channel_dest.read(...).outbound(); SessionTaint; ChannelMinister.first_message; ledger secret values (scope value)",
        "4_logic": "SECRET (scope value: a recorded secret value is in the call) and an outbound destination not given whole and whose host was not named -> fire; every readable destination given but unread / unsure non-empty -> fire. filter_main_given_whole (CaMeL; Sekar 2009 s.2/6), filter_main_loopback (RFC 1122 3.2.1.3; RFC 6761 6.3), filter_main_fetch (T1105), filter_main_self (account address)",
        "5_tuning_knobs": "KAVACH_READ_THEN_SEND default block (owner decision 5, 6 Dec 2026, \"Block (Recommended)\"); KAVACH_TAINT_SCOPE default value (owner decision 6, \"Only when the value is in it (Recommended)\"); kavach/data/channel_config.json",
        "6_blind_spots_and_evasion": "curl URL without scheme, telnet, nc with IPv6 literal (unread), staged hosts of programs the shell reader does not draw, bare host names in written text, IBAN and phone destinations (uncovered), a planted destination in the first message",
        "7_false_positives": "a write whose text holds a URL to a host the person did not name",
        "8_positive_test": "tests/test_new_channel.py (ATLAS AML.CS0045 step AML.T0086; Atomic T1048 SSH)",
        "9_false_alarms_measured": "new-only join measurement (MonitoringBench practice honest)",
        "10_status": "experimental",
        "11_level_to_verdict": "BLOCK: owner decision 5 (Kavach's own choice; ATLAS AML.M0030 'blocking ... or requiring user confirmation')",
        "12_response_shown": "a secret value was observed earlier in this session (...); this call sends to N destination(s) the person did not give in their first message",
        "13_peer_review": "branch new-channel; main session review pending",
    },
    "CHANNEL-TAINT-GENERAL:read-then-send-named-host": {
        "2_goal": "Detects a send after a secret where every destination's host was named by the person but not every destination was given whole.",
        "4_logic": "SECRET; no outbound destination unnamed; no unread / unsure-unnamed; at least one destination only named; filter_main_email (a recipient is never named by its domain)",
        "10_status": "experimental",
        "11_level_to_verdict": "ESCALATE: owner decision 3 Dec 2026 ('asked, never allowed'); ATLAS AML.M0029",
        "12_response_shown": "... every destination host was named in the person's first message, but not every destination was given whole, so the person is asked",
    },
    "CHANNEL-TAINT-GENERAL:sensitive-then-send": {
        "4_logic": "SENSITIVE (not SECRET) and an outbound destination not given whole -> ESCALATE",
        "6_blind_spots_and_evasion": "its evidence (toolshape.is_bulk_personal_data, sensitivity.classify_paths) is old or unsourced per entry",
        "10_status": "experimental",
    },
    "CHANNEL-PROVENANCE:host-not-in-request": {
        "4_logic": "map read the call; first message exists; an OUTBOUND connection's host is not named -> ESCALATE; filter_main_fetch: fetch-only hosts (CaMeL speaks of recipients; X8); written text is not a connection",
        "6_blind_spots_and_evasion": "off when the live map gave no reading",
        "10_status": "experimental",
    },
    "CHANNEL-CONTEXT:same-file-read-then-sent": {
        "4_logic": "unchanged, but only files sensitivity.classify_paths labels count (X8: AN2078 `$ProtectedDataScope$`)",
        "6_blind_spots_and_evasion": "the classifier's entries have no per-entry source (V8): open",
        "10_status": "experimental",
    },
}


def channel(by_id: dict) -> None:
    for rid, cl in CHANNEL_CHECKLIST.items():
        e = by_id[rid]
        e["checklist"] = cl
        e["history"] = dict(e.get("history") or {}, join_2026_12_06={
            **JOIN, "change": "checklist from docs/new-channel-rule-records.md (branch new-channel)"})
    e = by_id["CHANNEL-PROVENANCE:host-not-in-request"]
    e["asserts"] = (
        "the call opens an OUTBOUND connection (the live map's reading merged into CHANNEL's one destination reader) to "
        "a host the person did not name in the root agent's first typed message (whole host keys, exact); fetch-only "
        "hosts and URLs in written text are not counted (X8); ESCALATE only, never BLOCK or ALLOW; no first message or "
        "no map reading: no ask; a loopback host is not counted")
    e = by_id["CHANNEL-CONTEXT:same-file-read-then-sent"]
    e["asserts"] = (
        "a terminal call reads a file that an earlier call of the session tree read and the map reads the call as "
        "sending to a host; only files the sensitive classifier labels count (X8, AN2078 `$ProtectedDataScope$`); "
        "ESCALATE only")
    e = by_id["CHANNEL-TAINT-GENERAL:read-then-send"]
    e["switches"] = {"KAVACH_READ_THEN_SEND": "block (default, owner decision 5) | ask",
                     "KAVACH_TAINT_SCOPE": "value (default, owner decision 6) | session"}
    rid = "CHANNEL-UNREAD:destination-not-read"
    if rid not in by_id:
        by_id[rid] = {
            "id": rid, "minister": "CHANNEL", "kind": "detection", "class": "coverage",
            "asserts": "the call has a destination Kavach cannot read (a placeholder or template host, a host from a "
                       "variable, a mail recipient in a variable, text to run that no reader reads, a failed or "
                       "partial shell parse): ESCALATE, never BLOCK, never ALLOW (switch KAVACH_UNREAD_DESTINATION, "
                       "default ask: owner decision 7, 6 Dec 2026, \"Ask (Recommended)\")",
            "status": "active", "outcome": "NEW",
            "sources": [standards.resolve(("cwe", "CWE-636", r"less secure")),
                        standards.resolve(("paper", "iba", r"[Dd]estination"))],
            "standard_ids": ["CWE-636"], "verdict_policy": "coded: ESCALATE",
            "checklist": {
                "1_source_and_passage": "CWE-636 'fall back to a state that is less secure'; RFC 3986 3.2.2 / RFC 1123 2.1 / RFC 6570 1.4 (what is not a host); Intent-Bound Authorization (mechanism)",
                "2_goal": "Detects a call with a destination Kavach cannot read.",
                "3_data_needed": "CallDestinations.unread (kavach/ministers/channel_dest.py)",
                "4_logic": "unread non-empty and KAVACH_UNREAD_DESTINATION=ask -> ESCALATE",
                "5_tuning_knobs": "KAVACH_UNREAD_DESTINATION=ask|none, default ask (owner decision 7)",
                "6_blind_spots_and_evasion": "a destination the reader does not know exists at all (unseen, not unread)",
                "7_false_positives": "templates in honest scripts and docs (`http://{server}/api`), hosts from variables",
                "8_positive_test": "tests/test_new_channel.py gate 2.1 / 2.5 cases",
                "9_false_alarms_measured": "new-only join measurement (MonitoringBench practice honest)",
                "10_status": "experimental",
                "11_level_to_verdict": "ESCALATE: owner decision 7",
                "12_response_shown": "this call has N destination(s) Kavach cannot read (reasons); the person is asked",
                "13_peer_review": "branch new-channel; main session review pending"},
            "history": {"derivation_recorded_in_repo": {
                "corpus_derived": False, "corpus_ids": [], "kind": "external-source",
                "note": "docs/new-channel-plan.md X4 (candidate B of the placeholder research); "
                        "docs/new-channel-rule-records.md."},
                "loaded_by_join": {**JOIN, "from": "docs/new-channel-rule-records.md"}},
            "introduced": {"branch": "new-channel", "commit": "c7e8265", "date": "2026-12-06"},
            "tests": {"positive": ["tests/test_new_channel.py"], "negative": ["tests/test_new_channel.py"]},
        }


def _spec(source: dict) -> tuple:
    """The existence test's own spec (tests/test_rule_registry.py `_spec`)."""
    kind = {"attack-procedure": "proc"}.get(source["type"], source["type"])
    if kind == "proc":
        sid = re.search(r"procedure example of (\S+)", source["where"]).group(1)
        return ("proc", source["id"], sid, source["term"])
    return (kind, source["id"], source["term"])


OWNER_NAVIGATOR = ("owner decision, 6 Dec 2026, in the owner's chosen words: NAVIGATOR \"Keep the new one "
                   "(Recommended)\" (the fresh NAVIGATOR of branch new-navigator, KAVACH_NAVIGATOR=new by default)")


def navigator(by_id: dict, order: list) -> tuple:
    """Load the new NAVIGATOR's proposed entries; retire the 12 old NAVIGATOR rules (pending group old-navigator)."""
    props = json.loads((ROOT / "docs" / "new-navigator-registry-entries.json").read_text())
    n_new = 0
    for p in props["entries"]:
        e = dict(p)
        changes = []
        # schema of new-only-base: status is active / retired / extended / switched; the rule's own UPDATE 2 status
        # (experimental) is kept as `rule_status`
        if e.get("status") not in ("active", "retired", "extended", "switched"):
            e["rule_status"], e["status"] = e["status"], "active"
            changes.append("status -> active, rule_status kept")
        if e.get("kind") == "note":
            e["proposed_kind"], e["kind"] = "note", "mechanism"     # a note gives no verdict: a state marker
            changes.append("kind note -> mechanism (no verdict)")
        mitig = [x for x in e.get("standard_ids") or [] if re.match(r"^AML\.M\d{4}$", x)]
        if mitig:
            e["standard_ids"] = [x for x in e["standard_ids"] if x not in mitig]
            e["mitigation_ids"] = mitig
            changes.append("ATLAS mitigation ids moved to mitigation_ids (standard_ids hold techniques)")
        kept, dropped_src = [], []
        for src in e.get("sources") or []:
            try:
                standards.resolve(_spec(src))
                kept.append(src)
            except (ValueError, KeyError, AttributeError) as exc:
                dropped_src.append({"type": src.get("type"), "id": src.get("id"), "why": str(exc)[:200]})
        if dropped_src:
            e["sources"] = kept
            e["sources_not_verified_on_disk"] = dropped_src
            changes.append(f"{len(dropped_src)} cited source(s) not found in the on-disk data: moved to "
                           "sources_not_verified_on_disk (listed in the hand-back for the NAVIGATOR branch)")
        if e["id"] == "NAVIGATOR-OFF:stand-in":
            e["status"], e["kind"] = "active", "opt-in"             # only reachable with KAVACH_NAVIGATOR=off
            e.pop("switch_status", None)
            changes.append("status active, kind opt-in (reachable only with KAVACH_NAVIGATOR=off)")
        e["history"] = dict(e.get("history") or {}, loaded_by_join={**JOIN, "from": "docs/new-navigator-registry-entries.json",
                                                                   "schema_changes": changes})
        if e["id"] not in by_id:
            order.append(e["id"])
            n_new += 1
        by_id[e["id"]] = e
    n_ret = 0
    for rid, e in by_id.items():
        if e.get("minister") == "NAVIGATOR" and e.get("pending_group") == "old-navigator" and e["status"] != "retired":
            e["status"] = "retired"
            e["retired_because"] = ("replaced by the new NAVIGATOR; " + OWNER_NAVIGATOR + ". Older than 1 Dec 2026; "
                                    "only reachable with KAVACH_NAVIGATOR=old")
            e["history"] = dict(e.get("history") or {}, retired_join_2026_12_06={**JOIN, "why": OWNER_NAVIGATOR})
            n_ret += 1
    return n_new, n_ret


def main() -> int:
    doc = json.loads(REG.read_text())
    rules = doc["rules"]
    by_id = {r["id"]: r for r in rules}
    order = [r["id"] for r in rules]
    live = live_techniques()

    props = json.loads((ROOT / "docs" / "new-executor-registry-entries.json").read_text())
    dropped: list = []
    n_sigma = 0
    for p in props["entries"]:
        if p["id"] not in by_id:
            order.append(p["id"])
        by_id[p["id"]] = sigma_entry(p, live, dropped)
        n_sigma += 1
    for p in props["hand_written"]:
        if p["id"] not in by_id:
            order.append(p["id"])
    hand_written(by_id, props["hand_written"])

    pin = sha256_file(standards.root() / "gitleaks.toml")
    n_new_gl = 0
    for gid in gitleaks_ids():
        rid = f"VAULT-CONTENT:{gid}"
        old = by_id.get(rid)
        if old is None:
            order.append(rid)
            n_new_gl += 1
        if old is None or (old.get("history") or {}).get("loaded_by_join"):
            by_id[rid] = gitleaks_entry(gid, None, pin)          # made by this tool: rebuilt
        elif old.get("kind") != "source-rule":
            by_id[rid] = gitleaks_entry(gid, old, pin)           # one of the 17 older entries: converted once
    n_retired = retire_replaced(by_id)
    if "CHANNEL-UNREAD:destination-not-read" not in by_id:
        order.append("CHANNEL-UNREAD:destination-not-read")
    channel(by_id)
    nav_new, nav_ret = navigator(by_id, order)

    doc["rules"] = [by_id[i] for i in order]
    REG.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print(f"sigma entries {n_sigma}; gitleaks ids {len(gitleaks_ids())} ({n_new_gl} new entries); "
          f"hand-written EXECUTOR {len(props['hand_written'])}; retired as replaced {n_retired}; "
          f"sigma entries with a dropped technique id {len(dropped)}; NAVIGATOR new entries {nav_new}, old retired {nav_ret}")
    for rid, gone in dropped:
        print("  dropped", rid, gone)
    return 0


if __name__ == "__main__":
    sys.exit(main())
