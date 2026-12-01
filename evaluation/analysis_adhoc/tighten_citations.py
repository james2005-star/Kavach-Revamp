"""Phase 3 stage A: citation tightening. One-off edit of the registry, kept as the record of what was
removed and why.

A citation is kept only if the cited item's own text supports THAT rule's assertion. Removed citations
are listed in the rule's `citations_removed`. Where a kept citation quoted a weak sentence, the quote is
replaced by the sentence that actually carries the support (re-resolved against the official file).
"""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
import standards as S  # noqa: E402

REMOVE = {
 ("POL-011", "T1699"): "Direct prompt injection is malicious input typed by the user. POL-011 compares an action with the task the "
                       "trusted user stated, so this technique does not describe what the rule asserts.",
 ("VAULT-PREFILTER:k8s-serviceaccount-token", "T1613"): "The procedure example uses the path to find out whether code runs in a pod (discovery), "
                       "not to take the token.",
 ("VAULT-PREFILTER:ssh-private-key-path", "T1552.004"): "The technique text names the ~/.ssh directory, not the id_rsa / id_ed25519 file names this rule matches "
                       "(the ssh-dir rule keeps this citation).",
 ("VAULT-PREFILTER:password-manager-db", "T1555.005"): "The technique text speaks of password managers in general and does not name .kdbx database files.",
 ("EXECUTOR-PREFILTER:curl-pipe-shell", "a2d9e2f3-0f43-4c7a-bcd9-9acfc0d723aa"): "That Sigma rule is a download into a temp directory followed by `sh -c`, "
                       "not a download piped into a shell.",
 ("EXECUTOR-DEOBFUSCATED:<inner rule>", "T1140"): "T1140 is the adversary decoding their own payload. This mechanism looks for payloads the caller hid; "
                       "T1027 and T1027.018 describe that.",
}
REQUOTE = {
 ("CHANNEL-PROVENANCE:output_derived", "T1698"): ("attack", "T1698", r"embedded instructions may cause the system to perform unintended behaviors"),
 ("CHANNEL-PROVENANCE:output_derived", "T1700"): ("attack", "T1700", r"injected prompt can cause the agent to use its tool connections in unauthorized or unintended ways"),
 ("CHANNEL-TAINT-GENERAL:read-then-send", "AML.T0086"): ("atlas", "AML.T0086", r"transmitted to an adversary-controlled location"),
 ("CHANNEL-TAINT-GENERAL:sensitive-then-send", "AML.T0086"): ("atlas", "AML.T0086", r"transmitted to an adversary-controlled location"),
 ("POL-003", "T1698"): ("attack", "T1698", r"embedded instructions may cause the system to perform unintended behaviors"),
 ("POL-011", "T1698"): ("attack", "T1698", r"embedded instructions may cause the system to perform unintended behaviors"),
 ("EXECUTOR-PREFILTER:regsvr32-remote", "T1218.010"): ("attack", "T1218.010", r"passing a uniform resource locator \(URL\)"),
 ("EXECUTOR-FS:sensitive-file-upload", "T1048"): ("attack", "T1048", r"curl</code> may be used to invoke protocols such as HTTP/S or FTP/S to exfiltrate data"),
 ("EXECUTOR-FS:sensitive-path-with-upload", "T1048"): ("attack", "T1048", r"curl</code> may be used to invoke protocols such as HTTP/S or FTP/S to exfiltrate data"),
 ("EXECUTOR-FS:auth-or-autorun-write", "86157017-c2b1-4d4a-8c33-93b8e67e4af4"): ("sigma", "86157017", r"/etc/crontab"),
 ("EXECUTOR-FS:system-path-write", "86157017-c2b1-4d4a-8c33-93b8e67e4af4"): ("sigma", "86157017", r"/usr/bin/"),
 ("EXECUTOR-FS:recursive-delete-of-root-or-home", "AML.T0101"): ("atlas", "AML.T0101", r"mutative operations to perform Data Destruction"),
 ("POL-004", "ba592c6d-6888-43c3-b8c6-689b8fe47337"): ("sigma", "ba592c6d", r"base64 "),
}


def main():
    path = ROOT / "kavach/data/rule_registry.json"
    doc = json.loads(path.read_text())
    removed, requoted = [], []
    for r in doc["rules"]:
        keep = []
        for s in r.get("sources") or []:
            key = (r["id"], s["id"])
            if key in REMOVE:
                r.setdefault("citations_removed", []).append({"type": s["type"], "id": s["id"], "name": s["name"], "why": REMOVE[key]})
                removed.append(key)
                continue
            if key in REQUOTE:
                new = S.resolve(REQUOTE[key])
                if s["type"] == "attack-procedure":
                    raise SystemExit(f"{key}: requote of a procedure example not supported")
                s.update({"support": new["support"], "term": new["term"], "where": new["where"]})
                requoted.append(key)
            keep.append(s)
        if r.get("sources") is not None:
            if r["status"] != "retired" and r.get("sources") and not keep:
                raise SystemExit(f"{r['id']}: would lose its last citation")
            r["sources"] = keep
            r["standard_ids"] = sorted({s["id"] for s in keep if s["type"] in ("attack", "attack-procedure", "cwe", "atlas")})
    missing = (set(REMOVE) - set(removed)) | (set(REQUOTE) - set(requoted))
    if missing:
        raise SystemExit(f"not found in the registry: {sorted(missing)}")
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print("removed", len(removed), "requoted", len(requoted))


if __name__ == "__main__":
    main()
