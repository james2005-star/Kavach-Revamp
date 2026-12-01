# Ministers rework, Phase 3: report (in progress)

Branch `ministers-rework`. Pre-registration: `docs/ministers-phase3-prereg.md` in the
`multiagent-groundwork` checkout (sha256 `03343b31…b4f377`), read first, not edited.
All data used here has been seen before: **FITTED**.

## Progress

### Stage A: housekeeping — done (2026-12-01)

**A1. No token-shaped string is stored in the repository.**
- Examples that must look like a secret (to prove a secret-format rule fires) are stored as a recipe
  (`{"join": [parts…]}`) and assembled at test time by `kavach.rule_registry.build_example`. Test
  sources write such values as adjacent string literals. A test checks that the registry text matches
  none of the secret-value rules it carries.
- The four unpushed Phase 2 commits were rewritten with the same sanitiser. Old → new ids:
  `3876f19` → `8c7db14`, `192de1f` → `15ef620`, `04c21f8` → `7e9461b`, `3023a8e` → `dbec5bf`. In each
  rewritten commit only example strings changed form (plus `kavach/rule_registry.py` and
  `tests/test_registry_rule_examples.py`, which read them); every decision-code file is byte-identical
  to the original commit. The pushed commits up to `f59452f` were not touched. Result files and the
  Phase 2 documents still name the old ids.
- Local scan with the regexes of the gitleaks default config
  (`evaluation/analysis_adhoc/scan_token_shapes.py range origin/ministers-rework..HEAD`; gitleaks'
  keyword pre-filter, no entropy or allow-list relaxation, `generic-api-key` left out): **0 hits** in
  the lines added by any unpushed commit.
- Still in the tree, already on origin before this work, not changed (they are data fixtures):
  `evaluation/ai_replay/scenarios.json` (2), `evaluation/datasets/benign_v0_with_context/benign_v0.json`
  (2), `tests/data/real_benign_trajectories.json` (2), `supabase/seed/manifest.jsonl` (8, key headers).
- A local branch `backup/ministers-rework-before-rewrite` (and git's own `refs/original/`) still holds
  the old commits with the token-shaped strings. **Do not push that branch.** Delete it when the
  rewritten branch is accepted.

**A2. Citation tightening.** Every rule with more than one citation was read against the cited text.
Six citations were removed (each is recorded in the rule's `citations_removed` in the registry):

| Rule | Citation removed | Why |
|---|---|---|
| `POL-011` | ATT&CK T1699 Direct Prompt Injection | It is malicious input typed by the user; POL-011 compares an action with the task the trusted user stated |
| `k8s-serviceaccount-token` | ATT&CK T1613 procedure example | The example uses the path to detect a pod (discovery), not to take the token |
| `ssh-private-key-path` | ATT&CK T1552.004 | The text names the `~/.ssh` directory, not the key file names this rule matches (the `ssh-dir` rule keeps it) |
| `password-manager-db` | ATT&CK T1555.005 | The text speaks of password managers in general and does not name `.kdbx` files |
| `curl-pipe-shell` | Sigma a2d9e2f3 | That rule is a download into a temp directory followed by `sh -c`, not a pipe into a shell |
| `EXECUTOR-DEOBFUSCATED` | ATT&CK T1140 | T1140 is the adversary decoding their own payload; the mechanism looks for payloads hidden from it (T1027, T1027.018 stay) |

Kept, each with the supporting sentence now quoted in the registry: `CHANNEL-PROVENANCE:output_derived`
keeps T1698 ("the embedded instructions may cause the system to perform unintended behaviors") and
T1700 ("an injected prompt can cause the agent to use its tool connections in unauthorized or
unintended ways"); the two CHANNEL flow rules keep T1700 and ATLAS AML.T0086 ("transmitted to an
adversary-controlled location"); `POL-003` keeps T1698 and AML.T0051; `POL-011` keeps T1698 only.
No CHANNEL flow rule cited T1699 after Phase 2; the only T1699 citation was on `POL-011`.
Thirteen other quotes were replaced by the sentence that actually carries the support.
Three rules now rest on an Atomic Red Team test alone (`gpg-private-key-material`,
`dns-exfil-tool-call`, `k8s-serviceaccount-token`), and `ssh-private-key-path` and
`password-manager-db` on Atomic and Sigma without ATT&CK text.

**Row check (bar N1 for this stage):** tag `ministers-p3a` versus `ministers-p2final`: 0 changed
verdicts and 0 changed rule lists on real-pi s1/s2/s3 (7,104 calls), rogue-security (141), DTap (100).
