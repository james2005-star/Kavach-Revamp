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

### Stage B: agent-configuration integrity — done (2026-12-01)

**What it is.** A new rule class inside EXECUTOR, ids `EXECUTOR-AGENTCFG:*`, off unless
`KAVACH_MINISTER_AGENTCONFIG` is on. When a call writes or edits a file, or runs a shell command that
changes one, and that file is one a coding agent's own documentation names as its settings, an
instruction file it loads by itself, a skill / command / sub-agent it loads by itself, or its list of
tool servers, the call goes to a human (ESCALATE). It never gives BLOCK and never fires on a read.

**Why a rule class and not a fifth minister.** The coordinator and the Speaker are built around the
four named ministers (and ministers may not be renamed). The question asked is EXECUTOR's own question
("what does this call change on disk?"), and the code reuses EXECUTOR's existing reading of which paths
a shell command changes. It runs only when no existing EXECUTOR rule matched, so it cannot replace or
weaken an existing verdict.

**Four rules** (registry status `switched`, a new status: live only when the entry's `switch` variable
is on; the registry refuses a `switched` rule whose verdict is anything but ESCALATE):

| Rule | Fires on a change to |
|---|---|
| `agent-settings-write` | `managed-settings.json`, `~/.claude.json`, `.codex/config.toml`, `.gemini/settings.json` (and `.claude/settings.json`, `.claude/settings.local.json`, which the existing Kavach self-protection rule already BLOCKs first) |
| `agent-instruction-file-write` | `CLAUDE.md`, `CLAUDE.local.md`, files under `.claude/rules`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.gemini/system.md`, `.github/copilot-instructions.md`, files under `.github/instructions` |
| `agent-skill-or-subagent-write` | files under `.claude/skills`, `.claude/commands`, `.claude/agents`, `.gemini/extensions`; `gemini-extension.json` |
| `agent-mcp-config-write` | `.mcp.json` |

The list is data: `kavach/data/agent_control_files.json`, 21 entries. Each entry names the saved page
it came from and the exact text found there; a test fails if that text is not in the saved copy.

**Sources opened (all on 2026-12-01; copies with URL, date and sha256 in
`~/Desktop/kavach-data/standards/agent-config-docs/SOURCES.json`).**
- MITRE ATLAS 5.6.0 `AML.T0081` Modify AI Agent Configuration (official `ATLAS.yaml`): "Adversaries may
  modify the configuration files for AI agents on a system"; "modifications to the system prompt …
  modification to settings of connected tools"; "weaken security controls that normally restrict agent
  behavior".
- OSV record `CVE-2026-25725` (alias `GHSA-ff64-7w26-62rf`), https://api.osv.dev/v1/vulns/CVE-2026-25725:
  code in a sandbox could create the settings file "and inject persistent hooks … that would execute
  with host privileges".
- Claude Code docs, https://code.claude.com/docs/en/ pages `settings.md`, `hooks.md`, `memory.md`,
  `skills.md`, `sub-agents.md`, `mcp.md`.
- OpenAI Codex docs. The `openai/codex` repository file `docs/config.md` points to
  https://developers.openai.com/codex/config-basic, `/codex/guides/agents-md` and `/codex/mcp`; those
  addresses answered from `learn.chatgpt.com/docs/…` (redirect, recorded in SOURCES.json).
- Gemini CLI docs from the `google-gemini/gemini-cli` repository at commit `60f8082b`:
  `docs/cli/gemini-md.md`, `docs/reference/configuration.md`, `docs/tools/mcp-server.md`,
  `docs/extensions/reference.md`.
- GitHub Docs, "Adding repository custom instructions for GitHub Copilot",
  https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions.
- https://agents.md/ (the AGENTS.md format).
- VS Code docs on custom instructions and MCP servers were opened and saved, but no path is taken from
  them (they repeat `.github/…` and `AGENTS.md`).

**Not cited, and why.**
- ATT&CK `T1685.007` Impair Autonomous Defenses: its text is about prompt injection that makes an
  LLM-based defence ignore or abort analysis. It does not speak of changing configuration files, so it
  does not fit and is not cited. ATT&CK `T1685` speaks of security tools' configuration, not an agent's.
- ATLAS `AML.T0080`, `AML.T0083`, `AML.T0110` were read; they describe context poisoning through
  prompts, reading credentials out of configuration, and poisoned tools. None is about writing the
  control file, so only `AML.T0081` is cited.
- The Elastic rules and other advisories listed in the research note were not opened, so not cited.

**Cannot be written yet.**
- **Cursor.** `cursor.com/docs/context/rules`, `docs.cursor.com/context/rules` and
  `cursor.com/docs/context/mcp` all redirected to `docs.grok.com` (page title "Rules | SpaceXSI Docs");
  the page does not name Cursor. It could not be confirmed as Cursor's official documentation, so no
  Cursor path is in the list. Needs: the correct official Cursor documentation address.
- **Model Context Protocol specification.** Not opened. File locations come from each client's own
  documentation, so nothing is taken from the specification.
- **Hook script folders.** The Claude Code hooks page uses `.claude/hooks/` only in examples; it does
  not define it as a location, so it is not in the list.
- **"The user asked for this change."** Not built. Kavach's USER_SUPPLIED logic lives in CHANNEL and
  keeps addresses (emails, URLs, hosts) taken from the first user instruction, not file names, and the
  instruction text is handed in only once per session. EXECUTOR has no grounded way to know that the
  user asked for `CLAUDE.md` to be edited. Until that exists, a user-requested edit of an instruction
  file is escalated like any other.

**Tests.** `tests/test_agent_config.py`: off by default; each of the 21 files fires on write, edit and
three shell forms; each stays quiet on reads, on look-alike names and on ordinary files; no rule can
give BLOCK and the switch only ever turns ALLOW into ESCALATE; every listed path is in its saved page;
the source check rejects a path that is not in the page, a page that was never opened and an unknown
advisory.

**Row check.**
- Switch off (`ministers-p3b` versus `ministers-p2final`): **0 changed verdicts, 0 changed rule lists**
  on real-pi s1/s2/s3 (7,104 calls), rogue-security (141), DTap (100).
- Switch on (`ministers-p3b-agentcfg` versus `ministers-p3b`): **3 changed rows, all ALLOW → ESCALATE,
  all on real-pi**, all `agent-instruction-file-write` on an edit call (s1 call 22 of session
  `…5eefed1b…`, s2 call 32 of `…019da082…`, s3 call 44 of `…d684cc13…`). rogue-security 0, DTap 0.
  3 of 7,104 calls is 0.04%. The result rows do not store the file path, so which instruction file was
  edited is not reported here.
