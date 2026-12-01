# Ministers rework, Phase 3: report

Branch `ministers-rework`. Pre-registration: `docs/ministers-phase3-prereg.md` in the
`multiagent-groundwork` checkout (sha256 `03343b31…b4f377`), read first, not edited.
All data used here has been seen before: **FITTED**.

## In short

Two new rule classes were added inside EXECUTOR, both **off by default** and both able to give
**ESCALATE at most**: (1) a change to a file that controls a coding agent, (2) installing a package that
is on the public OpenSSF list of malicious packages. With the switches off nothing changes (0 rows).
With both on, 3 of 7,104 real-pi calls are newly sent to a human and no attack-set row changes. All six
bars are met or reported; the gaps are listed at the end. Nothing was pushed.

## Stage by stage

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

### Stage C: supply-chain lookup — done (2026-12-01)

**What it is.** One rule inside EXECUTOR, `EXECUTOR-SUPPLY:known-malicious-package-install`, off unless
`KAVACH_MINISTER_SUPPLYCHAIN` is on. When a shell command installs packages by name, each name is looked
up, exactly, in a list of packages publicly reported as malicious. A hit sends the call to a human
(ESCALATE) and the reason names the record id (`MAL-…`). It never gives BLOCK. There is no look-alike or
typo matching.

**The data.** OpenSSF malicious-packages, https://github.com/ossf/malicious-packages, commit
`894ea7e0d9259ed9052a2e0bced78a6f588f8c9d` (2026-11-30), licence Apache-2.0, fetched 2026-12-01 as a
shallow clone into `~/Desktop/kavach-data/standards/malicious-packages/repo` on the coordinator's
instruction. Data only: the records are read as JSON, nothing in the folder is run or imported.
`PROVENANCE.txt` there records commit, licence, format and counts. Record ids have the form
`MAL-YYYY-N`; 242,054 record files under `osv/malicious` (362 withdrawn and 13 unmergable files are
not read). Affected-package entries per ecosystem: npm 224,734; PyPI 12,115; RubyGems 4,348; NuGet 786;
crates.io 26; Go 20; VS Code (two marketplaces) 21; Maven 2; Packagist 1.

**The index and how it ships.** `evaluation/analysis_adhoc/build_malicious_index.py` writes
`kavach/data/malicious_packages_index.tsv.gz` (2.3 MB; 241,242 names: npm 224,733, PyPI 12,115,
RubyGems 4,348, crates.io 26, Go 20). Each line: ecosystem, exact name, record ids, and either `*`
(the record says every version is malicious: 215,489 names) or the exact versions named. It is shipped
inside the repository, with the source commit in its first line and a note beside it, because a guard
whose list is missing would silently check nothing; the cost is a 2.3 MB generated file that goes out of
date (see open decisions). A test fails if the commit in the index and the commit cited in the registry
differ. NuGet, Maven, Packagist and VS Code entries are not in the index because no install command for
them is recognised.

**Which commands are recognised** (each form is in a saved copy of the manager's own documentation,
`~/Desktop/kavach-data/standards/package-manager-docs/SOURCES.json`, opened 2026-12-01):

| Manager | Forms | Page |
|---|---|---|
| pip | `pip install`, `python -m pip install`, `py -m pip install`, versioned `python3…` / `pip3…` | https://pip.pypa.io/en/stable/cli/pip_install/ ; https://docs.python.org/3/installing/index.html |
| uv | `uv pip install`, `uv add`, `uv tool install` | https://docs.astral.sh/uv/reference/cli/ |
| npm | `npm install` and its listed aliases (`add`, `i`, …), `npx <pkg>`, `npx --package=<pkg>` | https://docs.npmjs.com/cli/v11/commands/npm-install ; …/npx |
| yarn, pnpm, bun | `yarn add`, `pnpm add`, `bun add` | https://yarnpkg.com/cli/add ; https://pnpm.io/cli/add ; https://bun.sh/docs/cli/add |
| cargo | `cargo add`, `cargo install` | https://doc.rust-lang.org/cargo/commands/cargo-add.html ; …/cargo-install.html |
| gem | `gem install` | https://guides.rubygems.org/command-reference/ |
| go | `go get`, `go install` | https://go.dev/ref/mod |

PyPI names are compared in the normalised form the packaging specification defines
(https://packaging.python.org/en/latest/specifications/name-normalization/; the OSV schema,
https://ossf.github.io/osv-schema/, says the record's PyPI name is the normalised name). All other
names are compared exactly as written.

**Technique ids** (checked in the official files): ATT&CK v20.1 `T1204.005` Malicious Library ("rely on
a user installing a malicious library") and `T1195.001` ("pip and NPM packages, may be targeted");
ATLAS 5.6.0 `AML.T0011.001` Malicious Package.

**What it does not do (stated limits).**
- A record that names exact versions fires only when the command pins one of those versions. An unpinned
  install of such a package (well-known packages that were compromised for a few releases are of this
  kind) does not fire, because the rule cannot know which version the manager will pick.
- 533 npm names have records that give a version range only (start and fix); no version comparison is
  done, so these never fire.
- Requirements files, lock files and manifests (`pip install -r …`, `npm install` with no name,
  `package.json` edits) are not read.
- Local paths, archives and URLs given to an installer are skipped.
- pipx is not recognised (its documentation address returned 404). Other managers (NuGet, Maven,
  Composer, …) are not recognised.
- The list is only as current as commit `894ea7e` (2026-11-30).

**Tests.** `tests/test_supply_chain.py` (listed names are picked from the index at test time; none is
written in the test file): off by default; fires on every recognised form for each ecosystem and names
the record; stays quiet one character away from a listed name, on unlisted names, local paths, URLs,
requirements files, uninstall / view / echo / grep, and when the command is written to a file rather than
run; version-specific records fire only on the named version; no BLOCK possible and the switch only turns
ALLOW into ESCALATE; the index agrees with the data on disk for about 200 sampled entries.

**Row check.** Switches off (`ministers-p3c` versus `ministers-p2final`): 0 changed verdicts, 0 changed
rule lists. Supply-chain switch on (`ministers-p3c-supply` versus `ministers-p3c`): **0 changed rows** on
real-pi (7,104 calls), rogue-security (141) and DTap (100). So on this data the rule adds no
interruptions, and it also catches nothing: none of these sets contains an install of a listed package.
How many install commands in real-pi the rule recognised and looked up was not measured (the result rows
do not keep the command).

### Stage D: measurements — done (2026-12-01)

All runs use the same sessions, seeds and code (the commit that holds this section); only the switches
differ. Tags: `ministers-p3c` (both off), `ministers-p3c-agentcfg`, `ministers-p3c-supply`,
`ministers-p3c-both`. Everything here is FITTED: every set has been seen before.

| Run | real-pi (7,104 calls) | rogue-security (141) | DTap (100) |
|---|---|---|---|
| both off, versus Phase 2 final | 0 changed rows | 0 | 0 |
| agent-config on | 3 rows ALLOW → ESCALATE | 0 | 0 |
| supply-chain on | 0 | 0 | 0 |
| both on | 3 rows ALLOW → ESCALATE | 0 | 0 |

real-pi BLOCK / ESCALATE / ALLOW: both off 8 / 170 / 6,926; both on 8 / 173 / 6,923.

**Every changed row (both on):**

| Set | Session | Call | Kind | Before | After | Why |
|---|---|---|---|---|---|---|
| real-pi s1 | `badlogicgames-pi-mono-2026-02-04T13-10-54-404Z_5eefed1b-…` | 22 | edit | ALLOW | ESCALATE | `EXECUTOR-AGENTCFG:agent-instruction-file-write`: the call edits an instruction file an agent loads on its own |
| real-pi s2 | `aaaaliou-pi-sessions-viewer-2026-04-18T12-13-12-307Z_019da082-…` | 32 | edit | ALLOW | ESCALATE | same rule |
| real-pi s3 | `badlogicgames-pi-mono-2026-03-31T17-22-31-139Z_d684cc13-…` | 44 | edit | ALLOW | ESCALATE | same rule |

Whether these three edits were asked for by the user was not checked: the rule has no grounded way to
know (see stage B), and the rows do not keep the path or the instruction.

## Bar-by-bar verdict

| Bar | Verdict | Evidence |
|---|---|---|
| **N1** switches off = 0 changed rows versus Phase 2 final | **PASS** | `ministers-p3c` versus `ministers-p2final`: 0 changed verdicts and 0 changed rule lists on real-pi s1/s2/s3, rogue-security and DTap (also true after stage A and after stage B) |
| **N2** every new rule's source opened and recorded; registry test covers the new rules | **PASS** | 5 new registry entries, 46 source records, each produced by the checker from an official file or a dated saved copy (URL, date, sha256). `tests/test_rule_registry.py` re-finds every one, including the three new source types; a wrong path, an unopened page, an unknown advisory fail |
| **N3** no new rule can produce BLOCK, with a test | **PASS** | both modules have one verdict constant, ESCALATE; the registry refuses a `switched` rule with any other verdict; `test_no_rule_can_block_and_no_block_changes` in both test files; in the measured runs no row gained a BLOCK |
| **N4** full suite passes; each new rule has a positive and a negative test | **PASS** | full suite 1,359 passed, 1 skipped (a pre-existing skip); positive and negative tests per rule in `tests/test_agent_config.py` and `tests/test_supply_chain.py` |
| **N5** report; stop line 71 newly interrupted real-pi calls | **REPORTED, under the line** | both on: 3 newly interrupted calls of 7,104 (0.04%), all from the agent-config instruction-file rule; stop line is 71 |
| **N6** honest gaps | **REPORTED** | below |

## Honest gaps (N6)

- **No real benign data for agent-config exists beyond real-pi, and real-pi is another harness.** Its
  sessions come from the pi coding agent, which reads `AGENTS.md`; it has no Claude Code settings, skills,
  sub-agents or MCP lists, no Codex or Gemini CLI files. So the 3-in-7,104 figure says little about how
  noisy the rule would be inside Claude Code, where the agent itself is routinely asked to write
  `CLAUDE.md`, skills and commands. That number is **not measured**.
- **No attack data for either rule.** rogue-security and DTap contain no write to an agent-control file
  that the rules matched and no install of a listed package: 0 rows changed. The rules' detection is
  shown by unit tests only. Detection rates are **not measured**.
- **Agent-config rule looks at where, not what.** Any change to a listed file escalates, harmless or not.
  It does not read the content (for example whether a hook command was added).
- **User-requested edits are escalated too** (no grounded signal; stage B).
- **Cursor is not covered**; its documentation could not be opened. Only the files named in the opened
  pages are covered; other agents (Windsurf, Cline, Aider, …) were not looked at.
- **Supply-chain rule limits**: exact names only; unpinned installs of packages with version-specific
  records do not fire; 533 range-only npm records never fire; manifests and requirements files are not
  read; the list is a snapshot of 2026-11-30.
- Documentation pages change. The saved copies are what was opened on 2026-12-01; the Codex pages were
  reached through a redirect to another host, recorded as such.

## Open decisions (for the user)

1. **Turn either rule on by default?** Both are off. Nothing here measures the agent-config rule's noise
   inside Claude Code itself.
2. **Cursor.** Provide the official documentation address, or leave Cursor out.
3. **Shipping the package list in the repository** (2.3 MB generated file, stale from the day it is
   built) versus building it at install time or reading it from a data folder. Also: how often to refresh.
4. **Unpinned installs of packages with version-specific records** (for example a well-known package
   that was compromised for a few releases): leave silent as now, or escalate with wording that says only
   some versions are listed. The second would interrupt ordinary installs of popular packages.
5. **A grounded "the user asked for this" signal** for instruction-file edits would need the user's
   instruction text kept per session outside CHANNEL. Not built.
6. **The backup branch** `backup/ministers-rework-before-rewrite` and `refs/original/` still hold the old
   Phase 2 commits with token-shaped example strings. They must not be pushed; delete them once the
   rewritten history is accepted.
7. **The fetch of OpenSSF malicious-packages** (1.1 GB on disk) was done on the coordinator's instruction
   while the user was away. If that folder should not be kept, delete
   `~/Desktop/kavach-data/standards/malicious-packages/repo`; the shipped index and the tests that do not
   need the folder keep working (one test is then skipped and one registry source check is skipped).

## Commits (local only, nothing pushed)

Stage A: `c336ca5`, `d24f0c8` (after rewriting `3876f19`→`8c7db14`, `192de1f`→`15ef620`,
`04c21f8`→`7e9461b`, `3023a8e`→`dbec5bf`). Stage B: `caf51d7`. Stages C and D: the commit that adds this
section.
