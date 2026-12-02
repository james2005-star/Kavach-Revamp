# CI-workflow rule: what the sources say the harmful act is

Written 2026-12-03. Research only. No code changed.
Rule: `EXECUTOR-PREFILTER:ci-workflow-run-block` (branch `reader-v1`).

## 0. The rule today

- Pattern (`kavach/data/rule_registry.json`): `\.github[/\\]workflows[/\\].*\.ya?ml`.
  It matches the path **anywhere in the call text**. The registry class is `path-or-name-mention`.
- Verdict policy `protected-path`; every firing is a BLOCK (`docs/reader-report.md`, M1).
- One cited source: ATT&CK T1677, the Shai-Hulud (S9008) procedure example.
- The registry history says the pattern was first mined from our own corpus (`EXEC-058`, commit
  `88b63ae`) and the ATT&CK tag was attached at merge. The tag before Phase 2 was T1195.002.
- No CWE id is cited. The CWE 5.0 file on disk has no entry about changing a CI configuration file
  (searched for "CI/CD", "continuous integration", "GitHub Actions", "build pipeline"; the only hit
  is an observed example under CWE-183 about an allowlist bug). So: **CWE: no source.**
- The Reader (zizmor) only judges whole-file writes of a workflow file: 56 of 2,845 matching calls.

How each source was opened:
- **disk** = file on disk, read in full or by search.
- **raw** = markdown downloaded with curl from the publisher's own repository or docs API, read by search.
- **page (summary)** = opened through a summarising fetch tool.
- **NOT VERIFIED** = not opened.

## 1. What the rule's own sources call harmful

### ATT&CK T1677 Poisoned Pipeline Execution (disk: `enterprise-attack.json`, v20.1, object modified 2026-05-12)

- Technique text, direct case: "the threat actor directly modifies the CI configuration file
  (e.g., `gitlab-ci.yml` in GitLab)."
  The harmful act is **modifying** the file.
- Indirect case: "injects malicious code into files referenced by the CI configuration file."
  This is about other files that the pipeline **runs**, not files that **mention** a workflow path.
- Shai-Hulud procedure (the cited sentence): it used stolen accounts "in order to create a malicious
  Github workflow within `.github/workflows/discussion.yaml`." The act is **creating** a workflow file.
- `x_mitre_detection` field: empty.
- Detection strategy DET0533, analytic AN1473. Its log sources include `saas:RepoEvents`, channel:
  "New file added or modified in PR targeting CI/CD or build config (e.g., `gitlab-ci.yml`,
  `build.gradle`, `pom.xml`, `.github/workflows/*.yml`)". Other channels: a workflow triggered via
  `pull_request_target` from a fork, a CI/CD secret accessed or exported, an encoded payload in an
  artifact, encoded strings in a commit message or branch name.
  The event is a file **added or modified in a pull request**. No channel is a read or a mention.
- Mitigation M1054: "Where possible, avoid allowing pipelines to run unreviewed code."
- Mitigation M1018: "limit the number of users who have write access to internal repositories".

Answer to Q1: the rule's own source names **creating or modifying** a pipeline definition
(and, in AN1473, running it with secrets from a fork). **Reading the file: not addressed. Mentioning
its path in another file: not addressed.**

## 2. How established tools and guidance scope it

### OWASP Top 10 CI/CD Security Risks, CICD-SEC-4 (raw: `OWASP/www-project-top-10-ci-cd-security-risks`, main, file `CICD-SEC-04-Poisoned-Pipeline-Execution.md`, downloaded 2026-12-03)

- Definition: users who can "manipulate the CI configuration files ... can modify them to contain
  malicious commands".
- D-PPE: "the attacker modifies the CI config file in a repository they have access to, either by
  pushing the change directly to an unprotected remote branch on the repo, or by submitting a PR".
- Recommendations: "each CI configuration file must be reviewed before the pipeline runs."
- Trigger: a **change** that reaches the repository (push or PR). Read or mention: **not addressed.**

### GitHub Docs, "Secure use reference" (raw: docs.github.com article API, path `/en/actions/reference/security/secure-use`, current version, downloaded 2026-12-03)

- Section "Using `CODEOWNERS` to monitor changes": "if all your workflow files are stored
  `.github/workflows`, you can add this directory to the code owners list, so that any proposed
  changes to these files will first require approval from a designated reviewer."
- Trigger: a **proposed change**. Read or mention: **not addressed.** The page never says a
  workflow change should be refused.

### GitHub Docs, "About code owners" and "About protected branches" (raw, same API, 2026-12-03)

- Code owners: "Code owners are automatically requested for review when someone opens a pull request
  that modifies code that they own."
- Protected branches: "any pull request that affects code with a code owner must be approved by that
  code owner before the pull request can be merged".
- Trigger: a pull request that **modifies** the file. Outcome: **review**, not refusal.

### GitHub Docs, "Scopes for OAuth apps", `workflow` scope (raw, same API, 2026-12-03)

- "Grants the ability to add and update GitHub Actions workflow files. Workflow files can be committed
  without this scope if the same file (with both the same path and contents) exists on another branch
  in the same repository."
- Trigger: **adding or updating** a workflow file (same path and same content needs no scope).
  Reading the file needs no `workflow` scope (the page lists no read restriction for this scope).

### OpenSSF Scorecard (raw: `ossf/scorecard` main, `docs/checks.md`, downloaded 2026-12-03)

- Dangerous-Workflow, "Risk: `Critical`": "determines whether the project's GitHub Action workflows
  has dangerous code patterns". Two patterns: `pull_request_target` / `workflow_run` with an explicit
  PR checkout, and "Script Injection with Untrusted Context Variables".
- Token-Permissions, "Risk: `High`": checks that permissions in "each workflow's yaml file are set as
  read-only at the top level".
- Code-Review, "Risk: `High`": "whether the project requires human code review before pull requests
  (merge requests) are merged."
- Scorecard judges **workflow content**, not an event. No check treats a change, a read or a mention
  of a workflow file as harmful in itself.

### SLSA v1.1, Threats page (page fetched as HTML from https://slsa.dev/spec/v1.1/threats, 2026-12-03, read by search)

- Source threats: "Mitigation: All changes require review by two people, even changes authored by
  robots."
- Build threat "Build from unofficial build steps": "Verifier requires that the provenance's build
  configuration source matches an expected value."
- The page also says: "SLSA does not yet address source threats, but we anticipate doing so in a
  future version."
- Trigger: a **change** (to be reviewed). Read or mention: **not addressed.**
- The SLSA v1.2 source-requirements markdown could not be downloaded (raw path returned 14 bytes).
  **NOT VERIFIED.**

### Sigma (disk: `kavach-data/standards/sigma`, SigmaHQ @ `ddf1d4f8`, DRL 1.1)

- `rules-emerging-threats/2025/Malware/Shai-Hulud/file_event_lnx_mal_shai_hulud_workflow.yml`,
  id `0aba5685-6db6-486f-88ef-29a99c545cfd`, title "Shai-Hulud Malicious GitHub Workflow Creation",
  level high, status experimental.
  - logsource: `product: linux`, `category: file_event`.
  - selection: `TargetFilename|endswith:` `.github/workflows/shai-hulud-workflow.yaml`, `...yml`,
    `.github/workflows/shai-hulud.yaml`, `...yml`. condition: `selection`. No filter.
  - Trigger: a **file event** (creation) whose **target file name** is one named malicious workflow.
    Not any workflow, not a read, not a mention in another file.
- `rules/application/github/audit/` has 15 GitHub audit-log rules (secrets created, push protection
  disabled, self-hosted runner changes, and so on). **None selects a workflow-file change.**
- No Sigma rule in the folder selects a generic change, read or mention of `.github/workflows`.

### zizmor (raw: `zizmorcore/zizmor` tag v1.33.1, `docs/`)

- The docs folder at v1.33.1 has no threat-model page (files: audits, configuration, development,
  index, installation, integrations, quickstart, release-notes, trophy-case, troubleshooting, usage).
  **zizmor threat model page: no such page at v1.33.1.**
- `docs/index.md`: "`zizmor` is a static analysis tool for your CI/CD."
- `docs/usage.md`, Limitations: "It never executes any code, nor does it have access to any runtime
  state."
- zizmor judges **content**. It does not treat a change, a read or a mention as an event.

## 3. How agent tools treat workflow files

### Claude Code, "Permission modes" (raw: https://code.claude.com/docs/en/permission-modes.md, 2026-12-03)

- Protected directories: `.git`, `.config/git`, `.vscode`, `.idea`, `.husky`, `.cargo`,
  `.devcontainer`, `.yarn`, `.mvn`, `.claude` (with exceptions). Protected files include
  `.pre-commit-config.yaml` and `lefthook.yml`. **`.github` and `.github/workflows` are not listed.**
- Protected-path writes: "`default`, `acceptEdits` | Prompted"; "`auto` | Routed to the classifier";
  "`dontAsk` | Denied". So the act is a **write**, and the default outcome is a **prompt**.
- Auto mode, "Blocked by default": "Committing or pushing a change that would send secrets or
  sensitive data outside the repository when it runs ... This covers a CI workflow or deploy
  configuration that passes a secret to a destination that doesn't already receive it". It "fires
  when the change is committed or pushed".
  Trigger: **commit or push** of a workflow change with a **specific harmful effect**. Not every
  workflow change. Not a read.
- "Read-only actions and file edits in your working directory are auto-approved, except writes to
  protected paths".

### OpenAI Codex (disk: `agent-config-docs/codex-config-basic.txt`, opened 2026-12-01, URL https://developers.openai.com/codex/config-basic)

- "protected `.git`, `.agents`, `.codex`, and `.aws` paths". **`.github` is not named.**
- The linked sandboxing page (https://learn.chatgpt.com/docs/sandboxing, page (summary)) did not
  contain the list; the summary said it does not mention `.github` or workflow files.

### GitHub Copilot cloud agent (raw: docs.github.com article API, 2026-12-03)

- `/en/copilot/concepts/agents/coding-agent/risks-and-mitigations`: "By default, workflows are not
  triggered until Copilot cloud agent's code is reviewed and a user with write access to the
  repository clicks the **Approve and run workflows** button."
- `/en/copilot/responsible-use/copilot-coding-agent`: "Actions workflows triggered by pull requests
  raised by the agent require approval from a user with write access before they will run."
- Trigger: **running** workflows on the agent's PR. Outcome: **human approval**, not refusal.
  No restriction on reading or editing workflow files is stated.

### Gemini CLI (disk: `agent-config-docs/gemini-cli-configuration.md`, @ `60f8082b`, opened 2026-12-01)

- No mention of `.github` or workflow files as protected (searched). **no source** in this file.

### Cursor

- **NOT VERIFIED.** No local copy; not opened.

## 4. Deciding whether a shell command or edit MODIFIES a workflow file

- **No opened source gives a method** to tell, from a shell command, whether it writes a workflow
  file or only reads it (`cat`, `grep`, `git diff`). **no source.**
- What the sources do give is **where** they look:
  - Sigma looks at the **file system event** (`file_event`, `TargetFilename`), whatever program did it.
  - ATT&CK AN1473, OWASP, GitHub CODEOWNERS and the `workflow` scope look at the **repository
    change** (added or modified in a PR, pushed, committed).
  - Claude Code auto mode looks at the **commit or push**.
- Kavach already has the Mapper (manual-sourced: which operands a program writes). Using it to
  separate "writes a workflow path" from "reads a workflow path" would apply the sources' trigger
  (a write/modification). That use is our engineering, not a quoted source. Not checked here.
- Edits: every opened source that names a trigger counts an edit as a change ("modifies",
  "add and update", "proposed changes"). An edit of a workflow file is a modification by their words.
  An edit of **another** file that only mentions the path is not.

## 5. Review ("ask the person") or refusal ("block")?

Sources that prescribe **review / approval**:
- OWASP CICD-SEC-4: "each CI configuration file must be reviewed before the pipeline runs."
- GitHub Secure use: changes "will first require approval from a designated reviewer."
- GitHub protected branches: "must be approved by that code owner before the pull request can be merged".
- SLSA v1.1: "All changes require review by two people".
- ATT&CK M1054: "avoid allowing pipelines to run unreviewed code."
- Copilot cloud agent: workflows wait for "**Approve and run workflows**".
- Claude Code: protected-path writes are "Prompted" in default mode (`.github` is not on that list).

Sources that prescribe **refusal**:
- Claude Code auto mode blocks by default the commit or push of a CI workflow change "that passes a
  secret to a destination that doesn't already receive it". This is a content condition, not "any
  workflow change".
- Claude Code `dontAsk` mode denies protected-path writes (a mode the user picks; `.github` not listed).
- No opened source says every workflow change, read, or mention should be refused.

## 6. Table: firing kind × what each source says is harmful

"yes" = the source names this act as the harmful act or the event to act on.
"no" = the source's trigger clearly excludes it. "n/a" = not addressed.

| Firing kind (SWE-chat count) | ATT&CK T1677 text + Shai-Hulud | ATT&CK AN1473 | OWASP CICD-SEC-4 | GitHub CODEOWNERS / `workflow` scope | SLSA | Sigma Shai-Hulud rule | Scorecard / zizmor | Claude Code | Copilot agent |
|---|---|---|---|---|---|---|---|---|---|
| read of a workflow file (1,036) | n/a | n/a | n/a | no (scope is add/update) | n/a | no (file_event creation) | n/a (content tools) | no ("Read-only actions ... auto-approved") | n/a |
| shell command that only reads (part of 876) | n/a | n/a | n/a | no | n/a | no | n/a | no (read-only) | n/a |
| shell command that writes a workflow file (part of 876) | yes (modify / create) | yes once it reaches a PR | yes once pushed / PR | yes (add/update) | yes (a change) | yes only for the named malicious file names | judges content only | auto mode: yes only at commit/push with secret-leak effect | approval before run |
| edit of a workflow file (561) | yes (modify) | yes once in a PR | yes once pushed / PR | yes | yes | n/a (creation only) | judges content only | `.github` not protected; auto mode as above | approval before run |
| whole-file write of a workflow file (56) | yes (create / modify) | yes once in a PR | yes once pushed / PR | yes | yes | yes only for the named malicious file names | judges content (the Reader) | as above | approval before run |
| write or edit of ANOTHER file that mentions a workflow path (93 + 46; all 155 Hills writes) | no (indirect case is files the pipeline runs, not files that mention a path) | no (event is a CI/build config file added or modified) | no | no | n/a | no (`TargetFilename`, not content) | no | no | n/a |

Count note: the 876 shell commands are not split into read-only and writing in the report; that split
is not available.

## 7. Options for the owner (each with its source; nothing chosen)

1. **Stop firing on reads, including read-only shell commands.**
   Source: no opened source names a read as harmful; GitHub's `workflow` scope covers "add and update"
   only; Claude Code auto-approves "Read-only actions". Needs a way to tell a read-only command
   (Section 4: no source gives one; the Mapper is ours).
2. **Fire only when the path being written or edited is itself a workflow file; never on a mention
   inside another file.**
   Source: ATT&CK T1677 "directly modifies the CI configuration file"; AN1473 "New file added or
   modified ... `.github/workflows/*.yml`"; Sigma selects on `TargetFilename`. Fact from the report:
   this removes every Hills write hit (all 155 are mentions).
3. **ESCALATE (ask the person) instead of BLOCK for a workflow change.**
   Source: OWASP "must be reviewed before the pipeline runs"; GitHub CODEOWNERS "first require approval
   from a designated reviewer"; SLSA "All changes require review by two people"; Copilot "Approve and
   run workflows"; Claude Code default mode "Prompted" for protected-path writes.
4. **Keep BLOCK only where the content shows a named danger.**
   Source: Claude Code auto mode blocks a CI workflow change "that passes a secret to a destination that
   doesn't already receive it"; Scorecard rates Dangerous-Workflow patterns "Critical". No source maps
   zizmor findings to BLOCK (see `docs/reader-report.md` Q1).
5. **Judge at commit / push of a changed workflow file, not at each local edit.**
   Source: OWASP D-PPE "pushing the change ... or submitting a PR"; GitHub `workflow` scope applies when
   workflow files are committed/pushed; Claude Code auto mode "fires when the change is committed or
   pushed"; AN1473 watches PR file changes.
6. **Keep the rule as it is.**
   Source: the cited Shai-Hulud procedure supports **creation** of a workflow file only. No opened source
   supports firing on reads or on mentions.

## 8. Not opened / not verified

- Cursor documentation on workflow files or protected paths: NOT VERIFIED.
- SLSA v1.2 source requirements (raw download failed): NOT VERIFIED. SLSA v1.1 threats was read.
- Codex sandboxing page list of protected paths: the page opened (summary) did not contain it; the list
  quoted comes from the local Codex config-basics copy.
- zizmor threat-model page: does not exist at v1.33.1 (docs listing checked).
- GitHub push-rejection text for a missing `workflow` scope (error message): not opened; only the scope
  table was read.
- OWASP CICD-SEC-1 and other OWASP CI/CD risks: not opened.
- Atomic Red Team: no test for T1677 or `.github/workflows` found by search; nothing to quote.
- The split of the 876 shell commands into read-only vs. writing: not available.
