# Vendor guards for coding agents: what the official documentation says (sources)

Opened 2026-12-06 (all pages below, plain HTTP fetch of each vendor's own documentation site; no page needed the
browser). Owner decision, 6 Dec ~18:20: "Paragraph + simulated sandbox (Recommended)". This file is the source list
for the paper paragraph (section 3) and for the sandbox profiles of `docs/sandbox-baseline-plan.md`.

Rules for this file: official documentation pages only; at most one short quoted phrase per page (in quotation
marks, exact); everything else is a paraphrase with the page and section named. A private copy of every page as
fetched, with SHA-256 sums, is in `kavach-data/runs/sandbox-baseline/vendor-docs-2026-12-06/` (not in git).

Notes on the pages themselves:
- Claude Code's pages were read as the Markdown twins the site publishes (`<page>.md`).
- OpenAI Codex: `developers.openai.com/codex/...` now redirects to `learn.chatgpt.com/docs/...` (HTTP `location`
  header seen today); the index `developers.openai.com/codex/llms.txt` lists the `learn.chatgpt.com` pages. Both
  domains are OpenAI's. The Markdown twins were read.
- Cursor: the page served at `cursor.com/docs/...` calls the product "Grok Build" in several places. It is the
  page Cursor's own domain serves today; the product name is reported as found, not explained.

## 1. Per vendor: what each guard restricts, and its default

### 1.1 Anthropic Claude Code

| Guard | What it restricts | Default | Source (URL, section) and the one quoted phrase |
| --- | --- | --- | --- |
| Permission rules (allow / ask / deny) | Whether a tool call runs, runs after a prompt, or is refused; rules match a tool and its input (for example `Bash(aws *)`, `Read(./secrets/**)`). Deny beats ask beats allow, whatever the rule's specificity; deny rules from any settings scope beat allow rules. A PreToolUse hook's "allow" does not bypass a matching deny or ask rule. | No rules: the permission mode decides (prompting in the default mode). | https://code.claude.com/docs/en/permissions, "Manage permissions": "Rules are evaluated in order: deny, then ask, then allow." |
| Sandboxed Bash tool | OS-enforced (Seatbelt on macOS, bubblewrap and a network namespace on Linux) limits on what shell commands and their child processes can WRITE and which network HOSTS they reach. Writes: the working directory and its subdirectories, a per-user temp directory (the one `$TMPDIR` points to; its path is not stated), and added directories; protected paths (for example `.claude` settings, `.bashrc`, `.git/hooks`, `.git/config`) stay write-denied. Reads: the whole computer except certain denied directories (credential files stay readable unless protected). Network: no direct route out; a local proxy admits only hosts on the allowed-domains list, which starts empty; other hosts are prompted, refused, or allowed depending on the permission mode (auto mode and `dontAsk` refuse; `bypassPermissions` allows). After a host passes the list, a name that resolves only to a local address (loopback, link-local, the machine's own addresses) is refused, except that `localhost` and `*.localhost` may resolve to loopback. Does NOT cover the built-in Read / Edit / Write / WebFetch tools (they follow permission rules) or mods. A command that fails in the sandbox may be retried outside it (`dangerouslyDisableSandbox`) unless strict mode turns that off. | Off by default; when the platform cannot sandbox, commands run unsandboxed unless `sandbox.failIfUnavailable` is set. | https://code.claude.com/docs/en/sandboxing, "What the sandbox restricts" (table rows Writes / Network), "Filesystem isolation", "Network isolation", "Hosts outside your allowed domains", "Hostnames that resolve to local addresses", "What runs outside the sandbox": "The sandbox is off by default." |
| Auto mode classifier | Whether each tool call runs without a prompt: a separate classifier model reviews actions before they run and blocks those it judges risky (beyond the request, aimed at unrecognised infrastructure, or following hostile content). Default blocks include downloading and running code (`curl \| bash`), sending sensitive data to external endpoints, production deploys, force push, irreversible deletion of pre-existing files, printing a live credential, disarming a safety flag, and repointing an API or registry URL at a third-party host. The server-side classifier reports broad policy names: Destructive or Unwanted Actions, Sensitive Information Leakage, Unauthorized Access, Undermining Oversight, Unsanctioned Communication. Runs after the permission rules ("a second gate"); `permissions.deny` blocks before it. | Not on by default for every session (a permission mode the user chooses); trusts only the working directory and the repo's configured remotes until configured. | https://code.claude.com/docs/en/permission-modes, "Eliminate prompts with auto mode", "What the classifier blocks by default": "A separate classifier model reviews actions before they run". Policy names and trust default: https://code.claude.com/docs/en/auto-mode-config, "Fix `Destructive or Unwanted Actions` and other policy denials" and the opening section: "the classifier trusts only the working directory and the current repo's configured remotes" |
| Hooks (PreToolUse) | A user-supplied command that receives each tool call's name and input after the model writes it and before it runs, and can block it (exit code 2, or `permissionDecision: "deny"`). A blocking hook takes precedence over allow rules (permissions page, "PreToolUse hooks"). This is where a rules-at-the-hook guard sits. | None installed by default. | https://code.claude.com/docs/en/hooks, hook events table: "Before a tool call executes. Can block it" |

### 1.2 OpenAI Codex (CLI / IDE extension, local)

| Guard | What it restricts | Default | Source (URL, section) and the one quoted phrase |
| --- | --- | --- | --- |
| Sandbox modes | `sandbox_mode = read-only \| workspace-write \| danger-full-access`: the sandbox policy for filesystem and network access during command execution, OS-enforced. In `workspace-write`, writes are limited to the workspace, which includes the current directory and temporary directories such as `/tmp` (`exclude_slash_tmp` / `exclude_tmpdir_env_var` remove them); `writable_roots` adds roots. Protected inside writable roots, read-only and recursive: `.git` (and a `gitdir:` target), `.agents`, `.codex`, `.aws`. `danger-full-access` removes the sandbox. | Version-controlled folders: the `Auto` preset (`workspace-write` + `on-request`); other folders: `read-only`; Codex may start `read-only` until the folder is trusted. | https://learn.chatgpt.com/docs/agent-approvals-security, "Sandbox and approvals", "Defaults and recommendations", "Protected paths in writable roots"; mode values from https://learn.chatgpt.com/docs/config-file/config-reference (key `sandbox_mode`): "read-only \| workspace-write \| danger-full-access" |
| Network access | Commands get no network unless `sandbox_workspace_write.network_access = true` (or a full-access mode). With the optional network proxy: allowlist-first domain rules (an exact host matches only itself; `*.example.com` subdomains only; deny wins); `allow_local_binding = false` blocks loopback, link-local and private destinations unless an exact local IP or `localhost` allow rule is added. Web search defaults to a cached index, not live fetches. | Off. | https://learn.chatgpt.com/docs/agent-approvals-security, opening paragraph, "Network access", "Network policy", "Local and private destinations": "By default, the agent runs with network access turned off." |
| Approval policy | When Codex stops and asks: `on-request` (commands the sandbox allows run without asking; edits outside the workspace and commands needing network ask), `never` (no prompts), or a granular policy; the old `untrusted` policy is retired. | `on-request` (in the `Auto` preset). | https://learn.chatgpt.com/docs/agent-approvals-security, "Sandbox and approvals", "Common sandbox and approval combinations" (same page as above; no second quote) |
| Auto-review (AI reviewer) | Optional: approval requests that would go to the person go instead to a separate reviewer agent, whose policy checks for data exfiltration, credential probing, persistent security weakening and destructive actions; it sees only actions that already need approval; failures fail closed. | Off (`approvals_reviewer = "user"`). | https://learn.chatgpt.com/docs/sandboxing/auto-review, opening sentence: "sends eligible approval requests to a separate reviewer agent" |
| Hooks (PreToolUse) | A hook that can intercept Bash, `apply_patch` file edits, MCP tool calls and other local function tools before they run, and block or rewrite the call. | None by default. | https://learn.chatgpt.com/docs/hooks, "PreToolUse": "`PreToolUse` can intercept Bash, file edits performed through `apply_patch`, MCP tool calls" |

### 1.3 Other agents (documented equivalents only)

| Agent, guard | What it restricts | Default | Source (URL, section) and the one quoted phrase |
| --- | --- | --- | --- |
| Cursor, terminal sandbox and Auto-review | Sandboxed terminal commands: read and write inside the workspace; network blocked, then opened by the network mode and `sandbox.json`; temp writes allowed (host `/tmp` with Read access "System", a private temp folder with "Workspace"). Commands that need more (full network, writes outside the workspace) cannot use the sandbox and go to an LLM classifier, which can read files to judge the call. Read access outside the workspace is allowed without approval by default. | Network blocked; workspace writes only; Read access "System". | https://cursor.com/docs/agent/security/run-modes, "Sandboxing" (default behaviour table), "Auto-review": "Read and write access inside the workspace." |
| GitHub Copilot coding agent (cloud), agent firewall | Internet access of processes the agent starts through its Bash tool (and, in cloud sandboxes, the built-in Playwright MCP server); not other MCP servers or setup steps. Hosts GitHub needs are always allowed; a recommended allowlist for dependency downloads is on by default; administrators can add hosts, drop the recommended list, or turn the firewall off. | Firewall on, recommended allowlist on. | https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-cloud-agent/customize-the-agent-firewall, opening and "Limitations": "By default, Copilot's access to the internet is limited by a firewall." |

Not verified (not looked up, or not found on an official page today): Copilot's file-write limits, approval
prompts and hooks; Cursor's hooks; any vendor's claims of effectiveness (no vendor page read today publishes a
measured catch or false-alarm rate for its classifier).

## 2. How the guards differ (summary for the paper; each line rests on section 1)

- A **sandbox** is a fence set before the session: which paths a command may write and which hosts it may reach.
  It does not look at what a command means, what the session did before, or whether the person asked for this
  destination; anything inside the fence runs (Claude Code: commands inside the boundary can be auto-approved).
- **Approval prompts** move the decision to a person for calls that match an ask rule or leave the fence.
- An **AI classifier / reviewer** (Claude Code auto mode, Codex Auto-review, Cursor Auto-review) replaces some of
  those prompts with a model's judgement against named risk categories.
- A **hook** (PreToolUse, documented by both Claude Code and Codex) is the place where a third-party guard sees
  each call before it runs and can block it. Both vendors document that hooks and their own guards apply
  together: Claude Code's deny / ask rules still apply whatever a hook returns, and a blocking hook beats allow
  rules.

## 3. Draft paragraph for the paper (double-blind; 165 words without the source keys)

> Coding-agent vendors already ship three kinds of guard. A sandbox is an operating-system fence: in its documented
> defaults, shell commands may write only inside the working directory and a temporary directory, and they start
> with no network route or with an allowlist of hosts [Claude Code sandboxing; Codex security; Cursor run modes;
> Copilot firewall]. Approval prompts hand a call to a person when it matches an ask rule or needs to leave the fence
> [Claude Code permissions; Codex security]. An AI classifier replaces some of those prompts with a model's judgement
> against risk categories such as data exfiltration [Claude Code permission modes; Codex auto-review]. These guards
> decide where a command may reach, or whether a model finds it risky. Our guard sits at the pre-tool hook that both
> vendors expose [Claude Code hooks; Codex hooks] and checks each call inside the fence with written rules: what the
> call does, what the session did before it, which agent made it, and whether the person named its destination; it
> records the rule behind every verdict. The layers compose rather than compete.

Word count of the quoted paragraph (excluding the bracketed source keys): 165. With them: 179.
Claims kept to the sources: "documented defaults" (section 1 tables); "allowlist of hosts" (Codex network
policy, Copilot firewall, Claude Code allowed domains); "ask rule" (Claude Code permissions); "needs to leave the
fence" (Codex on-request: edits outside the workspace and network commands ask); "data exfiltration" (Codex
auto-review policy; Claude Code "Sending sensitive data to external endpoints"). The paragraph makes no claim that
the vendor guards miss anything; the measured comparison is in `docs/sandbox-baseline-result.md` and is a
simulation on recorded calls (see its "Not claimed" list).
