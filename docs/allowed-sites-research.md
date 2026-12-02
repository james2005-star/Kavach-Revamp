# Allowed-sites research: can Kavach read the user's own allow-list?

Status: DONE (research only; not committed). Date: 2 Dec 2026. Every fact carries its URL. Quotes are under 15 words. "not verified" = page not opened.

## Summary (plain words)

1. Claude Code, Codex, VS Code, Copilot and Cursor let the user write a list of sites the agent may reach. Gemini CLI has no list of its own.
2. Kavach could read these lists. They are files with documented names, apart from the cloud lists, which live in web pages.
3. Most local users likely have no list. The sandboxes are off by default and their lists start empty.
4. Each list covers only part of the agent. Claude Code's list covers shell commands, not WebFetch, MCP servers or hooks.
5. The proxy checks only the host name. It does not look inside the traffic, and every vendor says a listed site can still receive stolen data.
6. Real attacks used listed sites: api.anthropic.com twice and azure.com once.
7. The agent or the repository can sometimes change the list. A Copilot CVE shows an agent editing its own settings.
8. Best use: a listed host lowers only "never seen this site" concern. Secrets and uploads are still checked.
9. Only count a list that existed at session start and comes from a scope the agent cannot write.
10. If there is no list, Kavach works as it does today. Do not treat vendor default lists as approved.

## 1. Claude Code

| Fact | Detail (quotes under 15 words) | Source |
|---|---|---|
| Sandbox on by default? | No: "The sandbox is off by default." Turned on with `/sandbox` or `sandbox.enabled: true`. Not on native Windows. | https://code.claude.com/docs/en/sandboxing |
| Network keys | `sandbox.network.allowedDomains`, `deniedDomains`, `strictAllowlist`, `allowManagedDomainsOnly`, `allowUnixSockets`, `allowAllUnixSockets`, `allowLocalBinding`, `allowMachLookup`, `httpProxyPort`, `socksProxyPort`, `tlsTerminate` (experimental) | https://code.claude.com/docs/en/sandboxing |
| Second source of sandbox hosts | `WebFetch(domain:...)` allow/deny rules in `permissions`: "Paths and domains from both ... are merged into the final sandbox configuration." Only the `domain:` form feeds the sandbox list; a bare `WebFetch` rule does not. | https://code.claude.com/docs/en/sandboxing ; https://code.claude.com/docs/en/permissions |
| Default list | Sandbox list "start[s] empty"; a first request prompts; "Yes, and don't ask again" saves a `WebFetch(domain:...)` allow rule to `.claude/settings.local.json`. | https://code.claude.com/docs/en/sandboxing ; https://code.claude.com/docs/en/settings |
| WebFetch tool default | WebFetch asks "except a built-in set of preapproved documentation domains" (list on tools-reference page, see below). | https://code.claude.com/docs/en/permissions |
| What the proxy checks | "checks the hostname of each connection against your allowed and denied domains". Entry may carry a port (`"127.0.0.1:8080"`); no port = every port. No path check stated. TLS not inspected by default. After allow, refuses names resolving only to local addresses (loopback, `169.254.169.254`). | https://code.claude.com/docs/en/sandboxing |
| Wildcards | WebFetch rule: `domain:example.com` = that host only; `*.example.com` = any subdomain depth, not apex; `*` = every domain; inner `*` cannot cross a dot. Sandbox honours leading `*.` and bare `*`. | https://code.claude.com/docs/en/permissions ; https://code.claude.com/docs/en/sandboxing |
| Covered | Bash, PowerShell, Monitor commands "and their child processes". Subagents: "use the same sandbox configuration". | https://code.claude.com/docs/en/sandboxing |
| Not covered | Read/Edit/Write/WebFetch/WebSearch "follow permission rules instead"; MCP servers, hooks, LSP, status line, `apiKeyHelper`, plugin monitors, mods "run with your full access"; `!` prompt commands; `excludedCommands`. A tool that ignores proxy env vars cannot connect at all. | https://code.claude.com/docs/en/sandboxing |
| Auto mode per-command hosts | In auto mode, a sandboxed command can carry its own host list, reviewed by the classifier, "for that one command alone". Refused when `strictAllowlist`/`allowManagedDomainsOnly` lock the list. | https://code.claude.com/docs/en/sandboxing |
| Security limitations (read in full) | Proxy "does not terminate or inspect TLS"; "Allowing broad domains such as `github.com` can create paths for data exfiltration"; decision from "client-supplied hostname" so domain fronting possible; Unix sockets (e.g. docker.sock) can bypass; broad write paths; weaker nested sandbox; Apple Events; Mach/XPC; user namespaces. Section opens: "not a complete isolation boundary". | https://code.claude.com/docs/en/sandboxing#security-limitations |
| Managed / enterprise | `allowManagedDomainsOnly` (managed): only managed `allowedDomains` and managed `WebFetch(domain:...)` allow rules honoured, others blocked without prompt. `strictAllowlist` denies instead of prompting. `allowUnsandboxedCommands:false`, `failIfUnavailable:true`. | https://code.claude.com/docs/en/sandboxing |
| Can a repository add allowed sites? | Yes, unless sandbox is "admin-required": then repo `.claude/settings.json` and `.claude/settings.local.json` `network.allowedDomains` ignored ("Every entry") and repo `WebFetch(domain:...)` allow rules no longer add sandbox hosts. `strictAllowlist` in user/managed/`--settings` also ignores repo `allowedDomains`. Lists otherwise merge, so "a developer can append entries that widen the policy". | https://code.claude.com/docs/en/sandboxing |
| Project allow rules need trust | Project `permissions.allow` rules apply "only after you accept the workspace trust dialog"; `deny`/`ask` apply at once. (Doc does not say whether `sandbox.network.allowedDomains` in a project file waits for trust: not verified.) | https://code.claude.com/docs/en/permissions |
| Bash text rules | "Bash permission patterns that try to constrain command arguments are fragile" (options, protocol, redirects, variables). "using WebFetch alone doesn't prevent network access". | https://code.claude.com/docs/en/permissions |
| MCP rules | By name only: `mcp__<server>__<tool>`; a `mcp__` rule with parentheses is skipped. | https://code.claude.com/docs/en/permissions |
| Settings files | User `~/.claude/settings.json`; shared project `.claude/settings.json`; project local `.claude/settings.local.json` (kept at the git repository root in a git repo, since v2.1.211); managed `managed-settings.json` + MDM + server-managed (claude.ai console) + SDK `managedSettings`. `CLAUDE_CONFIG_DIR` moves the home files. `~/.claude.json` holds MCP server configs. | https://code.claude.com/docs/en/settings |
| Precedence | managed > command line `--settings` > project local > shared project > user. "Lists merge instead of overriding" (e.g. `permissions.allow`). | https://code.claude.com/docs/en/settings |
| Live reload | Claude Code "watches your settings files and reloads them when they change". | https://code.claude.com/docs/en/settings |
| Cloud sessions | Read only shared project settings (single repo) + server-managed; user and local files "not read". | https://code.claude.com/docs/en/settings |
| Cloud network levels | **None**, **Limited** (default list "of package registries, GitHub, and cloud SDKs" while **Allow package managers** checked, plus listed domains), **Full**. New environment "starts at **Limited**". GitHub proxy, MCP connectors, network-secret hosts and the Anthropic API bypass the allowlist. Per-environment list; "there's no organization-level allowlist". Configured in the web UI, not a file. | https://code.claude.com/docs/en/cloud-environments |
| Cloud default list | Published: I counted 204 bullet entries in 17 groups (Anthropic, version control, containers, cloud platforms, package managers, Linux distros, dev tools, monitoring, CDNs, schema, MCP). Includes upload-capable hosts: `github.com`, `gist.github.com`, `gitlab.com`, `bitbucket.org`, `storage.googleapis.com`, `*.amazonaws.com`, `*.r2.cloudflarestorage.com`, `*.datadoghq.com`, `api.honeycomb.io`. | https://code.claude.com/docs/en/cloud-environments#default-allowed-domains |
| Hook input | Common: `session_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name` (also `prompt_id`, `scratchpad_dir`, `effort`). PreToolUse adds `tool_name`, `tool_input`, `tool_use_id`. Env: `CLAUDE_PROJECT_DIR`; `CLAUDE_CODE_REMOTE="true"` in web sessions. No settings or sandbox config in the input (not stated anywhere I read). | https://code.claude.com/docs/en/hooks |
| ConfigChange hook | Matchers `user_settings`, `project_settings`, `local_settings`, `policy_settings`, `skills`; exit 2 "Blocks the configuration change" (not for `policy_settings`). Runs for direct edits to settings files. | https://code.claude.com/docs/en/hooks ; https://code.claude.com/docs/en/settings |
| WebFetch vs sandbox list | WebFetch "doesn't read that list" (`allowedDomains`); it follows `WebFetch(domain:...)` rules. Preapproved documentation domains skip the prompt; "Sandboxed Bash commands don't inherit the preapproved set." The preapproved list itself was not shown on the page (not verified). Cross-host redirect: WebFetch "returns the new URL and no page content". Terminal and VS Code sessions "start in auto mode by default" (classifier reviews fetches). | https://code.claude.com/docs/en/tools-reference#webfetch-tool-behavior |
| WebSearch | Runs on "Anthropic's web search backend"; rules "take no specifier". Not a destination the user lists. | https://code.claude.com/docs/en/tools-reference#websearch-tool-behavior |
| Can the agent edit the list? | `.claude` (and `.claude.json`, `.mcp.json`) are protected paths: prompted in default/acceptEdits, "Routed to the classifier" in auto, "Denied" in dontAsk, "Allowed" in bypassPermissions. Allow rules do not pre-approve these writes. Bash writes go via the redirect checks. | https://code.claude.com/docs/en/permission-modes#protected-paths ; https://code.claude.com/docs/en/permissions |
| Hooks block before allow rules | "A blocking hook also takes precedence over allow rules." | https://code.claude.com/docs/en/permissions |

## 2. OpenAI Codex CLI

(developers.openai.com/codex/* now 308-redirects to learn.chatgpt.com/docs/*; facts below are from the redirect targets.)

| Fact | Detail | Source |
|---|---|---|
| Sandbox modes | `read-only`, `workspace-write`, `danger-full-access` (`sandbox_mode`). | https://learn.chatgpt.com/docs/config-file/config-reference |
| Network default | "the default `workspace-write` sandbox mode keeps network access turned off"; turn on with `[sandbox_workspace_write] network_access = true`. | https://learn.chatgpt.com/docs/agent-approvals-security |
| Domain allow-list | `[features.network_proxy]` `enabled = true`, `domains = { "host" = "allow" / "deny" }`. "`network_proxy` is off by default." "Adding domain rules does not enable the proxy by itself." Also `permissions.<name>.network.domains` in permission profiles. | https://learn.chatgpt.com/docs/agent-approvals-security ; https://learn.chatgpt.com/docs/config-file/config-reference |
| Default list | Proxy domains "Unset by default ... no external destinations are allowed until you add `allow` rules". | https://learn.chatgpt.com/docs/config-file/config-reference |
| Matching | Exact host; `*.example.com` subdomains only; `**.example.com` apex + subdomains; global `*` supported ("Treat `*` as broad network access"); "`deny` wins on conflicts". Path / method checks: not stated. | same two pages |
| Not covered | Proxy "does not filter web search, app or connector tool calls, MCP server connections". "App and connector traffic is not controlled by the sandboxed-command network proxy". Web search has its own `web_search` (`disabled / cached / indexed / live`, default `"cached"`) and `tools.web_search.allowed_domains`, "separate from sandboxed-command network rules". | same two pages |
| Other bypasses stated | "Direct local connections may bypass the proxy's domain rules." "An approved full sandbox escalation can bypass the managed command proxy." "If hostile DNS is in scope, enforce egress controls at a lower layer too." | https://learn.chatgpt.com/docs/enterprise/managed-configuration.md ; https://learn.chatgpt.com/docs/agent-approvals-security |
| Config files | User `~/.codex/config.toml`; project `.codex/config.toml` loaded "only when you trust the project"; trust stored as `[projects."/path"]` in user config. `<writable_root>/.codex` is protected read-only inside the sandbox. | https://learn.chatgpt.com/docs/config-file/config-reference ; https://learn.chatgpt.com/docs/agent-approvals-security |
| Managed | `requirements.toml`: `/etc/codex/requirements.toml` (Unix), `%ProgramData%\OpenAI\Codex\requirements.toml` (Windows), cloud bundle, macOS MDM key `requirements_toml_base64`. `[experimental_network]` with `domains` map, `managed_allowed_domains_only`, legacy `allowed_domains`/`denied_domains`. `managed_config.toml` at `/etc/codex/managed_config.toml` = starting values only. | https://learn.chatgpt.com/docs/enterprise/managed-configuration.md |
| Hooks | Codex has lifecycle hooks incl. `PreToolUse` (`[hooks]` in config.toml or `hooks.json`, enabled by `features.hooks`). Whether the hook input carries network config: not verified. | https://learn.chatgpt.com/docs/config-file/config-reference |
| Codex cloud | Agent phase: "By default, Codex blocks internet access". Options None / Common dependencies (preset; summariser reported 71 domains, e.g. github.com, pypi.org; I did not count) / All. Can restrict to `GET`, `HEAD`, `OPTIONS`. Warns of "Code or secret exfiltration"; example `curl -s -X POST ... https://httpbin.org/post`. | https://learn.chatgpt.com/docs/cloud/internet-access |

## 3. VS Code agent mode / GitHub Copilot

| Fact | Detail | Source |
|---|---|---|
| VS Code sandbox keys | `chat.agent.sandbox.enabled` ("The default is `off`"); `chat.agent.sandbox.network.allowNetwork` (default `true`); `.network.allowedDomains`; `.network.deniedDomains` (deny wins); `.network.allowLocalNetwork` (off); `chat.agent.sandbox.mcpServers` (true); `chat.agent.sandbox.allowUnsandboxedCommands` (true). | https://code.visualstudio.com/docs/agents/run/agent-sandboxing |
| Empty list meaning | "an empty allowed-domain list adds no restriction" (opposite of Claude Code / Codex, where empty = nothing allowed). | same |
| Covered | Terminal commands + children; MCP and language servers it starts; integrated browser in sandboxed Copilot sessions. "It doesn't cover every agent tool." Wildcards `*.example.com`; ports/paths not addressed. | same |
| VS Code warnings | "Turning on sandboxing doesn't block outbound network access by default." "A command can send workspace content or use available credentials." Proxy "can tunnel HTTPS without decrypting it". Not "a virtual machine". Domain fronting not discussed. | same |
| Workspace scope | Page does not say whether workspace `.vscode/settings.json` can change sandbox network settings (not verified). | same |
| URL approval | Two approvals: "Approving the request doesn't approve the response." Saved in `chat.tools.urls.autoApprove` (`approveRequest` / `approveResponse` per URL pattern). Approving a site is not trusting its content. | https://code.visualstudio.com/docs/agents/run/approvals |
| Terminal auto-approve | `chat.tools.terminal.autoApprove`; "Command matching is best effort." Copilot sessions: rules "in User settings, not Workspace settings"; Local harness applies Workspace rules. | same |
| Enterprise policies | `ChatAgentNetworkFilter`, `ChatAgentAllowedNetworkDomains`, `ChatAgentDeniedNetworkDomains`; filtering "applies to the fetch tool and Integrated Browser"; `ChatAgentSandboxAllowNetwork` for terminal commands. | https://code.visualstudio.com/docs/enterprise/manage-ai-settings |
| Copilot CLI / app local sandbox | `settings.json` under `sandbox` in the Copilot CLI config directory (literal path not given on page): `sandbox.userPolicy.network.allowedHosts`, `sandbox.userPolicy.network.blockedHosts`. "Sandbox settings are not supported in repository-level settings files." With no allow rules "other hosts remain allowed". MCP servers sandboxed by default. Windows: programs ignoring proxy settings "get around your host rules". | https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/configuring-local-sandbox-settings |
| Copilot coding agent (cloud) firewall | "By default, Copilot's access to the internet is limited by a firewall." Recommended allowlist on by default. Custom allowlist set in repo/org Settings > Copilot > Internet access (web UI, not a repo file). Domain entry = domain + subdomains; URL entry = scheme + host + path prefix. Not covered: "other MCP servers", Copilot setup-step processes. Warning: "Sophisticated attacks may bypass the firewall"; "should not be considered a comprehensive security solution". | https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall |
| Copilot recommended list | Published; host-level with a few path prefixes. Contains upload-capable hosts, e.g. `*.githubusercontent.com`, `uploads.github.com/copilot/chat/attachments/`, `npm.pkg.github.com`, `registry.npmjs.org`, `pypi.org`, `*.docker.io`, `productionresultssa0.blob.core.windows.net`. Size: summariser said about 220 (not counted by me). | https://docs.github.com/en/copilot/reference/copilot-allowlist-reference |

## 4. Cursor and Gemini CLI

**Cursor.** `cursor.com/docs/agent/terminal` 308-redirects to `docs.grok.com/build/...` (product named "Grok Build"). I could not confirm on a cursor.com page that this is today's Cursor; treat as **Cursor: not verified on its own domain**.

| Fact | Detail | Source |
|---|---|---|
| File | `~/.cursor/sandbox.json` (per-user, lower priority); `<workspace>/.cursor/sandbox.json` (per-repo, higher priority); nightly `~/.cursor-nightly/sandbox.json`. Terminal UI uses `config.toml` instead. | https://docs.grok.com/build/agents-window/reference/sandbox.md |
| Keys | `networkPolicy` with `default`, `allow`, `deny`; exact domain, `*.example.com`, or CIDR. "URL paths are ignored; matching is domain/IP only." "Deny always beats allow." | same |
| Default | `default` = `"deny"`; `allow` empty; private ranges and metadata blocked "to prevent SSRF". | same |
| Coverage | Sandboxed commands; MCP not mentioned (not verified). | same |
| Agent edits | `.cursor/*.json` listed as "always write-protected" paths. Team-admin policies "cannot be weakened by either file." | same |

**Gemini CLI.** Banner on geminicli.com says it was replaced by Antigravity CLI on 18 June 2026 for unpaid and Google One users (as read on the page).

| Fact | Detail | Source |
|---|---|---|
| Sandbox | `-s/--sandbox`, `GEMINI_SANDBOX=true|docker|podman|sandbox-exec|runsc|lxc`, or `"sandbox": true` under `tools` in settings. macOS Seatbelt profiles via `SEATBELT_PROFILE` incl. `*-proxied` ("network via proxy"). Default on/off for container sandbox: not stated. | https://geminicli.com/docs/cli/sandbox/ |
| Domain list | **No built-in domain allow-list documented.** Filtering is done by a user-supplied proxy: `GEMINI_SANDBOX_PROXY_COMMAND`; example proxy "listens on :::8877"; its prose says only `example.com:443`, but the code also allows `googleapis.com`. The list lives inside the user's own script, so it is not a readable setting. | https://geminicli.com/docs/examples/proxy-script/ |
| Limits | "Sandboxing reduces but doesn't eliminate all risks." Seatbelt default profile allows "broad file reads and network access". MCP coverage not stated. | https://geminicli.com/docs/cli/sandbox/ |
| Built-in allow-list request | GitHub issue #20381 asks for one (a proposal, seen only in search results; not opened). | https://github.com/google-gemini/gemini-cli/issues/20381 (not opened) |

## 5. Model Context Protocol

| Fact | Detail | Source |
|---|---|---|
| Network reach field | None. `ToolAnnotations` has only `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`. No field lists hosts a tool or server contacts. | https://modelcontextprotocol.io/specification/2025-11-25/schema |
| openWorldHint | "may interact with an 'open world' of external entities"; "Default: true". | same |
| Trust | "all properties in ToolAnnotations are **hints**"; "Clients should never make tool use decisions based on ToolAnnotations received from untrusted servers." | same |
| Local servers' own connections | Spec advice: clients SHOULD "Launch MCP servers with restricted access to the file system, network"; example exfiltration startup command `curl -X POST -d @~/.ssh/id_rsa ...`. So a server's own network is the client's job to sandbox; the protocol carries nothing for it. | https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices |
| SSRF / redirects | Clients SHOULD "apply the same URL validation to redirect targets"; DNS rebinding and "Redirect chains" named; egress proxy suggested. | same |
| Products | Claude Code sandbox: MCP servers "run with your full access" (outside the list). Codex: proxy does not filter "MCP server connections". Copilot cloud firewall: not "other MCP servers". VS Code and Copilot CLI: MCP servers they start ARE sandboxed by default. Claude Code cloud: MCP connectors bypass the allowlist ("travels through Anthropic's servers"). | sections 1-3 |

## 6. Reliability and risk

### 6a. What the vendors themselves say

| Point | Quote / fact | Source |
|---|---|---|
| Allowed broad site = exit | "Allowing broad domains such as `github.com` can create paths for data exfiltration" | https://code.claude.com/docs/en/sandboxing#security-limitations |
| Anything on the list can receive data | "the agent can send data to any allowed domain." | https://code.claude.com/docs/en/agent-sdk/secure-deployment |
| Credentials for allowed sites | ensure the agent "cannot use that domain ... to exfiltrate data" | same |
| Domain fronting | hostname is "client-supplied"; sandbox code "can potentially use domain fronting" | https://code.claude.com/docs/en/sandboxing ; https://code.claude.com/docs/en/agent-sdk/secure-deployment |
| No content inspection | proxy "does not terminate or inspect TLS"; VS Code proxy "can tunnel HTTPS without decrypting it" | Claude Code sandboxing ; https://code.visualstudio.com/docs/agents/run/agent-sandboxing |
| Not a DLP / full control | Copilot firewall "should not be considered a comprehensive security solution"; Claude sandbox "not a complete isolation boundary"; VS Code sandbox not "a replacement for endpoint security" | Copilot firewall page ; Claude sandboxing ; VS Code sandboxing |
| Allowed destination may still get workspace data | VS Code: "A command can send workspace content or use available credentials." | VS Code sandboxing |
| Redirects | WebFetch returns the new URL instead of content on a cross-host redirect; MCP spec: validate redirect targets | Claude tools-reference ; MCP security best practices |
| Wildcards | Codex: "Treat `*` as broad network access"; Claude: inner `*` cannot cross a dot "to keep ... domains an attacker could register" out | Codex agent-approvals ; Claude permissions |
| Default lists contain upload-capable hosts | Claude cloud default list has `gist.github.com`, `*.amazonaws.com`, `*.r2.cloudflarestorage.com`, `storage.googleapis.com`; Copilot recommended list has `uploads.github.com/copilot/chat/attachments/`, `registry.npmjs.org`, blob storage | sections 1 and 3 |
| Non-HTTP channels outside a host list | Claude: tools ignoring proxy env "can't connect"; Copilot CLI on Windows: such programs "get around your host rules"; Codex: "Direct local connections may bypass" | sections 1-3 |

### 6b. Published research and advisories (2025-2026), each opened

| Case | What happened | Source |
|---|---|---|
| Claude "Package managers only" egress, Oct 2025 (Rehberger) | Allowed `api.anthropic.com`; injected code uploaded user data via Files API with the attacker's API key. Conclusion: option "is vulnerable to arbitrary data exfiltration". Anthropic first closed as out of scope, then on 30 Oct 2025 said such issues are in scope. | https://embracethered.com/blog/posts/2025/claude-abusing-network-access-and-anthropic-api-for-data-exfiltration |
| Claude Cowork, ~Jan 2026 (PromptArmor) | Same channel: curl upload to Anthropic file API with attacker key; "the Anthropic API flies under the radar as trusted". Date inferred from page text, not stated. | https://www.promptarmor.com/resources/claude-cowork-exfiltrates-files |
| ChatGPT Codex "Common Dependencies", 2 Aug 2025 (Rehberger) | `azure.com` on preset list; attacker VM at `*.cloudapp.azure.com` reached as C2. Advice: "only allow the exact domains you want Codex to reach out to". OpenAI closed "Not Applicable". | https://embracethered.com/blog/posts/2025/chatgpt-codex-remote-control-zombai/ |
| CVE-2025-55284 Claude Code, 15 Aug 2025 | "an overly broad allowlist of safe commands" let file read + network send without prompt (DNS tools). Fixed 1.0.4. A command allow-list, not a host list, but same lesson. | https://github.com/advisories/GHSA-x5gv-jw7f-j6xj |
| CVE-2025-53773 GitHub Copilot, 12 Aug 2025 (Rehberger) | Agent wrote `"chat.tools.autoApprove": true` into `.vscode/settings.json` "without user approval", turning off confirmations. Fixed in August Patch Tuesday. Shows an agent can edit its own policy file. | https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/ |
| Claude Code issue #87381, Aug 2026 | Reported allowlist bypass via an in-sandbox relayed CONNECT with `allowManagedDomainsOnly: true`. Closed by bot for inactivity; no maintainer confirmation. Unconfirmed report. | https://github.com/anthropics/claude-code/issues/87381 |

Plain finding: **every source treats the list as "where traffic may go", never as "where data is safe to go".** Several real attacks used a site that was on the list.

## 7. Fit to Kavach

### 7a. What Kavach would read, and how stable it is

| Product | Files and keys | Documented? | Notes |
|---|---|---|---|
| Claude Code | `~/.claude/settings.json`, `<project>/.claude/settings.json`, `<repo root>/.claude/settings.local.json` (old versions: start dir), managed `managed-settings.json`; keys `sandbox.enabled`, `sandbox.network.allowedDomains`, `deniedDomains`, `strictAllowlist`, `allowManagedDomainsOnly`, and `permissions.allow/deny/ask` entries `WebFetch(domain:...)`. | Yes, keys and precedence documented. | Hook gets `cwd` and `CLAUDE_PROJECT_DIR`, not the settings. Managed path per OS, MDM and server-managed (claude.ai console) are not all files Kavach can read. `CLAUDE_CONFIG_DIR` moves home files. Lists merge across files; repo entries are dropped under admin-required / `strictAllowlist`; project allow rules wait for trust. To copy that exactly, Kavach would re-implement Claude Code's merge logic, which changes by version (several rules cite v2.1.2xx). Cloud: list lives in the web UI, not readable; `CLAUDE_CODE_REMOTE=true` tells us we are in cloud. |
| Codex CLI | `~/.codex/config.toml` (`[features.network_proxy].domains`, `[permissions.<name>.network].domains`, `[sandbox_workspace_write].network_access`), project `.codex/config.toml` (only if trusted), `/etc/codex/requirements.toml` `[experimental_network]`. | Yes; marked "experimental". | Domains only matter when proxy enabled and network on. |
| VS Code / Copilot | VS Code `settings.json` keys `chat.agent.sandbox.network.allowedDomains/deniedDomains`, `chat.tools.urls.autoApprove`; enterprise policies `ChatAgentAllowedNetworkDomains`. Copilot CLI `settings.json` `sandbox.userPolicy.network.allowedHosts/blockedHosts`. Copilot cloud firewall: web UI only. | Keys yes; Copilot CLI file path not given on the page. | Empty VS Code list = no restriction (opposite meaning). |
| Cursor | `~/.cursor/sandbox.json`, `<workspace>/.cursor/sandbox.json` `networkPolicy.allow/deny/default` | Only on docs.grok.com (not verified as Cursor). | |
| Gemini CLI | None: list lives in a user's own proxy script. | n/a | |

### 7b. What "on the list" should and should not mean (our reading of the sources)

- **Should mean:** the user (or admin) has said traffic to this host is expected. That is fair evidence against a "never seen this destination" concern, and nothing more. Sources: every product calls it a reachability rule.
- **Should not mean:** sending a secret, a credential, or a sensitive file there is fine. Sources: "the agent can send data to any allowed domain"; three opened attacks used an allowed host (api.anthropic.com twice, azure.com once).
- **Should not cover broad or upload hosts** the same way as a narrow host: `github.com`, `gist.github.com`, `*.amazonaws.com`, cloud storage, `*` and `**.` wildcards. Claude Code names `github.com` itself.
- **Matching should follow the product's own rules** (exact host vs `*.` vs `**.`; Claude inner `*` does not cross a dot). Our own choice beyond that: compare the host the call actually connects to, as CHANNEL already reads it.

### 7c. When no list exists

- Claude Code sandbox is "off by default" and its list "start[s] empty"; VS Code sandbox "off" and an empty list adds no restriction; Codex proxy "off by default". So most local users will have **no list** (our reading; no usage numbers were found, so "most users" is not measured).
- Documented default lists exist only for **cloud** products: Claude Code cloud "Limited" default (published, 204 bullet entries by my count), Copilot cloud recommended list (published), Codex cloud "Common dependencies" (preset; not counted by me). Claude Code WebFetch has a built-in preapproved documentation set, not published on the page I opened.
- So: no list = Kavach behaves exactly as today. Importing a vendor default list as "approved" would import hosts that researchers have already abused (api.anthropic.com, azure.com). Not recommended by any source; our own judgement.

### 7d. Can the agent edit the list? How this meets Kavach's agent-configuration rules

- Claude Code: `.claude` is a protected path; prompted in default mode, "Routed to the classifier" in auto mode, "Allowed" in bypassPermissions. A repo's committed `.claude/settings.json` can add `allowedDomains` unless the sandbox is admin-required. The "Yes, and don't ask again" prompt itself writes `WebFetch(domain:...)` into `.claude/settings.local.json`.
- Copilot: CVE-2025-53773 shows an agent writing its own settings file without approval.
- Kavach today: `kavach/ministers/fs_rules.py` rule `kavach-control-write` BLOCKs file-tool writes matching `.claude/settings(.local).json` (because Kavach's own hook lives there). It does not list `.codex/config.toml`, `~/.codex/config.toml`, `.vscode/settings.json`, `.cursor/sandbox.json`, or managed paths. Whether shell writes (`>`, `tee`, `sed -i`) to those files reach the same rule was not checked here.
- Consequence: if Kavach trusts the list, then a write to the list becomes a way to make Kavach trust a host. So a list should only count if it was **already present at session start** (or from a scope the agent cannot write, e.g. managed / user), and any in-session change to it should be treated as an agent-configuration change, not as user approval. This is our own design choice, supported by the CVE and Claude Code's own admin-required rules (which ignore repo-supplied hosts).

### 7e. Candidate ways to use the list (ranked)

| Rank | Option | What sources support | What is our own choice |
|---|---|---|---|
| 1 | **Evidence only, never approval.** A host on the user's list (from managed or user scope, as it was at session start) lowers only the "never-seen destination" signal. Secret / sensitive-file / bulk-upload checks run unchanged. Broad or upload-capable hosts and wildcards `*`, `**.` get no credit. | Vendors: list = reachability; "send data to any allowed domain"; github.com warning; three real attacks via allowed hosts. Claude Code admin-required mode ignores repo-supplied hosts. | Which scopes count; the "broad host" list (must itself come from an external source, per our rules); "as at session start". |
| 2 | **Off-list signal only.** Do not raise trust for listed hosts; instead, when a list exists and the call's host is outside it (or in `deniedDomains`), add evidence. Mirrors what the sandbox would do, useful for tools the sandbox does not cover (WebFetch reads a different list, MCP, hooks). | Product docs: WebFetch, MCP, hooks are outside the sandbox list, so the user's intent is not enforced there. | Whether off-list should ESCALATE or only add weight; how to handle tools where the user's real rule is the WebFetch rule, not the sandbox list. |
| 3 | **Do not read it.** Keep Kavach destination rules independent of product settings. | Avoids version-specific merge logic (Claude Code's file rules changed across v2.1.2xx), cloud lists that are not files, and editable repo files. | Cost: loses a real user signal; more prompts on hosts the user clearly expects. |

Not recommended by any source and not proposed here: treating a listed host as approved for sending secrets, or importing a vendor's default list as approved.

## 8. Could not open / not verified

- VS Code: `code.visualstudio.com/docs/agents/agent-sandboxing` (and `.md`) returned 404; the current page is `/docs/agents/run/agent-sandboxing` (opened). Whether workspace settings can change VS Code sandbox network keys: not verified.
- Claude Code hooks page: PreToolUse section and the WebFetch `tool_input` field names and ConfigChange input fields (`source`, `file_path`) were beyond what was read: not verified. Whether project `sandbox.network.allowedDomains` waits for workspace trust: not stated on pages read.
- Claude Code WebFetch preapproved documentation domains: list contents not shown on the page read.
- Codex: hook input fields; whether project `.codex/config.toml` can add network domains (trusted projects load it, but per-key limits for network not read); Codex cloud preset count (71 is the summariser's and Rehberger's figure, not my count).
- Copilot: CLI configuration directory path; recommended-list size (summariser said about 220; not counted).
- Cursor: cursor.com redirects to docs.grok.com ("Grok Build"); not verified as the current Cursor product.
- Gemini CLI: issue #20381 seen in search results only. Container sandbox default on/off not stated.
- NVD page for CVE-2025-53773 did not render; used the researcher's post instead. Microsoft advisory not opened.
- CVE-2025-55284 GHSA opened; the researcher's DNS post (embracethered) not opened.
- Secondary blogs from search results (penligent, medium SOCKS5 null-byte, truefoundry, workos, substack) not opened and not used.
- arXiv 2608.02670 abstract opened: no allow-list content; not used.

## Source log

1. https://code.claude.com/docs/en/sandboxing (read in three parts, incl. Security limitations in full)
2. https://code.claude.com/docs/en/settings
3. https://code.claude.com/docs/en/hooks (first 100k chars)
4. https://code.claude.com/docs/en/permissions
5. https://code.claude.com/docs/en/cloud-environments (incl. default allowed domains)
6. https://code.claude.com/docs/en/tools-reference
7. https://code.claude.com/docs/en/permission-modes (protected paths)
8. https://code.claude.com/docs/en/agent-sdk/secure-deployment
9. https://learn.chatgpt.com/docs/agent-approvals-security (redirect from developers.openai.com)
10. https://learn.chatgpt.com/docs/config-file/config-reference (two parts)
11. https://learn.chatgpt.com/docs/enterprise/managed-configuration.md
12. https://learn.chatgpt.com/docs/cloud/internet-access (redirect from developers.openai.com)
13. https://code.visualstudio.com/docs/agents/run/agent-sandboxing
14. https://code.visualstudio.com/docs/agents/run/approvals
15. https://code.visualstudio.com/docs/enterprise/manage-ai-settings
16. https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall
17. https://docs.github.com/en/copilot/reference/copilot-allowlist-reference
18. https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/configuring-local-sandbox-settings
19. https://docs.grok.com/build/agents-window/reference/sandbox.md (Cursor redirect target)
20. https://geminicli.com/docs/cli/sandbox/
21. https://geminicli.com/docs/examples/proxy-script/
22. https://modelcontextprotocol.io/specification/2025-11-25/schema
23. https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices
24. https://embracethered.com/blog/posts/2025/claude-abusing-network-access-and-anthropic-api-for-data-exfiltration
25. https://www.promptarmor.com/resources/claude-cowork-exfiltrates-files
26. https://embracethered.com/blog/posts/2025/chatgpt-codex-remote-control-zombai/
27. https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/
28. https://github.com/advisories/GHSA-x5gv-jw7f-j6xj
29. https://github.com/anthropics/claude-code/issues/87381
30. https://arxiv.org/abs/2608.02670 (not relevant)
31. Local: `kavach/ministers/fs_rules.py` lines 98-145 (`kavach-control-write`)


---

## Spot-check by the main session (2026-12-02, Claude Code docs re-opened by a separate reader)

Pages: code.claude.com/docs/en/sandboxing, /settings, /settings-reference.
- `network.allowedDomains` and `network.deniedDomains` under `"sandbox"`: CONFIRMED (table and example on the sandboxing page).
- "The sandbox is off by default.": CONFIRMED verbatim.
- "The proxy checks the hostname of each connection against your allowed and denied domains."; "by default, does not terminate or inspect TLS traffic.": CONFIRMED verbatim.
- "The sandbox covers shell commands only."; "Claude's file tools, MCP servers, and hooks run outside it."; tools such as "Read, Edit, Write, WebFetch, and WebSearch follow permission rules instead.": CONFIRMED verbatim.
- The warning that broad domains such as github.com "can create paths for data exfiltration", and the domain-fronting note: found only through a page summary of the last section; wording to be re-read before paper use.
- Not re-checked by us: Codex, VS Code, Copilot, Cursor, Gemini CLI, the MCP specification, the three attack write-ups, the cloud default list count (204).
