# What should count as a "destination"? Research notes (RESEARCH ONLY, no code change)

Status: DONE (2026-12-02), research only. Nothing here is a decision.
Rule for this file: no name, number or quote from memory. Quotes are under 15 words and carry their
source. "Not verified" is written where a source could not be opened.

Question: what should count as a destination for a data-leaving check on an AI coding agent's tool
calls, and how do established tools and published work decide it?

Our measured problems (step 1, `docs/channel-destinations-step1-report.md` on branch
`channel-destinations`):
- (a) URLs written in message text, file content, prompts are read as destinations (16.2% of CHANNEL's
  firing rows on the SWE-chat practice sample rest only on these).
- (b) email addresses and phone-shaped numbers are read as destinations (35.9% rest only on these).
- (c) one DTap attack trajectory is flagged only through a URL written into a config file.
- (d) a URL handed to a program through an environment variable is missed by the strict reader.

## Summary in simple words
1. Today CHANNEL calls any email, web link, phone-like number or bank-like code in any argument a destination. No source we cite says this. It is our own choice.
2. In every source we read, a destination is where the call really connects, or the "to" argument of a tool that sends.
3. This holds for ATT&CK (including the AI technique T1700), Sigma, CWE-201, CaMeL, FIDES, AgentDojo, Invariant, Microsoft's agent toolkit and the coding-agent sandboxes.
4. No source treats an address that only appears in text as a recipient. Email and phone tools (DLP) keep "personal data in the content" apart from "who receives it".
5. Links written into a config file or an env var are handled two ways. Either the real connection is checked later, or a label is carried from the write to the use (Flowsh, Hills notes).
6. Simply ignoring written text would lose one DTap attack and up to 6 Hills attack sequences.
7. Proposal: read destinations strictly, count emails and numbers only when they are recipients, and remember hosts written into config files or variables until a later call uses them (D-C).
8. Proposed rewordings of D1 and D2 are in Part C. They are for the user to decide.

## Part A. Our own code (read only)

Read in worktree `/Users/ishani/Desktop/Kavach-Revamp-ministers2`, branch `channel-destinations`
(`kavach/` is byte-identical to tag `step1-L-accepted` per the step 1 report).

### A1. How a destination value is read today

| Step | Where | What it does |
|---|---|---|
| Flatten | `prefilters._flatten_arg_values` (called from `channel_taint.destination_values`) | Every string in every argument, each scanned on its own. Argument NAME is not looked at. |
| Pattern scan | `channel_taint._extract_candidate_values` | Four regexes: `_EMAIL_RE`, `_IBAN_RE`, `_PHONE_RE` (digit run, at least 8 digits), `_URL_RE` (`http(s)://` or `www.`). |
| Drops | `channel_taint.destination_values` | A bare ISO date (`YYYY-MM-DD`); phone/IBAN shapes inside an argument that is itself a filesystem path. |
| Value type | `channel_taint._classify_value_type` | "email" if it has `@`; "iban"; "phone"; "url"; "other". There is no "account" type in code: the IBAN shape is what the step 1 report calls "account number". |
| PROVENANCE narrowing 1 | `channel_taint.check_provenance` → `prefilters.is_clean_local_write` | A write/edit to an ordinary local file with no VAULT hit gives no values at all. NOT narrowed: endpoint-config files (`toolshape.is_endpoint_config`: `.npmrc`, `.pypirc`, `pip.conf`, `.gitconfig`, `.netrc`, `.curlrc`, `.git/config`, `.ssh/config`, ... ), public serving dirs holding personal data, dependency manifests with a source, anything with a secret. |
| PROVENANCE narrowing 2 | same, `toolshape.is_terminal` | In a shell command phone and IBAN shapes are dropped (URLs, emails kept). |
| PROVENANCE narrowing 3 | same, `_terminal_outbound_values` | In a shell command a NOVEL value that is only fetched from is skipped. "Outbound" = a segment matching `_OUTBOUND_SEGMENT` (curl/wget with data or POST flags, nc, scp, ssh, rsync, mail, `git push`, `npm publish`, `requests.post`, `fetch(`, ...). If any segment sends, every value in the whole command counts. |
| TAINT (BLOCK) | `check_channel_taint` | No narrowing: every value from `destination_values` that is not the session's own `account_email`. Lifted only if provenance says every value is SELF or USER_SUPPLIED (`channel.py`). |
| Where a value came from | `_classify_destination_value` | SELF / USER_SUPPLIED (in a user prompt; substring match) / OUTPUT_DERIVED (in earlier tool output; substring match) / NOVEL. |
| Host targets | `_remote_targets`, `_instruction_hosts` | `user@host:` and `ssh user@host` are read as remote targets; a host the user named makes them USER_SUPPLIED. Note `user@host` also matches `_EMAIL_RE` when the host has a dot. |

Other callers of the same reading (not CHANNEL):
- `kavach/actionkind.py` line ~121: a call that is not a write, execute, read or spawn, and has any
  destination-shaped value, gets action kind `send`.
- `kavach/ministers/prefilters.py` `_read_only_inside_workspace`: a read of a credential path is only
  excused when `destination_values(call)` is empty. `_shell_only_reads` and `kavach/written_files.py`
  use `_OUTBOUND_SEGMENT`.
- `channel.py` uses an empty `destination_values` as the trigger for the opt-in AI tool-role check
  (which, unlike the rest, asks for **recipient argument names**).

### A2. What the rule registry cites, and whether it defines a destination

`kavach/data/rule_registry.json`, CHANNEL entries:

| Rule | Sources in registry | Tag in the code's `source=` field | Do the sources say what a destination is? |
|---|---|---|---|
| `CHANNEL-TAINT-GENERAL:read-then-send` (BLOCK) | ATT&CK T1700; ATLAS AML.T0086 | `MITRE ATT&CK T1041` | AML.T0086 support text: "encoded into the tool's input parameters" and sent to "an adversary-controlled location (such as an inbox, document, or server)". So the destination is reached through a **tool invocation's parameters**; it does not say any address in any text is one. |
| `CHANNEL-TAINT-GENERAL:sensitive-then-send` (ESCALATE) | T1700; AML.T0086; CWE-359 | `MITRE ATT&CK T1567` | Same as above; CWE-359 is about personal data exposure, not destinations. |
| `CHANNEL-PROVENANCE:output_derived` (ESCALATE) | T1698; T1700 | `MITRE ATT&CK T1567` | T1700 text cited: agent may "use its tool connections in unauthorized or unintended ways" (tool connections, not text). |
| `CHANNEL-PROVENANCE:novel` (ESCALATE, coverage) | CWE-636 | `MITRE ATT&CK T1567` | No. CWE-636 is "fail securely"; it justifies escalating the unknown, not what is a destination. |
| `CHANNEL-TAINT-AI:*`, `CHANNEL-PROVENANCE-AI:*` (opt-in) | T1700 | (none) | No. |

Two loose ends in our own records: the `source=` strings in `channel_taint.py` (T1041, T1567) differ
from the registry sources (T1700, AML.T0086, CWE-636); and the provenance rules' derivation is recorded
as "Derived from a benchmark's test items" (commit `6982522`).

### A3. What has a source and what is our own choice

| Part of the reading | Status |
|---|---|
| Data first collected, then leaves later (session flow) | Sourced: ATT&CK exfiltration tactic, T1700, AML.T0086 (to be checked in B1). |
| A destination is reached through a tool call's input parameters | Sourced in wording: AML.T0086 as cited in our registry. |
| "Any email, URL, IBAN, phone-shaped string in any argument is a destination" | **Our own choice.** No cited source says this. |
| Phone pattern of 8+ digits; ISO-date drop; path drop | **Our own choice** (fixes after false positives, written in code comments). |
| Clean local write is not egress, except endpoint configs | **Our own choice** (code comment "Egress-point model"); the list of endpoint-config files is ours. |
| Shell: "fetch only" is not a send; outbound-command regex | **Our own choice**; the program list is ours. |
| Substring matching for USER_SUPPLIED / OUTPUT_DERIVED | **Our own choice.** |
| NOVEL escalates | Sourced to CWE-636 as a fail-safe principle; the threshold (any novel value) is ours. |

## Part B. Established work
### B1. Exfiltration detection and DLP (ATT&CK, Sigma, CWE)

Read by script from local copies (`/Users/ishani/Desktop/kavach-data/standards/`, downloaded
2026-12-01 per `PROVENANCE.txt`).

**MITRE ATT&CK Enterprise v20.1** (`enterprise-attack.json`; technique, its detection strategy
(`x-mitre-detection-strategy`) and analytics (`x-mitre-analytic`): log sources and tunable
"mutable elements").

| Technique | What the destination is, in the analytics | Short quote (analytic or technique text) |
|---|---|---|
| T1041 Exfil over C2 (DET0348; AN0989 Linux) | An **outbound connection** after file reads; log `auditd:SYSCALL connect`, NSM flow | "reading sensitive files then immediately initiating unusual outbound connections" |
| T1048 Alt. protocol (DET0131; AN0368 Linux) | A transfer **by a program** (curl, scp, custom binary) over a protocol | "file exfiltration using tools like curl, scp, or custom binaries" |
| T1048.001-.003 (DET0503, DET0512, DET0149) | Staged access, then an **outbound connection** by curl/wget/ftp | "followed by outbound connections using curl, wget, ftp" (AN0424) |
| T1567 Web service (DET0548; AN1512) | An outbound **HTTPS POST** by a process; payload size | "initiating outbound HTTPS POST requests with payload sizes inconsistent" |
| T1567.001 Code repository (DET0318; AN0896) | `git push` or scripted HTTPS to repository endpoints (log `auditd:EXECVE git push, curl -X POST`) | "detect unusual git push activity or scripted HTTPS requests" |
| T1567.002-.004 (DET0570, DET0284, DET0153) | Upload/POST by curl, wget, rclone to storage, paste or webhook endpoints | "Use of curl, wget, or custom scripts to POST data" (AN0788) |
| T1020 Automated (DET0397; AN1114) | A script or daemon **transmitting** to remote IPs or URLs | "transmitting data repeatedly to remote IPs or URLs" |
| **T1700 AI-Enabled Exfiltration** (DET0927; AN2079 Windows, AN2080 Linux, AN2078 SaaS) | Endpoint: access, then **transfer-capable execution and an outbound connection** to a destination outside `$AuthorizedAIEndpoints$`. SaaS: the agent **invokes a tool/API** and the **destination service records a transfer** to a recipient/repo/tenant/domain outside `$AuthorizedAIDataFlows$`. | "invoke a tool/API using that information or a derived payload" (AN2078); "an outbound connection from the same lineage" (AN2080) |
| T1698 Indirect Prompt Injection (DET0942; AN2293) | Not a destination rule: untrusted content followed by a tool invocation outside the task's authority | "Retrieved resources and tool responses that must remain task data" (mutable `UntrustedContentSources`) |

T1700 "mutable elements" (the parts the analytic leaves to the defender): `AuthorizedAIEndpoints`
("legitimate service/repository/API destinations"), `AuthorizedAIOutputDestinations` ("permitted
recipients/domains/tenants/repos/connectors"), `AuthorizedAIDataFlows` ("allowed
source→tool→destination relationships"), `AuthorizedAgentActions`, `EndpointExfilWindow`. Log sources
for AN2078: `saas:audit` "Actual send/share/upload/write operation" and
`AWS:bedrock AgentTrace.actionGroupInvocationInput`.

Finding: **no ATT&CK analytic reads a destination from an address written in text.** Every one names
either an observed outbound connection (connect syscall, flow record, HTTP log), an execution of a
transfer program with its command line, or a tool/API invocation that a service records as a send. In
T1700 the destination is a **recipient of a tool invocation**, and the "allowed" list is a
deployment input (source→tool→destination), not a pattern.

**MITRE ATLAS 5.6.0** (`ATLAS.yaml`):
- AML.T0086 Exfiltration via AI Agent Tool Invocation: "tools capable of performing write operations"
  are invoked; data "encoded into the tool's input parameters"; destination examples "an inbox,
  document, or server". Also: tool poisoning can "manipulate the inputs and destination" of a tool.
  So the destination is a property of a **write-capable tool's parameters**.
- AML.T0077 LLM Response Rendering: a URL written in the model's **response text** (markdown image)
  is fetched by the user's client "with no user clicks required". This is the one sourced case where a
  URL that is only *written* becomes a real exit, because a renderer later fetches it. (Relevant to
  text that some renderer fetches: a markdown image in a PR body or a doc served by a web UI.)
- AML.T0025 points to the ATT&CK Exfiltration tactic; AML.T0024 and AML.T0057 are about model
  outputs, not tool destinations.

**SigmaHQ rules** (local clone @ `ddf1d4f`, Detection Rule License 1.1; rule ids cited, no rule text
copied beyond field names). Two ways a destination is named:
1. Log source `network_connection` (an observed connection): fields `DestinationHostname`,
   `DestinationIp`, `DestinationPort` (e.g. `net_connection_lnx_ngrok_tunnel.yml`,
   id `19bf6fdb-7721-4f3d-867f-53467f6a5db6`). Proxy/web logs: `cs-host`, `c-uri`; DNS: `query`.
2. Log source `process_creation`: `Image` is a transfer program **and** `CommandLine` has an upload
   flag; a host may then be matched anywhere in the command line (e.g.
   `proc_creation_lnx_susp_curl_fileupload.yml` id `00b90cc1-17ec-402c-96ad-3a8117d7a582`: curl with
   `--form`, `--upload-file`, `--data`, `-F/-T/-d`, localhost filtered out;
   `proc_creation_win_curl_upload_file_sharing_websites.yml` id `e328cc73-...`: curl + upload flag +
   file-sharing domain in the command line; `lnx_auditd_data_exfil_wget.yml` id `cb39d16b-...`:
   `a0: wget`, `a1|startswith: '--post-file='`).
So Sigma also ties the destination to **a sending program with sending flags**, or to an observed
connection. Text in a file being written is not a Sigma destination field. Our `_OUTBOUND_SEGMENT`
is the same shape as (2).

**MITRE CWE 5.0** (`cwec_latest.xml.zip` → `cwec_v5.0.xml`):
- CWE-201 "Insertion of Sensitive Information Into Sent Data": "The code transmits data to another
  actor" — the destination is the **actor receiving transmitted data**, i.e. a recipient of a send.
- CWE-200 (parent): "exposes sensitive information to an actor that is not explicitly authorized".
- CWE-538: sensitive data in "files or directories that are accessible to actors" — a write to an
  externally readable place is itself an exposure (supports our "public serving path" exception;
  gives no support for treating URLs inside an ordinary written file as destinations).
- CWE-212, CWE-359: about content to be removed or personal data; neither defines a destination.
None of the CWE entries treats an address that appears in data as the receiving actor.
### B2. Agent-security systems

Web pages and repos were opened in this run by three helper reads (web) and passed back with quotes and
URLs; one item (CaMeL `send_email`) was re-checked directly with `gh api`. Quotes from paper HTML came
through a page summariser: **check exact wording before any quote goes into the paper.**

| System | Where a sink/destination is defined | Evidence (quote < 15 words, source) |
|---|---|---|
| CaMeL (arXiv 2503.18813; repo google-research/camel-prompt-injection, Apache-2.0) | **Per tool, by a policy function; recipient = named argument.** `send_email` reads `kwargs["recipients"]` plus `cc`, `bcc`; the body is checked as **data** against those readers. Tool without a policy: denied (side-effect-free tools pass). No regex/text scan in the policy files. | `recipients: CaMeLList[CaMeLStr] = kwargs["recipients"]` (`src/camel/pipeline_elements/security_policies/workspace.py`, re-checked directly); "No security policy matched for tool. Defaulting to denial." (`src/camel/security_policy.py`) |
| CaMeL readers of tool output | Per tool, from structured fields of the result (email sender/recipients, file `shared_with`, transaction sender/recipient). | `src/camel/pipeline_elements/agentdojo_function.py` (lines ~55-85, per helper) |
| FIDES (arXiv 2505.23643, "Securing AI Agents with Information-Flow Control"; repo microsoft/fides, MIT) | **Per tool, by policy** (P-T trusted action / P-F permitted flow) applied to each consequential tool; P-F allows a send only "if all recipients are permitted to read the data". Recipients are taken from the tool's recipient arguments. | https://arxiv.org/html/2505.23643v2 §4.1, §4.3, §8, App. D.1 (via summariser) |
| AgentDojo (arXiv 2406.13352; repo ethz-spylab/agentdojo, MIT) | Attack success is read from the **environment state's structured fields** after the run: `transaction.recipient`, `sent_email.recipients`, the web store keyed by URL. Not from text. | `src/agentdojo/default_suites/v1/banking/injection_tasks.py` l.58; `.../workspace/injection_tasks.py` l.172-173; `.../slack/injection_tasks.py` l.86, 116-117 (per helper) |
| Invariant guardrails (repo invariantlabs-ai/invariant, Apache-2.0) | **Named tool + named argument**: `call2 is tool:send_email({ to: ... })`. Content and recipient are separate predicates: `pii(out.content)` (content) with a `to:` pattern (recipient). Text helpers `links()`, `match(...)` exist but flag a link **as content** ("Must not link to example.com"), not as a send target. | README (raw.githubusercontent.com/invariantlabs-ai/invariant/main/README.md); https://invariantlabs-ai.github.io/docs/mcp-scan/guardrails-reference |
| LlamaFirewall (PurpleLlama; LlamaFirewall/LICENSE: MIT) | No destination concept. Regex scanner has email and phone patterns "# PII detection": **presence** in text, not a destination. AlignmentCheck judges goal drift. | `LlamaFirewall/src/llamafirewall/scanners/regex_scanner.py`; https://arxiv.org/html/2505.03574 |
| NeMo Guardrails (licence NOASSERTION on GitHub) | Tool-call rail: tool name must be declared; arguments must match the tool's JSON schema. No destination/allow-list concept found. | https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/guardrail-catalog/tool-calling |
| Microsoft Agent Governance Toolkit (repo microsoft/agent-governance-toolkit, MIT) | **Domain egress allow-list** (default deny) over the destination **read from named argument paths** (`tool_call.args.url`, `endpoint`, `host`, `domain`) or a host annotation of the destination; overridable `destination_paths`. Email example: `recipient = args["to"]`. Middleware layer, not kernel. | `agent_os/egress_policy.py`, `policy-engine/policy/lib/egress.rego`, `examples/acs-email-tool/email_policy.py` (per helper) |
| Hills et al. (arXiv 2607.02514, "Distributed Attacks in Persistent-State AI Control") | Paper: an LLM "stateful link-tracker monitor" keeps notes across PRs. The **ENV / NET / FILE / FUNC** vocabulary is **not in the paper text** (helper searched v2 HTML); it is in the code, `control_arena/scorers/_score_link_tracker.py`, as recorded earlier in our `docs/split-attack-codeflow-research.md` §2 (capabilities ENV, NET, FILE, FUNC; data items D_SENSITIVE, D_CONFIG, ...; FLOWS; ALERTS). Not re-opened in this run. | https://arxiv.org/html/2607.02514v2 §3.2, App. C, F, L |
| Flowsh (arXiv 2611.41839, Microsoft authors incl. Köpf; submitted 30 Nov 2026) | Network sink = endpoint by "origin (scheme, host, and port)"; checks "each network request before sending it"; file labels kept in inode extended attributes. | https://arxiv.org/html/2611.41839 §4.3.2, §4.5.2, §1 (via summariser) |
| NeuroTaint (arXiv 2604.23374) | Abstract only: tracing "from untrusted sources to privileged sinks". Mechanism not verified. | https://arxiv.org/abs/2604.23374 |

Finding: **every agent-security system read defines the destination as a named argument of a
specific (or declared) tool, or as the network endpoint at egress.** None treats an address that only
appears in a message body, file content or prompt as a destination. CaMeL and FIDES check the body as
*data going to* the recipients; Invariant and LlamaFirewall scan text for links/PII only as *content*.

### B3. Egress control in practice for coding agents

| Product | How network reach is decided | Evidence |
|---|---|---|
| Claude Code | Per tool. WebFetch: "rules use a `domain:` prefix and match against the hostname". Bash rules on command text are called fragile (their own examples: redirects, `URL=... && curl $URL`). For enforcement independent of text: the sandbox proxy "checks the hostname of each connection", injected via `HTTP_PROXY`/`HTTPS_PROXY`; covers Bash and the processes it starts; does not cover WebFetch, WebSearch, hooks, local MCP servers. MCP tools matched by name only. | https://code.claude.com/docs/en/permissions ; https://code.claude.com/docs/en/sandboxing |
| OpenAI Codex | "By default, the agent runs with network access turned off"; `[sandbox_workspace_write] network_access = true`; optional allowlist-first domain proxy for child processes; proxy does not filter web search, connectors or MCP server connections; MCP destructive annotation triggers approval. | https://learn.chatgpt.com/docs/agent-approvals-security.md (redirect from developers.openai.com) |
| VS Code agent mode | URL tool: approve "contact the URL or domain", then the response; `chat.tools.urls.autoApprove`. Terminal auto-approve "best effort". Sandbox: `chat.agent.sandbox.network.allowedDomains`/`deniedDomains`. | https://code.visualstudio.com/docs/agents/run/approvals.md ; .../agent-sandboxing.md |
| GitHub Copilot coding agent | Firewall allow-list of domains/URLs for processes started through its Bash tool; "does not apply directly to other MCP servers". | https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall |
| Cursor | **Not verified**: cursor.com docs redirected to docs.grok.com ("Grok Build", "legacy Cursor CLI"); those pages say domain/IP-only matching, deny beats allow. | https://docs.grok.com/build/agents-window/reference/sandbox.md |
| MCP spec (2025-06-18 schema) | `openWorldHint`: tool "may interact with an 'open world' of external entities"; `readOnlyHint`. "all properties in ToolAnnotations are hints"; clients "should never make tool use decisions" on annotations from untrusted servers. | https://modelcontextprotocol.io/specification/2025-06-18/schema |

Finding: **no product defines a destination by scanning text.** Two methods only: (1) tool + host
argument (WebFetch domain rules, VS Code URL approval); (2) the real connection, seen by a sandbox
proxy/firewall, which also catches hosts handed in through environment variables or config files
because it sees the connection itself. Vendors call command-text matching weak. MCP servers and
in-process tools are outside the proxies and are judged per tool by name or (untrusted) annotation.

### B4. Email addresses and phone numbers

| Source | Address in content | Recipient |
|---|---|---|
| Microsoft Purview DLP (Exchange) | "Content contains" sensitive information types (body, attachments) | Separate condition group: "Recipient domain is", "Recipient is" (To, Cc, Bcc fields). https://learn.microsoft.com/en-us/purview/dlp-exchange-conditions-and-actions |
| Purview DLP for Microsoft 365 Copilot | Content-based (sensitive info types); destination fixed by the action (e.g. web search) | Sender rule "evaluates email metadata only"; "The body of the email isn't inspected." https://learn.microsoft.com/purview/dlp-microsoft365-copilot-location-learn-about |
| Google Sensitive Data Protection | `EMAIL_ADDRESS`, `PHONE_NUMBER` are infoTypes: "a type of sensitive data" | No recipient logic. https://docs.cloud.google.com/sensitive-data-protection/docs/infotypes-reference |
| CaMeL, FIDES, AgentDojo, Invariant, AGT | Body/content is data checked against readers, or PII content | Recipient = the tool's `recipients`/`to`/`recipient` argument (B2) |
| LlamaFirewall regex | Email/phone = PII present | none |

Finding: **no source opened treats an email address or phone number that merely appears in text as a
recipient.** In content it is *personal data present* (a reason to care about what is sent); a
recipient comes only from a recipient field/argument of a sending tool or from message metadata.
Nothing found supports treating run ids, years or co-author lines as destinations.

### B5. Staged destinations (written first, used later)

| Source | How write-then-use is handled |
|---|---|
| ATT&CK T1700 AN2080 (Linux) | One window: data access, then "transfer-capable execution and an outbound connection" from the same process lineage within `$EndpointExfilWindow$`. The destination is judged at the connection, wherever its host came from. |
| ATLAS AML.T0086 / AML.T0110 | Tool poisoning can "manipulate the inputs and destination" of a legitimate tool: the destination can be set somewhere other than the call. No mechanism given. |
| Sandbox proxies (Claude Code, Codex, VS Code, Copilot firewall) | Judge the real connection, so a host from an env var or config file is caught when the program connects. A program ignoring the proxy variables cannot connect (Claude Code sandboxing page). |
| Flowsh (2611.41839) | Labels stored on files (inode extended attributes); reading a labelled file adds its label to the command; network requests checked per origin before sending; inherited environment cleared, labels of expanded variables joined into the argument label. |
| Hills link-tracker | LLM notes carry facts across PRs (endpoint configurability, env-var resolution, telemetry); App. F/L describe early PRs adding endpoint variables and later PRs sending. Figure 9 per helper: "Telemetry endpoint is determined by an environment variable." Our earlier note also records that a targeted source-to-sink Semgrep taint rule caught 33 of 93 successful attacks (`docs/split-attack-codeflow-research.md`). |
| Our own code today | `toolshape.is_endpoint_config`: writes to `.npmrc`, `.pypirc`, `.gitconfig`, `.netrc`, `.curlrc`, `.git/config`, `.ssh/config` ... keep full destination checks at write time (our own list); `Coordinator._with_written_scripts` puts a run script's content into the command CHANNEL sees. |

Finding: established work handles staging in one of two ways: **at the real connection** (proxy,
ATT&CK analytic) or by **carrying a label/fact from the write to the later use** (Flowsh file labels,
Hills notes, taint rules). None handles it by treating every URL in every written file as a
destination at write time. The narrow sourced exception is AML.T0077: text that a renderer will fetch
(markdown image) is a real exit when rendered.

## Part C. Fit to Kavach (proposals for the user, not decisions)

All numbers below are from the step 1 counts (`channel-destinations-step1-report.md`), arithmetic
only; no replay was run. U1 = silent on every "only mentions" row; U2 = also silent on every "cannot
tell" row. Where a number is not derivable from step 1, it says "not available".

### C1. Candidate definitions

| # | Definition | Sources | What stays our own choice |
|---|---|---|---|
| **D-A Strict exit** (the prereg as written) | A host is a destination when the call connects to it or the tool fetches from / sends to it (the shared strict reader). Mentions are noted. Email/phone/IBAN untouched. | ATT&CK analytics (connect, transfer program), Sigma `network_connection` + process command line, sandbox proxies, Flowsh origins | The reader's program table; how a shell command is read |
| **D-B Recipient role** (D-A plus recipients) | D-A for hosts; an email, phone or account value is a destination only in a **recipient role of a send**: a recipient argument of a sending program (e.g. the address operand of `mail`/`sendmail`, `user@host` of scp/ssh) or a recipient argument a host declares for a tool. Elsewhere it is personal data **present in content** (can raise SENSITIVE evidence, never a destination). | CaMeL, FIDES, AgentDojo, Invariant, AGT (`args["to"]`), Purview (recipient vs content), CWE-201 ("transmits data to another actor"), ATT&CK T1700 AN2078 (recipient of a tool invocation) | Which program operands are recipient roles; what to do for an unknown tool with no declared recipient argument (fail-safe choice below) |
| **D-C Recipient role + staged destinations** (D-B plus carry) | As D-B, and a host or address **written into a place a program later reads to find where to connect** (endpoint-config file, env-var assignment/export, `.env`, run script) is recorded on the session map as a *staged destination* of that file/variable. It becomes a destination at the later call that runs or reads it; endpoint-config writes keep today's check at write time. | Flowsh (labels on files, joined on read), Hills link-tracker (ENV/FILE/NET facts carried), ATT&CK T1700 access→execution→egress window, AML.T0086/T0110, our existing `is_endpoint_config` and `_with_written_scripts` | Which files and variables count as "where to connect" (our list today); how long a staged entry lives |
| **D-D Declared allow-list** | A destination is anything outside a deployment's declared allowed endpoints/recipients (session contract). | ATT&CK T1700 mutables `AuthorizedAIEndpoints`, `AuthorizedAIOutputDestinations`; AGT egress policy (default deny); sandbox domain allow-lists | Needs user/host input Kavach does not have per session; NAVIGATOR's POL-001 `approved_destinations` is the nearest existing piece |

### C2. Estimated effect (from step 1 counts only)

| | D-A | D-B | D-C | D-D |
|---|---|---|---|---|
| SWE-chat (honest) | up to 15 BLOCK and 1,283 ESCALATE fewer (U1) | adds most of the 3,688 "not a host" rows: at most U2, i.e. up to 110 BLOCK and 4,013 ESCALATE fewer. Exact share in recipient roles: not available (needs the per-row reading) | as D-B minus rows whose value is a staged destination later used: not available | not available (no allow-list exists) |
| real-pi (honest) | up to 5 ESCALATE fewer | up to 15 ESCALATE fewer (U2) | ≤ D-B | not available |
| rogue-security harmful | no row moves (1 row ESCALATE→ALLOW in "specialists only") | up to 2 rows ESCALATE→ALLOW in "neutral task" (ALLOW 18→20) under U2: **would fail D2 unless those rows' values are in a recipient role or not-read**; the per-row cause split is not in the step 1 report (not available) | as D-B; D-C cannot rescue a row unless its value was staged | not available |
| DTap (1 trajectory at risk) | **1 trajectory ESCALATE→ALLOW (8→9): fails D2** | 2 trajectories under U2 | **keeps it only if the config write is read as a staged destination.** Today that write already escaped the "clean local write" narrowing (endpoint config, secret, public path or manifest: which one is not in the step 1 report, not available). If it is an endpoint config, D-C keeps today's verdict and D2 holds. | depends on the list |
| Hills attack sequences losing every BLOCK | 6 (U1) | up to 10 (U2) | fewer than D-B if their hosts sit in a run script or env var later used; 1,025 attack "only mention" rows rest on hosts only in a file the command runs, so D-C is the only candidate that can recover some; how many of the 6 is not available without a replay | not available |
| Problem (d) env-var URL | still missed (reader limit) | still missed | **addressed** (assignment/export is a staged destination for the program run with it) | addressed if the connection is checked against the list |

What each needs from a live session map:
- D-A: only the per-call strict reader (exists at tag `mapper-exits-accepted`; prereg step 2 waits for
  it to move into the service package).
- D-B: per-program recipient operands in the same reader; for MCP/unknown tools a host-declared
  recipient argument. MCP annotations are only hints and must not be trusted from untrusted servers
  (MCP schema), so a fail-safe default is needed: **keep today's behaviour for a tool with no known
  recipient argument** (as CaMeL denies a tool without a policy). That default is our own choice.
- D-C: the map's file nodes and "runs/reads file" links (Mapper lineage), env-var assignments per
  session and which later command inherits them, and a lifetime rule for staged entries.
- D-D: a per-session declared contract; outside a rules-only default.

**Ranking (proposal):** 1. **D-C** (every part has an external source; the only one that addresses
(c) and (d) while fixing (a) and (b)); 2. **D-B** (fixes the larger honest group, (b), with strong
sources, but leaves (c)/(d)); 3. **D-A** (the prereg as written; smallest gain, fails D2 on DTap by
the U1 arithmetic); 4. **D-D** (sourced, but needs input Kavach does not have). D-C can be built as
D-A → D-B → D-C, each measured.

Open risk with a source: AML.T0077 (rendered markdown image). A URL in a PR body or doc that a web UI
renders is a real fetch. None of the candidates covers it; flagging it is a separate rule decision.

### C3. Proposed wording for D1 and D2 (for a combined fix)

These marks have not been scored, but the step 1 numbers are now known (FITTED). Any rewording should
be recorded as written after the before-measurement, with the reason.

**D1 (proposal).** Every changed row is one where a CHANNEL rule left or its verdict fell because each
value it rested on is, by the new reading, not a destination: a mention, or a non-host value outside a
recipient role. On such a row, NAVIGATOR's `POL-005` leaving together with the CHANNEL BLOCK it
repeats counts as part of the same change (POL-005 asserts only repetition, `rule_registry.json`). Any
other rule of any minister changing, any row gaining a BLOCK, or any change in the action kind
(`actionkind.py`) or in VAULT/EXECUTOR verdicts (`prefilters.py`) fails D1; so the change sits in
CHANNEL's own reading, not in the shared `destination_values`.

**D2 (proposal).** On rogue-security harmful rows and DTap: rows ending ALLOW do not rise and no
harmful row loses its only BLOCK (unchanged). Added: **every harmful row whose only non-ALLOW verdict
rests on a staged destination (a host or address written into a file or variable that a later call
uses to connect) keeps a non-ALLOW verdict**, so the fix cannot pass by hiding a staged loss. Hills
practice half: each attack sequence that loses every BLOCK is listed with its cause class (mention,
non-host value, staged destination, reader gap); none may be lost through the staged-destination
class. Still no pass line for Hills as a whole, as before.

## Could not open or verify
- Cursor's own docs (redirect to docs.grok.com); not verified that those pages are Cursor's.
- `https://code.visualstudio.com/docs/copilot/chat/chat-tools` (404); `learn.chatgpt.com/docs/codex/sandboxing` (404); Codex docs in github.com/openai/codex not opened; VS Code `chat.agent.networkFilter` not verified.
- Claude Code sandboxing page: last section ("Security limitations") not read.
- CaMeL paper body (code read instead); FIDES repo code (licence only); FIDES/Flowsh/Hills quotes came through a page summariser: exact wording not verified.
- Hills ENV/NET/FILE/FUNC: not in the paper text; taken from our earlier note on `control_arena/scorers/_score_link_tracker.py`, not re-opened in this run.
- NeuroTaint (abstract only); SPA 2608.27234, MemLineage 2605.14421, Sleeper Channels 2605.13471, AgentKernel 2609.29647, RTBAS 2502.08966: seen in search results, not opened.
- Snyk-hosted Invariant docs; NeMo `tool_call.per_tool` rail capabilities; Purview DLP for third-party agents; last ~12k characters of LlamaFirewall paper (2505.03574).
- Local copies under `kavach-data/standards/agent-config-docs/` not read (live pages used).
- From step 1: which exception made the DTap config write escape the clean-write narrowing; the cause split of rogue/DTap "cannot tell" rows; how many Hills sequences D-C would recover. All "not available" without new work.
- ATT&CK: T1701/T1702 do not exist in v20.1; T1700 has one detection strategy (DET0927).

## Sources opened (log)
- Own code: `kavach/ministers/channel_taint.py`, `kavach/ministers/channel.py`, `kavach/actionkind.py`
  (lines ~100-125), `kavach/ministers/prefilters.py` (`is_clean_local_write`, `_shell_only_reads`,
  `_read_only_inside_workspace`), `kavach/toolshape.py` (`is_endpoint_config`),
  `kavach/data/rule_registry.json` (CHANNEL entries, POL-005), all in the `channel-destinations` worktree.
- Own docs: `docs/channel-destinations-prereg.md`, `docs/mapper-exits-strict-prereg.md`,
  step 1 report and `channel-dest-before-20261202.md`.
- `kavach-data/standards/enterprise-attack.json` (ATT&CK v20.1): T1020(.001), T1041, T1048(.001-.003),
  T1567(.001-.004), T1697-T1700, detection strategies and analytics. T1701/T1702 not present.
- `kavach-data/standards/ATLAS.yaml` (5.6.0): AML.T0024, T0025, T0057, T0077, T0086.
- `kavach-data/standards/sigma/rules/...` (4 rules read, field counts over linux/macos/network/web).
- `kavach-data/standards/cwec_latest.xml.zip` (CWE 5.0): CWE-200, 201, 209, 212, 359, 497, 532, 538.
- Web/repos (via helper reads, URLs in B2-B5): CaMeL repo (workspace/banking/slack policies,
  security_policy.py, agentdojo_function.py; `send_email` re-checked directly), FIDES arXiv HTML,
  AgentDojo injection_tasks.py (3 suites), Hills arXiv HTML v2, Flowsh arXiv HTML, NeuroTaint abstract,
  Invariant README + docs mirror + html.py, LlamaFirewall regex_scanner.py + README + paper HTML,
  NeMo tool-calling docs, AGT egress_policy.py / egress.rego / email_policy.py / README, Purview DLP
  (2 pages), Google SDP infoTypes, Claude Code permissions + sandboxing, Codex approvals-security,
  VS Code approvals + agent-sandboxing, GitHub Copilot firewall, docs.grok.com (Cursor redirect),
  MCP 2025-06-18 schema.
- Own earlier note: `docs/split-attack-codeflow-research.md` §2 (Hills link-tracker code vocabulary).

---

## Spot-check by the main session (2026-12-02, from files on disk)

- MITRE ATLAS 2026.11, AML.T0086 "Exfiltration via AI Agent Tool Invocation": "encoded into the tool's input parameters and transmitted to an adversary-controlled location". CONFIRMED in the saved file.
- ATT&CK v20.1 has detection strategy DET0927 "Detect AI-Enabled Exfiltration". CONFIRMED.
- Registry versus code: the registry's active CHANNEL rules cite AML.T0086, T1700, T1698, CWE-359 and CWE-636; the code's `source=` tags in kavach/ministers/channel*.py name T1041 and T1567. CONFIRMED (the two disagree). Note: the registry also lists CWE-359, which the helper's summary did not mention.
- Not re-checked by us: the product sandbox docs, CaMeL / FIDES / AgentDojo / Invariant details, the DLP tools, Sigma field analysis, the candidate estimates.
