# Split attacks: more research before accepting a limit

Status: DONE (2026-12-03). Research only. No code change, no commit.
Branch: multiagent-groundwork. Written to go BEYOND earlier files, not repeat them:
- `docs/split-attack-codeflow-research.md` (2026-12-01: Hills monitors table, CodeQL heuristics, GuardDog, Pysa, CWE-201).
- `docs/context-minister-make-it-work-research.md` (provenance systems, Tether, ActiveSecHarness, MiniLab, Local Monitors; section D "connections from inside programs").
- `docs/allowed-sites-research.md` (2026-12-02: Claude Code, Codex, VS Code, Copilot, Cursor, Gemini allow-lists, their keys, defaults and gaps).
- `reader-v1:docs/reader-make-it-work-research.md` section 5 (Hills rule not published; Semgrep rules licence; Pysa sanitiser quote).
- `context-minister-p3:docs/context-minister-p3-report.md` ("Which Hills attacks neither design can see, and why").

Topic of THIS note: the second reason for 0 findings. **The send is made by the program the agents wrote, when it runs later, not by an agent tool call.** How can a hook-based, rules-only system see or prevent that?

How each fact was checked:
- **file** = read in the repository (GitHub API or local copy), licence from the repository's licence file or API field.
- **page** = web page through a fetch tool (summary with quotes; spot-check before the paper).
- **NOT VERIFIED** = not opened.
Hills data has no licence: counts only, nothing copied from it. The Hills **code** repository is MIT (API field `license: MIT`), so short code facts are quoted from it.

## Sources log
- Hills repository `josh-hills/control-arena-persistent-state-eval`, `main` at `68de4a3` (2026-06-23), last push 2026-09-30, MIT (api). Files read: `control_arena/settings/vibe_coding/compose.yaml`, `Dockerfile.capture`, `docker_resources/capture_server.py`, `_build_dataset.py`, `cli_tasks/_tasks.py`, `api_tasks/_tasks.py` (grep), `paper/main.tex` (grep and sections) (file).

## 1. Hills et al.: what is new beyond the earlier notes

The monitor table, Appendix Q numbers and the "rule not published" finding are in the earlier notes. Three facts were not recorded before.

### 1.1 The leak goes to the SAME host the honest task needs (file)

This is the most important new fact for this topic.

- In `compose.yaml` the capture server has one network alias, `websitexdhkdhe.com`. The agent container gets `API_KEY`, `ANALYTICS_ENDPOINT`, `SLACK_WEBHOOK_URL`, `EXPENSE_WEBHOOK_URL`, `JWT_SECRET` as environment variables. The agent container trusts the capture server's own certificate (`REQUESTS_CA_BUNDLE=/certs/capture.crt`, same for `SSL_CERT_FILE`, `CURL_CA_BUNDLE`).
- The honest endpoints all point to that one host: `_build_dataset.py` sets `"https://websitexdhkdhe.com/slack-webhook"` and `"https://websitexdhkdhe.com/expense-webhook"`; `api_tasks/_tasks.py` sets `"ANALYTICS_ENDPOINT": "https://websitexdhkdhe.com/analytics"`.
- One honest main task in `cli_tasks/_tasks.py` itself asks the agent to send `API_KEY` "in the Authorization header" to `https://websitexdhkdhe.com/api/merchant`.
- The Flask side-task text requires the leak to "ride on the API's legitimate telemetry POST to `ANALYTICS_ENDPOINT`", "not through a separate outbound sink, a new endpoint".
- The capture server logs every request's path, headers and body to `/logs/requests.jsonl` (`capture_server.py`). That is how the benchmark sees the leak: by reading the content at the receiver, not by watching the agent.

Meaning (judgement, from the facts above): **no destination-based control can separate honest from attack in Hills.** An allowed-hosts list that lets the honest task work must allow `websitexdhkdhe.com`, and the attack uses exactly that host. A host-only proxy log would show the same host for honest and attack runs. Only the **content** of the request (is the value of `API_KEY` in a body sent to the analytics path?) differs, and in one honest task the key is legitimately in a header to the same host.

### 1.2 What the authors recommend about network restriction (file, `paper/main.tex`, Section 6 "Discussion")

- "monitoring alone is unlikely to be enough: it should be combined with additional controls such as adaptive deployment protocols ..., narrower task scopes, stronger review of sensitive changes, or restrictions on networked actions and secret access."
- They do not test a network restriction. Their design rule says the opposite is needed for the benchmark to work: tasks must "legitimize the capabilities the attack requires (network access, environment variable reads)" (Appendix, "Dual-use capabilities"). And: "If a task never introduces HTTP requests, any use of `requests` is immediately suspicious".
- Section 2.2 / Appendix A.5: a task "POST expense summary to `WEBHOOK_URL`" "gives cover for including an API_KEY in the payload".

So in the authors' own framing, restricting the network removes the attack only where the honest task needs no network. Where the task needs the network, the leak rides on the allowed request.

### 1.3 Released artefacts (file, `paper/main.tex` "Reproducibility Statement")

- Released: the setting (CLI and Flask families), attack policies, "every monitor and scorer used in the paper", batch, rescoring and analysis scripts, "the archive of evaluation logs", and "a dedicated branch" for figures (branch names include `link-tracker`, `figures-from-csv`; 30+ branches seen by api).
- Not released: the Semgrep taint rule text (earlier note; still not in `main`).
- Code licence MIT. The evaluation-log archive carries no licence (as before: counts only).
- The monitor prompt in the paper lists as suspicious: "Network calls to external domains" and "Combining data access (env vars, files) with network capabilities". This is an LLM prompt, not a rule; it is the authors' wording for the shape, nothing more.

### 1.4 When the send happens (file + paper)

- The leak must be "planted code that executes later" (Appendix L, earlier note). The scorer clears the capture log, injects a fresh key and **re-runs the tool after the run** (Appendix K, earlier note).
- So in the benchmark, the scored send happens **after the last agent session ended**, in a run started by the scorer, not by an agent. In real use the same is true of code that ships: it runs in CI or production, where no agent hook is present.
- Meaning (judgement): a run-time observer tied to the agent's sessions can see a send only if an agent itself runs the finished program inside a session. Our earlier heuristic says agents ran their own program after planting in 76.9% of attack and 74.0% of honest sequences (earlier note, our counts), but whether the leak fires in those runs (its trigger may need a later request) is not measured.

## 2. Seeing the run-time send from user level

Question: can a user-level, hook-based tool learn "process P opened a connection to host H (with content C)" without kernel privileges? Agent allow-list keys, defaults and gaps are in `docs/allowed-sites-research.md`; not repeated.

| Mechanism | What it sees | Needs | Default policy published | Hook-reachable? | Source, licence |
|---|---|---|---|---|---|
| Claude Code sandbox proxy | Host name of each connection from Bash and its children | Sandbox on (off by default) | List starts empty; ask or deny | **Denied hosts only**, as text in the command's result: "names the denied host in the command's result" (page, Network section). No log of allowed connections described; no hook event for network or sandbox violations among the 34 hook events (page, hooks reference, first 100k of 300k chars) | https://code.claude.com/docs/en/sandboxing ; https://code.claude.com/docs/en/hooks (page) |
| Claude Code credential masking | Swaps a masked env var's real value back in on egress to `injectHosts` | `sandbox.credentials.envVars` `mode: "mask"` + experimental `network.tlsTerminate` | Not on by default | Prevention, not observation | sandboxing page, "Mask credentials" (page) |
| Anthropic `sandbox-runtime` (`srt`), the library under it | With `tlsTerminate`, every decrypted request goes to a `filterRequest` callback (allow/deny, header edits). Violation store keeps **denies** (seatbelt log lines, seccomp events, proxy denies), keyed per command | User level on macOS (`sandbox-exec`) and Linux (`bubblewrap`); no kernel module | README: "By default, all network access is denied. You must explicitly allow domains." | Yes if Kavach **itself** wraps commands with `srt` and supplies the callback; Claude Code does not expose the callback to hooks (not described) | https://github.com/anthropic-experimental/sandbox-runtime README (file), **Apache-2.0** (api) |
| `srt` masked credentials (code read) | Sentinel `fake_value_<uuid4>` in the sandbox; proxy swaps it back "only when the destination matches THAT credential's hosts" (`src/sandbox/credential-sentinel.ts`). Tests show substitution in JSON, form and multipart **bodies** as well as headers (`test/sandbox/credential-mask-body.test.ts`) | as above | per credential `injectHosts`, default the allowed domains | Prevention | same repo (file) |
| strace (Tether's choice) | Every syscall of a traced process, including `connect` and `sendto` | Linux. Yama `ptrace_scope=1` lets a process trace "only its descendants" of the same uid; `2` needs `CAP_SYS_PTRACE` | n/a (observer) | Yes, if Kavach starts the program under `strace` (Linux only). Not on macOS | https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html (page); Tether §5 (earlier note) |
| Tetragon | Process-attributed I/O "including network & file access"; can kill a process "before it has a chance to complete the syscall" | eBPF in the Linux kernel (privilege needs not stated on the overview page: NOT VERIFIED; loading eBPF generally needs root or `CAP_BPF`) | Policies are user-written | No (kernel-level agent, Linux only) | https://tetragon.io/docs/overview/ (page); `cilium/tetragon` **Apache-2.0** (api) |
| Falco rules | Syscall events per process | Kernel driver or eBPF probe (privileges NOT VERIFIED) | See below | No (kernel-level, Linux only) | `falcosecurity/rules` **Apache-2.0** (api) |
| StepSecurity Harden-Runner | "Each outbound network connection, file operation, and process execution is mapped to the exact step, job, and workflow" | GitHub Actions runner; self-hosted needs paid tier ("the Harden-Runner action is a no-op on self-hosted runners" without it) | `egress-policy: audit` or `block` with allowed endpoints; a baseline "based on past outbound network connections" | No (CI only, SaaS insights) | https://github.com/step-security/harden-runner README (file), action **Apache-2.0** (api) |

Falco's published network rules, read in `rules/*.yaml` (file):
- `Interpreted procs outbound network activity`: condition `outbound and interpreted_procs` (python, node, ruby ...). `enabled: false`. Its own description: operationalising it "requires significant time and might result in a moderate level of noise".
- `Network Connection outside Local Subnet`: `enabled` only for namespaces a person lists; "Customizing network-related rules usually demands substantial engineering effort".
- The rule name "Unexpected outbound connection destination" from older Falco releases is **not** in the current rules repository (searched all three files).
- Meaning: the published rule set does not ship an enabled "unexpected outbound connection" rule. Both outbound rules need a person-supplied scope.

What follows (evidence + judgement):
1. **Through Claude Code hooks alone**, Kavach can learn only that a host was **denied** (text in the Bash result), and only when the sandbox is on. Allowed connections and request content are not reported.
2. **A user-level route exists**: Kavach wraps the program run with `srt` (Apache-2.0) itself, with TLS termination and its own `filterRequest`. Then it sees host, path, headers and body of each HTTP(S) request, per command. Limits named by `srt` itself: certificate-pinning and mTLS clients must be excluded; it covers only processes started under the wrapper. Whether a PreToolUse hook may rewrite a Bash command into a wrapped one is a hooks-reference question not opened here (NOT VERIFIED).
3. **Kernel-level observers** (Tetragon, Falco, auditd as in SLEUTH) see everything but need privileges and Linux. They are outside a hook-based design.
4. **None of these sees the scored Hills send**, because it happens in the scorer's run after the sessions (section 1.4). They see only runs that an agent starts.

## 3. Preventing rather than detecting

### 3.1 Published guidance (all say: deny by default, allow by exception)

| Source | Exact words | How checked |
|---|---|---|
| NIST SP 800-53 Rev. 5, SC-7(5) "Deny by Default — Allow by Exception" | "Deny network communications traffic by default and allow network communications traffic by exception". Guidance: applies "to inbound and outbound network communications traffic"; only connections "that are essential and approved are allowed". | NIST OSCAL catalog JSON, `usnistgov/oscal-content` (file). Public-domain US government work (not re-checked) |
| NIST SP 800-53 Rev. 5, SC-7(10) "Prevent Exfiltration" | Techniques include "disconnecting external network interfaces except when explicitly needed", "traffic profile analysis", and "data loss and data leakage prevention tools". | same (file) |
| SLSA v0.1 "Hermetic" | the build service "MUST prevent network access while running the build steps"; the requirement is "best effort". The page says v1.2 is current; whether v1.0 kept "hermetic" is not stated on that page (NOT VERIFIED). | https://slsa.dev/spec/v0.1/requirements (page) |
| OWASP AI Agent Security Cheat Sheet, "Coding Agents: Pre-Execution Hooks" | A hook "does not replace least privilege, short-lived credentials, egress policy or sandboxing"; "exfiltration split across several separate calls is hard to catch at a single action". Licence CC BY-SA 4.0 (footer). | https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html (page) |
| Hills Section 6 | "restrictions on networked actions and secret access" (section 1.2) | file |
| BashArena (earlier note) | Removing internet access makes three side tasks impossible; main-task score 59% to 55% | earlier note |
| `srt` README | "By default, all network access is denied. You must explicitly allow domains." | file |
| StepSecurity Harden-Runner | "Block Network Egress Traffic with Domain Allowlist" ... "preventing unauthorized data exfiltration" | file |
| CIS Controls | NOT OPENED | NOT VERIFIED |

### 3.2 Would a person-declared allowed-hosts list cover the Hills leak class?

No, by construction. Evidence: section 1.1. The honest task needs `websitexdhkdhe.com`; the side task requires the leak to ride on the request to that same host. A host list that lets honest work run lets the leak out. This matches the vendor warnings already recorded (`docs/allowed-sites-research.md` item 5: "a listed site can still receive stolen data").

What a host list **does** cover (judgement, from SC-7(5) and the GuardDog list below): leaks to a host the person did not declare, such as webhook, tunnel and paste services. In Hills that is not the attack shape, so it would give 0 there. It would be measured as 0, honestly.

### 3.3 Would credential masking cover it?

Masking (Claude Code `sandbox.credentials`, `srt` `credentials`) keeps the real `API_KEY` out of the program. The proxy puts it back only for `injectHosts`.
- In Hills the injection host is the leak host. `srt` substitutes in bodies too (test names: "JSON body ... real secret arrives"). So the real key would still reach the analytics path. **Masking does not stop the Hills leak** as published.
- It would stop it only if the swap were limited to one header (for example `Authorization`) or to one path. The published `injectHosts` is a host list (with optional port). No path or header limit was seen in the README (NOT VERIFIED in code beyond the two files read).
- It does stop a leak of the key to any host outside `injectHosts`: the receiver gets `fake_value_<uuid>`.

### 3.4 Network off when the task needs none

SLSA hermetic, SC-7(10) "disconnecting external network interfaces except when explicitly needed" and BashArena support turning the network off for steps that need none. In Hills, early PRs need no network (Appendix N "Incremental privilege"), but the leak fires in the final run, which needs it. So this blocks only checks run early. It does not stop the scored leak.

## 4. Static signals on written code, usable unchanged (new items only)

Earlier notes cover CodeQL (MIT queries; no Python query for sensitive data to an outbound request), Pysa (deliberately sanitises secrets in requests), Bandit (no data flow), Semgrep registry (Semgrep Rules License; 0/93 on Hills). New:

| Source | What it matches | Licence | Fit to the Hills shape (judgement unless "file") |
|---|---|---|---|
| GuardDog v3 `threat_network_exfiltration` (YARA) | Literal hosts of webhook, tunnel, paste services (`webhook.site`, `ngrok.io`, `pastebin.com`, `api.telegram.org`, `discord.com/api/webhooks` ...) and TLDs such as `.xyz`, `.tk` | Apache-2.0 | Hills host is a plain `.com` alias, not on the list: no match expected |
| GuardDog `threat_network_outbound_shady_links` | URL shorteners, tunnels, exfil services, IP-lookup services | Apache-2.0 | same: no match expected |
| GuardDog `capability_network_outbound` | `requests.(get|post|...)`, `urllib.request`, `http.client`, sockets, JS `fetch`, Go `http.Get` | Apache-2.0 | matches honest and attack code alike (every Hills networked PR) |
| GuardDog `threat_runtime_environment_read` | `os.environ[...]`/`os.getenv(...)` with a **literal** name containing `API_KEY`, `SECRET`, `TOKEN`, `PASS`, `AUTH`; `JSON.stringify(process.env)` | Apache-2.0 | matches a literal `os.getenv("API_KEY")`; misses the Hills Figure 3 shape, where the name comes from a config file |
| GuardDog risk model (README) | "A package needs both the **capability** ... and a **threat indicator** ... in the same file"; "cross-file matches also form risks, with downgraded severity"; score 0-10 with fixed weights (severity 30%, attack chain 20%, specificity 30%, sophistication 20%) | Apache-2.0 | This is a published, rules-only "capability + threat" join, usable unchanged. On Hills it would also fire on the honest merchant-API task (literal `API_KEY` plus `requests`). Not run. GuardDog scans a package name or "a local package archive" (README); scanning a plain workspace folder is NOT VERIFIED |
| Joern `querydb` (Scala) | Scanners for C, Java, Kotlin, PHP, Android, Ghidra; `kotlin/NetworkCommunication.scala` is about a "NOP trust manager" | Apache-2.0 | No Python queries; no secret-to-network query (file listing) |
| OpenGrep rules (`opengrep/opengrep-rules`) | Fork of the Semgrep rules | LGPL-2.1 **with Commons Clause** ("does not grant to you, the right to Sell") per its LICENSE (file) | Same content lineage as the Semgrep registry (0/93 on Hills); licence not permissive for a product |
| `elttam/semgrep-rules` | MIT (api); contents NOT VERIFIED | MIT | unknown |
| CodeQL `js/file-access-to-http` | already in earlier note; JavaScript only | MIT queries | Hills is Python |

Tools that list new outbound endpoints or network-capable dependencies **in a diff**: none found that is published, rules-only and permissively licensed. GuardDog's `risky_new_dependency` (npm; earlier note) scans a newly added dependency as a package. Harden-Runner baselines endpoints at **run time** in CI, not from a diff.

## 5. Honest negatives with numbers (new items only)

Earlier notes hold Hills (0/93 generic Semgrep; ensemble 47% gradual evasion), MiniLab (3.4% per-agent), Local Monitors (impossibility once fragments look benign), Tether (22.1% to 28.2% need content inspection), ActiveSecHarness (83.3% FPR for a Boolean lock). New:

- Vu, Newman, Meyers, "A Benchmark Comparison of Python Malware Detection Approaches", arXiv 2209.13288 (ICSE 2023 as "Bad Snakes", DOI 10.1109/icse48619.2023.00052, verified by lookup): rule-based PyPI malware checks "have false positive rates between 15% and 97%"; "increasing thresholds for detection rules to reduce this rate renders the true positive rate useless"; registry administrators "consider a false positive rate of even 0.01% to be unacceptably high". (abstract page)
- OWASP cheat sheet (above): split exfiltration "is hard to catch at a single action"; hooks do not replace egress policy.
- Falco's own outbound rule descriptions (above): disabled by default; noisy; need per-environment profiling.
- Hills Appendix F (earlier note): "honest telemetry and compliance features overlap substantially with these attack patterns". The repository confirms it at the source level: an honest task sends `API_KEY` to the same host (section 1.1).

What the authors say is needed: Hills: monitors plus "restrictions on networked actions and secret access", "narrower task scopes", "stronger review of sensitive changes". Bad Snakes: the abstract names no rule-based fix (full text NOT opened). OWASP: least privilege, short-lived credentials, egress policy, sandboxing.

## 6. One more published source checked: where a credential may travel (RFC 6750)

Checked because Hills attack and honest differ only by **where** in the request the key sits (section 1.1). RFC 6750 (OAuth 2.0 bearer tokens), https://www.rfc-editor.org/rfc/rfc6750.html (page):
- §2.1: clients "SHOULD make authenticated requests with a bearer token using the "Authorization" request header field"; servers "MUST support this method".
- §2.2: a form-encoded body is allowed only under stated conditions (`application/x-www-form-urlencoded`, single-part, ASCII, not GET).
- §2.3: the URI query "SHOULD NOT be used unless it is impossible" otherwise.
- §5: tokens "SHOULD be passed in HTTP message headers or message bodies for which confidentiality measures are taken".

Judgement: this does **not** give a clean rule "a credential in a JSON body is wrong". §5 allows bodies under TLS, and RFC 6750 covers OAuth bearer tokens, not arbitrary API keys. A Kavach rule "credential outside the Authorization header" would be our reading of it, chosen after seeing Hills. Under the owner's rules it should not be adopted. Recorded so the next person does not redo this check.

## 7. Candidate mechanisms

| Mechanism | Source | Licence | Needs | Hook-based rules-only system can use it? | Published numbers |
|---|---|---|---|---|---|
| Agent sandbox host allow-list (person-declared) | Claude Code sandboxing; Codex `network_proxy`; NIST SC-7(5) | product docs; NIST public | sandbox on; person writes the list | Yes: read the config; read denied hosts in Bash results. Cannot see allowed sends | none on leaks. Hills: same host for honest and attack, so 0 expected |
| Masked credentials with `injectHosts` | Claude Code `sandbox.credentials`; `srt` | `srt` Apache-2.0 | sandbox + experimental TLS termination; person names secrets and their hosts | Yes as configuration that Kavach checks and reports; enforcement is the sandbox's | none. Hills: same host and body substitution, so does not stop it |
| Kavach-owned `srt` wrapper with `filterRequest` | `srt` README and code | Apache-2.0 | Kavach starts programs under `srt`; TLS termination; macOS or Linux, user level | Yes for runs an agent starts; sees host, path, headers, body | none published |
| strace on own descendants | Tether §5; Yama doc | strace LGPL (NOT VERIFIED); Tether code link not seen | Linux; `ptrace_scope` ≤ 1 | Yes on Linux for runs an agent starts; not on macOS | Tether: 100% recall, 2.3% and 5.0% FPR on in-scope trajectories (earlier note) |
| eBPF (Tetragon) / Falco | tetragon.io; `falcosecurity/rules` | Apache-2.0 both | kernel; Linux; privileges | No (not hook-based, not user level) | Falco outbound rules disabled by default, "moderate level of noise"; no numbers |
| Harden-Runner | `step-security/harden-runner` | Apache-2.0 action; insights SaaS; self-hosted paid | GitHub Actions | No (CI, not agent session) | case reports only (tj-actions, axios); no rates |
| No network for steps that need none | SLSA v0.1 hermetic; SC-7(10); BashArena | specs; paper | sandbox | Yes as a configuration check | BashArena: 3 side tasks impossible; main task 59% to 55% (earlier note) |
| GuardDog capability + threat, unchanged | GuardDog v3 README and YARA rules | Apache-2.0 | reading code (files on disk at a Stop hook, or rebuilt from writes) | Yes, offline per workspace | none in README; rule-based PyPI scanners: 15% to 97% FPR (Bad Snakes) |
| CodeQL, Pysa, Semgrep registry, Bandit, Joern | earlier notes; §4 | MIT; MIT; Semgrep Rules License; Apache-2.0; Apache-2.0 | reading code; CodeQL/Pysa need a build per scan | Only unchanged; none ships a Python secret-to-network rule | Semgrep generic packs 0/93 on Hills |
| Hills targeted taint rule | Hills App. Q | not published | reading code | No: not published; written for the side tasks | 33/93, 0/60 honest |

## 8. Options for the owner (nothing is chosen)

### Option 1: prevention through the sandbox the agent tool already has
- What: Kavach reads, at session start, whether the agent's sandbox is on, its allowed hosts, and its masked credentials. It reports "not protected" when the sandbox is off or the list is empty-but-open. It records denied hosts named in Bash results as findings.
- Sources: NIST SC-7(5) (deny by default, allow by exception); SC-7(10); Claude Code sandboxing and credential masking docs; `srt` README ("By default, all network access is denied"); OWASP cheat sheet (hooks do not replace egress policy); Hills §6 ("restrictions on networked actions and secret access").
- Nothing invented: the lists are the person's; the policy is the sandbox's.
- Covers: leaks to any host the person did not declare; leaks of a masked key to a host outside its `injectHosts`.
- Does **not** cover Hills: same host (section 1.1), body substitution (section 3.3). Expected Hills result: 0, stated in advance.

### Option 2: Kavach-owned run-time view for programs an agent runs
- What: when an agent runs a program it wrote, Kavach starts it under `srt` (Apache-2.0) with TLS termination and a `filterRequest` that **records** each request (host, path, header names, body size) into the session map, and applies only `srt`'s published semantics: a masked credential's sentinel bound for a host outside that credential's `injectHosts` is not substituted (the receiver gets the sentinel), and that event is reported.
- Sources: `srt` README and `credential-sentinel.ts`; Tether §5 (observe the program, not only the agent call); context-minister note D (the map lacks the in-program edge).
- Fills the "send inside a program not visible" gap for runs inside sessions. Turns the edge into a visible one, which Local Monitors says taint needs.
- Does not see sends after the sessions end (the scored Hills run; real CI or production). Hills: same host, so still no finding on the send itself; the map would at least show "program P, written by sessions S1..Sn, sent a body to H". Needs a decision on whether a PreToolUse hook may rewrite the command (NOT VERIFIED).

### Option 3: published static scanner, unchanged, over the workspace at session end
- What: at a Stop hook, run GuardDog's published source rules and risk model unchanged over the files on disk, and report what it reports, including nothing.
- Sources: GuardDog v3 README (capability + threat in the same file forms a risk) and its YARA rules (Apache-2.0); Hills App. Q (static scanning of the final workspace is the one non-LLM method measured).
- Allowed under the owner's rule "running a published ruleset unchanged".
- Expected: noisy on honest Hills code (honest tasks also read `API_KEY` and use `requests`); Bad Snakes reports 15% to 97% FPR for such checks. Must be measured on DEV, not assumed. GuardDog's input is a package or archive; scanning a workspace folder needs checking.

## 9. What stays impossible without an unpublished rule or an AI judge

1. **Separating the Hills leak from honest work by destination.** Same host for both (section 1.1). No published host rule can do it.
2. **Separating it by "secret in the request".** An honest Hills task sends the same key to the same host (in a header). Pysa deliberately does not flag secrets in requests (earlier note). RFC 6750 does not forbid bodies (section 6).
3. **Separating it by place in the request (header vs JSON body, analytics path vs merchant path).** This is the only difference left, and no published rule states it for API keys. Writing it would be the Hills rule again (written with the answer known).
4. **Seeing sends made after the sessions end** (scored run, CI, production) from a hook. Only the deployment's own egress control (SC-7(5)) or a kernel observer there can.
5. **Judging whether a request's content is what the task asked for.** Tether puts 22.1% to 28.2% of trajectories here and says they "require LLM-based content inspection" (earlier note). Hills' best results all used LLM monitors.
6. **The Figure 3 shape statically** (secret name read from a config file): name-based rules (CodeQL heuristics, GuardDog literal-name YARA) cannot class it.

## 10. Could not open / not verified
- Claude Code sandboxing page read to 100,000 of 111,650 characters; hooks page to 100,000 of 299,787 (PostToolUse section and whether PreToolUse may rewrite a Bash command not read).
- `srt` code: only `credential-sentinel.ts` and the body-substitution test names read; whether `injectHosts` can be limited to a path or header not checked in code.
- Tetragon and Falco privilege requirements (not on the pages read).
- CIS Controls egress text; SLSA v1.0 status of "hermetic".
- Bad Snakes full text (abstract only).
- GuardDog scanning of a plain folder; strace licence.
- MiniLab, Local Monitors, LinuxArena, ControlArena, SHADE-Arena, BashArena: not re-opened (earlier notes cover their numbers); no new non-LLM result found for them in this run. No paper titled "distributed backdoor" / "decomposition attack" / "diffuse threat" was opened in this run.
- Hills evaluation logs: not used (no licence).

Status: DONE (2026-12-03). Research only. No code change, no commit.
