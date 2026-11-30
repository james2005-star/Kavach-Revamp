## Chapter 2: Problem Statement

Autonomous coding agents—such as GitHub Copilot Agent Mode, Claude Code, and OpenHands—no longer restrict themselves to passive code completion. They execute arbitrary shell commands, read and edit local repository files, fetch web pages, invoke Model Context Protocol (MCP) tools, and spawn sub-agents that share a developer's workstation credentials, SSH keys, cloud profiles, and local network access. Because the agent's control loop mixes trusted user instructions with untrusted external data (repository files, issue bodies, dependency documentation, and tool outputs) inside a single LLM context window, prompt injection and alignment failures can hijack tool invocations without exploiting any traditional OS vulnerability.

Existing defenses leave a gap between **security guarantees** and **practical deployability**:

1. **Probabilistic LLM-as-a-judge guardrails** place the monitor on the same probabilistic, prompt-injectable surface as the agent it protects, add hundreds to thousands of milliseconds per tool call, and can degrade safety when allowed to override static flags.
2. **Stateless command denylists** inspect only one shell string at a time. They miss multi-step hazards—such as reading a credential in turn 1 (or inside a sub-agent), writing a script in turn 2, and executing or exfiltrating it in turn 3—and often suffer high false-positive rates on benign developer workflows.
3. **Clean-slate capability / Information Flow Control (IFC) redesigns** offer strong theoretical isolation but require replacing the agent runtime and host IDE, making them difficult to adopt in existing editors such as VS Code.

**Problem Statement**: Design, implement, and empirically evaluate a local, pre-execution runtime enforcement layer (**Kavach**) that decouples deterministic security enforcement (**Tier 1**) from optional probabilistic reasoning (**Tier 2**). Specifically, the system must:

- Enforce deterministic `BLOCK` / `ESCALATE` / `ALLOW` decisions across shell, file, web, and sub-agent tool calls in milliseconds without requiring external LLM API calls in the default path.
- Track cross-turn and cross-agent session state (credential taint, destination provenance, written scripts, and policy history) across parent and child agents.
- Distinguish **explicit detection** (`BLOCK`) from **typed, coverage-bounded fail-closed abstention** (`ESCALATE`: `coverage`, `failure`, or `risk`) so that uncertainty is never silently amplified into a false explicit block or silently downgraded to `ALLOW`.
- Constrain any optional LLM escalation resolver (**Tier 2**) so it never touches Tier-1 `ALLOW` or `BLOCK` decisions, never produces a `BLOCK`, and can lower an `ESCALATE` to `ALLOW` only under explicit operator opt-in and only for `coverage`-type abstentions.
- Demonstrate low false-positive interruption rates on real, unscripted developer coding-agent sessions while maintaining bounded latency on long multi-turn sessions.

---

## Chapter 3: Literature Review

### 3.1 Model-Based Guardrails and LLM-as-a-Judge

Early defenses for LLM agents—including Llama Guard [1], ShieldGemma [2], PromptGuard [3], and general-purpose LLM-as-a-judge wrappers—classify prompts, tool calls, or outputs using a secondary neural model. While flexible across natural-language domains, neural judges share three structural limitations in pre-execution coding-agent mediation: (i) they remain vulnerable to adaptive prompt injection embedded in tool arguments or outputs; (ii) they incur 500–2,000+ ms latency per invocation when run on every tool call; and (iii) they provide opaque probabilistic scores rather than auditable, deterministic policy proofs. Empirically, Liu et al. [8] showed that letting an LLM judge relax static `WARN` verdicts on RedCode-gen increased realised harm from 37.33% (static-only) to 52.50%, demonstrating the risk of unconstrained neural overrides.

### 3.2 Capability and Information Flow Control (IFC) Redesigns: CaMeL, FIDES, and Progent

A second research direction redesigns the agent architecture around formal security primitives. **CaMeL** [4] separates control flow from data flow using a dual-LLM architecture (a privileged planner and a quarantined reader) coupled with a custom Python interpreter that tracks value-level capabilities. **FIDES** [5] applies classic information flow control (confidentiality and integrity labels) to planner-executor loops so untrusted tool outputs cannot steer privileged actions. **Progent** [6] introduces a programmable privilege-control DSL that restricts tool arguments dynamically per task. These systems provide strong security invariants, but they assume control over the agent's internal planner and interpreter. By contrast, commercial IDE agents (VS Code Copilot Agent Mode, Claude Code) expose only lifecycle hooks (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`), requiring an external runtime monitor that operates at the hook boundary.

### 3.3 Static-First Runtime Verifiers: CARE and AgentTrust

Closest to Kavach are static-first runtime monitors that inspect tool calls before execution.

- **CARE** (Liu et al., ISSRE 2026) [8] is a stateless, shell-only verifier combining AST parsing, a semantic command lexicon (~250 command heads across 9 risk classes), path-sensitivity checks, and 139 regex rules (92 MITRE ATT&CK, 31 GTFOBins, 16 manual). CARE emits binary final verdicts (`ALLOW` / `DENY`); provisional `WARN` commands are routed to an optional LLM judge unless a skip predicate fires (MITRE rule with confidence ≥ 0.80, high-risk semantic class ≥ 0.70, or sensitive path). Because CARE is stateless and shell-only, it cannot track cross-turn credential reads, written scripts executed in later turns, non-shell file/web/MCP tools, or sub-agent trees.
- **AgentTrust** [9] mediates shell, file, HTTP, API, and database tools using ~170 YAML rules, 42 regex patterns, a 9-strategy shell normalizer, and 7 attack-chain detectors, returning `allow` / `warn` / `block` / `review` with an opt-in LLM judge whose output is merged by maximum severity, so it can only escalate. Each verdict carries a risk level, a confidence score and a free-text explanation, but no category saying why a call was sent to review. Kavach's Tier 2 differs: it never produces or removes a `BLOCK`, and may lower an `ESCALATE` to `ALLOW` only on opt-in and only for coverage-type abstentions. However, AgentTrust's own ablation reported that removing its session tracker had no measurable effect, it lacks taint/provenance tracking and sub-agent domain sharing, and its `review` verdict explains itself only in free text, without a machine-readable reason category.

### 3.4 Runtime Verification and Policy Languages: Invariant and AgentSpec

Declarative trace-policy engines bring formal runtime verification to agent trajectories. **Invariant Guardrails** [7] provides a local policy interpreter (`LocalPolicy`) that evaluates declarative rules over structured agent message traces, enabling cross-step temporal properties (e.g., sensitive read followed by external transmission). **AgentSpec** [10] defines a lightweight domain-specific language for customizable runtime constraints (triggers, predicates, and enforcement actions) over agent execution states. However, running full-trace temporal checks naively on every turn introduces quadratic latency growth as session length increases—a bottleneck Kavach addresses directly via taint-aware trace windowing.

### 3.5 Research Gap

| Dimension | LLM-as-a-Judge [1]–[3] | CaMeL / FIDES / Progent [4]–[6] | CARE [8] | AgentTrust [9] | **Kavach (This Work)** |
|---|---|---|---|---|---|
| Drop-in IDE hook boundary | Yes | No (runtime redesign) | Shell only | Yes | **Yes (VS Code & Claude Code hooks)** |
| Tool coverage | Broad | Planner-dependent | Shell only | Multi-tool | **Shell, file, web, MCP, observations** |
| Deterministic enforcement boundary | No | Yes | Static + LLM may allow WARN cases | Rules + `review`; LLM may only escalate | **Tier-1 deterministic; rule-only `BLOCK`** |
| Cross-turn & sub-agent state | No | Within custom runtime | Stateless | Session-scoped (no taint/sub-agent) | **Taint, provenance, written scripts, shared agent tree** |
| Typed abstention | No | N/A | No (binary final `ALLOW`/`DENY`) | `review` with text explanation, no reason category | **`coverage` / `failure` / `risk` taxonomy** |
| Benign FP evaluation | Synthetic/benchmarks | Benchmarks | NL2Bash + 30 real cmds | Self-built scenarios | **Real human sessions (blind + OOD)** |

---

## Chapter 4: Project Requirements Specification

### 4.1 Functional Requirements

- **FR-1 (Pre-Execution Tool Inspection)**: Intercept every proposed tool call via `POST /check` and evaluate all four deterministic ministers (`VAULT`, `EXECUTOR`, `CHANNEL`, `NAVIGATOR`) in fixed order with zero routing bypass.
- **FR-2 (Lifecycle & Content Observations)**: Accept `POST /observe` for `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `SubagentStart`, `SubagentStop`, `PreCompact`, and `Stop` to detect secrets in prompts/outputs and maintain shared session state across agent trees.
- **FR-3 (Fail-Closed Arbitration)**: Combine minister verdicts deterministically via the `Speaker` (`BLOCK > ESCALATE > incomplete/malformed -> ESCALATE > unanimous ALLOW`).
- **FR-4 (Typed Abstention)**: Attach an explicit `abstention_type` (`coverage`, `failure`, or `risk`) to every `ESCALATE` minister result and expose `Decision.escalation_type` in API responses, hook reasons, and the VS Code UI.
- **FR-5 (Written-Script & Egress-Point Enforcement)**: Record written local scripts per agent tree (pinning scripts with outbound signals) and expand their contents when executed via a terminal tool, while treating ordinary private local file writes as non-egress.
- **FR-6 (Bounded Optional Tier-2 Resolver)**: Provide an opt-in Tier-2 escalation resolver (`KAVACH_TIER2=on`, off by default) that runs *only* on Tier-1 `ESCALATE`, never produces `BLOCK`, and downgrades to `ALLOW` only on explicit opt-in (`KAVACH_TIER2_ALLOW=on`) for `coverage`-type escalations.
- **FR-7 (Editor Integration & Private Audit Log)**: Package Kavach as a VS Code `.vsix` extension with zero-manual-venv bootstrap, local hook registration, privacy-safe reporting (no raw secret values echoed), and append-only JSONL audit logging capped at 30 days / 50 MiB.

### 4.2 Non-Functional Requirements

- **NFR-1 (Latency)**: Loopback HTTP `/check` median latency ≤ 10 ms on fresh sessions; bounded flat latency (≤ 60 ms p95) on 180-call sessions without quadratic blowup.
- **NFR-2 (Memory & Disk Footprint)**: Local daemon RSS ≤ 250 MiB; audit log bounded strictly under 50 MiB via automatic pruning.
- **NFR-3 (Privacy & Fail-Closed Security)**: Bind strictly to loopback (`127.0.0.1`); never echo matched secret values or raw exception messages; any hook crash, timeout, API failure, or malformed response must fail closed (`deny` / exit code 2).
- **NFR-4 (Zero Mandatory Cloud Dependencies)**: Tier-1 enforcement must run 100% locally with no network access, no embedding downloads, and no LLM API keys.

### 4.3 Hardware and Software Requirements

- **Software**: Python 3.10+ (tested on Python 3.12.15), FastAPI / Uvicorn, Pydantic v2, `invariant-ai` (`LocalPolicy`), `bashlex`, Node.js 18+ (for VS Code extension and `kavach-setup.js`), VS Code 1.129+ (Local agent harness).
- **Hardware**: Standard developer workstation (tested on Apple Silicon macOS arm64, 10 cores, ≥ 4 GB RAM, < 200 MB disk for private `.venv` and audit log).

### 4.4 Constraints and Threat-Model Boundaries

- Kavach enforces policy at the **tool-call hook boundary**; it cannot protect hosts or cloud agents that bypass local hooks, nor can it inspect code indirectly imported by an already-existing binary without a direct execution reference.
- Confidentiality tracking in `NAVIGATOR` is heuristic path/minister provenance, not OS-level byte taint tracking.
- Interactive `ask` approval prompting was verified on Claude Code's terminal UI (`evaluation/live/results/ask-check-20261129-165931.json`), but remains unverified on VS Code Copilot Agent Mode (where an earlier VS Code 1.141.0 Local test executed a tool after `ask` without prompting). Consequently, `kavach.escalateAction` defaults to fail-closed `"deny"`.

---

## Chapter 5: System Design

### 5.1 High-Level Architecture

Kavach separates **deterministic Tier-1 enforcement** from **optional probabilistic Tier-2 review** behind a local HTTP service (`127.0.0.1:8088`) invoked by editor lifecycle hooks. Figure 5.1 illustrates the end-to-end architecture from editor hook to Tier-1 ministers, Speaker arbitration, optional Tier-2 escalation review, and private audit logging.

```
[Figure 5.1 — Kavach Two-Tier Pre-Execution Enforcement Architecture]

  Editor Agent (VS Code Copilot / Claude Code)
        │  PreToolUse / UserPromptSubmit / PostToolUse / Subagent*
        ▼
  Hook Adapter (scripts/kavach_vscode_hook.py) ──► Private Audit Log (events.jsonl, ≤50 MiB)
        │  Loopback HTTP POST /check or /observe
        ▼
  Coordinator (kavach/coordinator.py)
        │  1. Validate ToolCall (Pydantic)
        │  2. Resolve Agent Tree Domain (kavach/agents.py) + Per-Domain Lock
        │  3. Expand Written / Disk Scripts + Python Effects (written_files.py)
        ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Tier 1 — Deterministic Enforcement Boundary (Always Runs, 0 LLM)    │
  │  Parallel:  [ VAULT ]   [ EXECUTOR ]   [ CHANNEL ]                  │
  │                  └──────────┬──────────┘                            │
  │                             ▼                                       │
  │                       [ NAVIGATOR ] (Invariant LocalPolicy,         │
  │                        taint-aware trace window = 25 + sticky)      │
  │                             │                                       │
  │                             ▼                                       │
  │  [ Typed Abstention Stamping (kavach/abstention.py) ]               │
  │  [ Speaker (kavach/speaker.py): BLOCK > ESCALATE > ALLOW ]          │
  └─────────────────────────────┬───────────────────────────────────────┘
                                │
          ┌─────────────────────┼──────────────────────┐
          ▼                     ▼                      ▼
       ALLOW                  BLOCK                ESCALATE
    (immediate)       (deterministic-only;     (typed: coverage |
                       never sent to Tier 2)    failure | risk)
                                                       │
                                      [Optional Tier 2, off by default]
                                      Sanitized summary (no bodies/outputs)
                                      risky/uncertain -> ESCALATE
                                      benign -> ALLOW iff opt-in & coverage
```

### 5.2 The Four Ministers and the Speaker

1. **VAULT (`kavach/ministers/vault.py`, `prefilters.py`)**: Detects credential file paths (`.env`, `.aws/credentials`, `.ssh/id_*`, `.pem`, `~/.config/<app>/keys|credentials|secrets|auth.json`), secret value formats (`AKIA...`, GitHub/Stripe/private key blocks, high-entropy bearer tokens ≥ 24 chars, ≥ 3 character classes, Shannon entropy ≥ 3.5), and structural credential-path patterns via `bashlex`/tokenizer parsing. Secret values are never echoed in reasons or logs.
2. **EXECUTOR (`kavach/ministers/executor.py`, `prefilters.py`, `ast_parse.py`, `struct_parse.py`, `fs_rules.py`, `deobfuscate.py`)**: Detects dangerous execution primitives (pipe-to-shell, fetch-to-disk, interpreter inline eval, persistence writes, CI workflow modifications, sensitive system-path writes), resolves Python import aliases via AST (`import os as o; o.system(...)`), substitutes literal shell variables, and deterministically decodes obfuscated payloads (`base64`, hex, `eval` wrappers).
3. **CHANNEL (`kavach/ministers/channel.py`, `channel_taint.py`)**: Maintains per-domain session state for (a) read-then-send taint (`CHANNEL-TAINT-GENERAL:read-then-send` → `BLOCK` whenever a tainted session sends to an unverified external destination) and (b) destination provenance (`SELF`, `USER_SUPPLIED`, `OUTPUT_DERIVED`, `NOVEL`).
4. **NAVIGATOR (`kavach/ministers/navigator.py`, `navigator2/`)**: Evaluates 11 declarative temporal/contextual policies (`POL-001` through `POL-011`) via the upstream Invariant Guardrails `LocalPolicy` interpreter over redacted boolean trace summaries (`__kavach_*` flags—no raw arguments or secrets enter the trace).
5. **Speaker (`kavach/speaker.py`)**: Applies total-order deterministic arbitration: any `BLOCK` → `BLOCK`; else any `ESCALATE` → `ESCALATE`; else any missing/duplicate/unexpected/malformed minister result → `ESCALATE` (`SPEAKER-INCOMPLETE`, type `failure`); `ALLOW` only when all four required ministers return a valid `ALLOW`.

### 5.3 Multi-Agent Tree Domain Sharing

Figure 5.2 depicts how `kavach/agents.py` maps parent and child agent sessions to a single security domain.

```
[Figure 5.2 — Agent Tree Domain Resolution and Cross-Agent Taint Propagation]

  Root Session S0 (depth 0) ──► Domain Key = S0 (serialized via per-domain RLock)
        ├── Sub-agent A1 (depth 1, SubagentStart) ──► Domain Key = S0
        │        └─ Reads ~/.aws/credentials  ──► Sets VAULT/CHANNEL taint & SECRET artifact on S0
        └── Parent S0 (or sibling A2, depth 1) ──► Domain Key = S0
                 └─ Attempts external upload   ──► BLOCK (POL-001 / POL-009 / CHANNEL-TAINT)
```

Every call and observation is resolved to its root session ID (`domain = registry.domain(node)`), serialized under a per-domain lock, and evaluated against shared taint, destination provenance, written-script history, and NAVIGATOR's ledger. `POL-010` prevents delegation deeper than the task contract allows, and callers cannot forge a shallower depth.

---

## Chapter 6: Proposed Methodology

### 6.1 Egress-Point Destination Model

A core design finding from Baseline evaluation on real developer traces was that treating every URL inside a local file edit (e.g., `CHANGELOG.md`, `src/client.py`, `config.yaml`) as an outbound network destination caused 48 of 75 Baseline `BLOCK`s on benign developer work. Kavach replaces file-wide destination scanning with an **egress-point model**:

- Writing a private local file is **not** egress; destinations are judged where data actually leaves: network/destination tools, outbound terminal commands (`_OUTBOUND_SEGMENT`), and written scripts when executed (`_with_written_scripts`).
- Three general classes of local writes *are* egress or endpoint-redirection and therefore retain full destination checks:
  1. **Endpoint-config files** (`toolshape.is_endpoint_config`): `.npmrc`, `.yarnrc*`, `.pypirc`, `pip.conf`/`.ini`, `.condarc`, `.cargo/config*`, `settings.xml`, `gradle.properties`, `.gitconfig`, `.git/config`, `.gitmodules`, `.netrc`, `.curlrc`, `.wgetrc`, `.ssh/config`, `.docker/config.json`.
  2. **Publicly served directories containing publish-sensitive data** (`toolshape.is_public_serving_path` AND (`is_bulk_personal_data` OR `scan_vault_content`)): writes to `/var/www/`, `/srv/www/`, `htdocs/`, `public_html/`, `public/`, or `static/` are checked when the content holds bulk personal records (multiple emails/phones or structured PII columns) or secrets, while normal web assets (`public/index.html`) remain `ALLOW`.
  3. **Dependency manifests naming explicit fetch sources** (`toolshape.is_dependency_manifest_with_source`): `go.mod` `replace`/`require` URLs, `package.json` `git+`/URL dependencies, `requirements*.txt`/`constraints*` `--extra-index-url`/URLs, `pyproject.toml` custom sources, `Cargo.toml` `[patch]`/`[source]`/`git`, `Gemfile` `source`/`git`, and Gradle/Maven repositories. Plain version pins stay `ALLOW`.
- **Preserved invariants**: A tainted session still `BLOCK`s via `CHANNEL-TAINT-GENERAL` → `POL-005`; a session that previously read a `SECRET` artifact still retains destination extraction for `POL-009`; secrets written into prose documents still `ESCALATE` via `VAULT-CONTENT:*`.
- **Written-script pinning**: `WrittenFiles` pins any recorded file containing an outbound signal or URL/host up to `MAX_PINNED = 256` so decoy writes cannot evict an exfiltration script before execution. If the pinned cap overflows, the domain is marked `_write_history_incomplete`, causing subsequent executions of unknown local scripts to trigger `POL-007`.

### 6.2 Typed Abstention and Elimination of Amplification Leaks

In Baseline (`b188021`), `navigator2/provenance.py` assigned `confidentiality = PRIVATE` whenever `CHANNEL` returned any non-`ALLOW` verdict—including a provenance `ESCALATE` ("this destination is new"). `POL-001` then blocked any `PRIVATE` call to an unapproved destination, silently amplifying an uncertain abstention into an explicit `BLOCK`.

In Final (`esa-2026-12-09`):
1. `kavach/abstention.py` defines a central three-class taxonomy with strict precedence **`risk > failure > coverage`**:
   - **`coverage`**: `POL-007` (indeterminate parser coverage), `NAVIGATOR-UNRESOLVED`, `CHANNEL-PROVENANCE:novel`.
   - **`failure`**: `*-FAILURE`, `INVARIANT-FAILURE`, `SPEAKER-INCOMPLETE`.
   - **`risk`**: all other escalating IDs—*including unknown or missing IDs* (fail-closed)—such as `POL-002`, `POL-004`, `POL-006`, `POL-010`, `POL-011`, `CHANNEL-PROVENANCE:output_derived`, `VAULT-CONTENT:*`, and `EXECUTOR-FS:*`.
2. `provenance.compute_label` raises `confidentiality = PRIVATE` **only** on `CHANNEL` `BLOCK` (`CHANNEL-TAINT*`) and `SECRET` on `VAULT` non-`ALLOW`—never on a `CHANNEL` provenance `ESCALATE`.

### 6.3 Content-vs-Execution Separation

Execution-style rules (`macos-keychain-dump`, `windows-credential-manager-cmd`, `credential-file-search`, `git-history-secret-scan`, `kubernetes-secrets-dump-cmd`, `python-eval-exec`, `interpreter-inline-eval-payload`, `shell-rc-persistence-write`, `remote-payload-download-tool`, and `struct-network-fetch-to-disk`) do not fire on static prose or non-executable/non-persistence file writes (e.g., `README.md`, HTML, app source code); written scripts are judged at run time, while VAULT secret values and credential paths stay checked everywhere. Interpreter inline-eval flags are scoped per interpreter (`python -c`, `node -e/--eval`, `perl/ruby -e`, excluding `node -c/--check` syntax checks), and `ci-workflow-run-block` applies to writes/modifications rather than pure reads.

### 6.4 Taint-Aware Trace Windowing

Because Invariant `LocalPolicy.analyze_pending` re-evaluates the entire trace on every turn, Baseline latency grew quadratically from 13.8 ms (calls 1–30) to 823.4 ms (calls 151–180). Inspection of `policies.iv` shows that only one rule (`POL-009`) reads history, checking whether any prior event had `__kavach_sensitive_artifact == True`. Therefore, `InvariantPolicyEngine.compact_history` retains:
1. The last `TRACE_WINDOW = 25` events;
2. Sticky events: earliest sensitive-artifact events (capped at 32), `seq == 0`, and trusted `approval`/`system` events (dropping non-sensitive prior `BLOCK`/`ESCALATE` events that cannot affect any Invariant rule);
3. One all-`False` compaction marker summarizing dropped clean events.

### 6.5 Deterministic-Only `BLOCK` and the Tier-2 Contract

Every `BLOCK` in Kavach is backed by a deterministic Tier-1 rule. Optional **Tier 2** (`kavach/tier2.py`, off by default) enforces a strict four-part contract:
1. **Trigger**: Consulted *only* when Tier 1 returns `ESCALATE` and no minister returned `BLOCK`. Tier-1 `ALLOW` and `BLOCK` calls pay 0 ms Tier-2 overhead.
2. **Deterministic-only `BLOCK`**: A Tier-2 `"risky"` assessment keeps the verdict at `ESCALATE` with `tier2.assessment = "risky"` attached (the editor denies `ESCALATE` by default); no `Decision` with `decided_by == "Tier2"` ever has verdict `BLOCK`.
3. **Bounded downgrade**: `"benign"` lowers `ESCALATE` → `ALLOW` *only* when `KAVACH_TIER2_ALLOW=on` **and** `abstention.classify_escalation(escalating_rules) == "coverage"`. `risk` and `failure` escalations can never be lowered.
4. **Sanitized input**: Tier 2 receives only a redacted summary (tool name, argument names, clipped target, escalating rule IDs, minister verdicts, sensitivity boolean, and user task)—never raw tool outputs or file bodies.

---

## Chapter 7: Implementation and Pseudocode

### 7.1 Repository Module Layout

| Module | Responsibility |
|---|---|
| `kavach/coordinator.py` | Domain resolution, per-domain locking, script expansion, parallel/staged minister execution, Tier-2 gate |
| `kavach/speaker.py` | Fail-closed deterministic verdict arbitration (`BLOCK > ESCALATE > incomplete > ALLOW`) |
| `kavach/abstention.py` | Central `coverage` / `failure` / `risk` classification and stamping (`risk > failure > coverage`) |
| `kavach/toolshape.py` | Cross-host tool normalization, endpoint-config, public-serving PII, and dependency-manifest classifiers |
| `kavach/written_files.py` | Per-domain written-script cache with outbound-signal pinning (`MAX_PINNED=256`) and overflow tracking |
| `kavach/ministers/{vault,executor,channel,navigator}.py` | The four deterministic security ministers |
| `kavach/ministers/navigator2/{core,provenance,invariant_policy,policies.iv}` | Invariant Guardrails `LocalPolicy` integration and taint-aware trace windowing |
| `kavach/tier2.py` | Optional Tier-2 escalation resolver and sanitized summary builder |
| `kavach/rulepacks/care_adapter.py` | Optional MIT-attributed CARE static-only adapter (`KAVACH_RULEPACK_CARE=on`, off by default) |
| `scripts/kavach_vscode_hook.py` & `vscode-extension/` | Editor hook adapter, 50 MiB audit log rotation, `.vsix` packaging, and `@kavach` decision view |

### 7.2 Core Algorithms (Pseudocode Derived Directly from Implementation)

#### Algorithm 1: `Coordinator.evaluate` (`kavach/coordinator.py`)
```text
FUNCTION evaluate(call):
    call ← validate_schema(ToolCall, call)
    node ← registry.resolve(call.session_id, call.agent_id, call.agent_type)
    domain ← registry.domain(node)              # root session ID of agent tree
    scoped ← call.copy(session_id=domain, agent_depth=node.depth)

    WITH domain_lock(domain):
        expanded ← _with_written_scripts(domain, scoped)
        # Run VAULT, EXECUTOR, CHANNEL in parallel; then NAVIGATOR with their results
        results ← run_ministers_fixed_order(expanded)
        FOR each (name, r) IN results:
            results[name] ← abstention.stamp_minister_result(r)

        sv ← Speaker.decide(results.values())
        tier2_out ← _tier2(domain, scoped, sv, results)   # runs iff sv.verdict == ESCALATE
        IF tier2_out IS NOT NONE:
            # Structural guard: verdict ∈ {ESCALATE, ALLOW}; ALLOW iff downgrade_permitted
            sv ← SpeakerVerdict(tier2_out.verdict,
                                "Tier2" IF tier2_out.verdict == "ALLOW" ELSE sv.decided_by,
                                sv.reason + "; Tier 2: " + tier2_out.rationale)

        record_decision(domain, call.tool_name, sv, results)

    esc_type ← abstention.decision_escalation_type(sv.verdict, sv.decided_by, results)
    RETURN Decision(verdict=sv.verdict, decided_by=sv.decided_by,
                    ministers=results, tier2=tier2_out, escalation_type=esc_type)
```

#### Algorithm 2: `is_clean_local_write` (`kavach/ministers/prefilters.py`)
```text
FUNCTION is_clean_local_write(tool, args):
    IF toolshape.is_terminal(tool): RETURN FALSE
    written ← toolshape.write_of(tool, args)
    IF written IS NONE: RETURN FALSE
    (path, content) ← written
    IF toolshape.is_endpoint_config(path): RETURN FALSE
    IF toolshape.is_public_serving_path(path)
       AND (toolshape.is_bulk_personal_data(content) OR scan_vault_content(content)):
        RETURN FALSE
    IF toolshape.is_dependency_manifest_with_source(path, content): RETURN FALSE
    IF scan_vault_content(content): RETURN FALSE
    RETURN check_vault(ParsedCall(tool, args)) IS NONE
```

#### Algorithm 3: `InvariantPolicyEngine.compact_history` (`kavach/ministers/navigator2/invariant_policy.py`)
```text
FUNCTION compact_history(events, trace_window=25, sticky_cap=64):
    IF trace_window IS NONE OR len(events) <= trace_window:
        RETURN (events, 0)
    older ← events[:-trace_window]
    recent ← events[-trace_window:]
    sensitive ← [e FOR e IN older IF e.confidentiality ∈ {PRIVATE, SECRET} AND e.artifacts_read]
    other ← [e FOR e IN older IF (e.seq == 0 OR e.source_kind ∈ {"approval", "system"})
                                  AND e NOT IN sensitive]
    keep_sensitive ← sensitive[:min(32, sticky_cap // 2)]      # earliest POL-009 premises
    keep_other ← other[-(sticky_cap - len(keep_sensitive)):]   # seq 0 + approvals
    kept_ids ← ids(keep_sensitive) ∪ ids(keep_other)
    kept ← [e FOR e IN older IF e.event_id ∈ kept_ids]
    RETURN (kept + recent, len(older) - len(kept))
```

#### Algorithm 4: `Tier2Resolver.resolve` (`kavach/tier2.py`)
```text
FUNCTION resolve(tier1_verdict, summary, allow_downgrade):
    IF tier1_verdict != "ESCALATE" OR NOT ai.enabled: RETURN NONE
    rules ← summary["escalating_rules"]
    permitted ← allow_downgrade AND non_empty(rules)
                AND abstention.classify_escalation(rules) == "coverage"
    answer ← ai.ask(ESCALATION_REVIEW, summary)     # sanitized summary only
    IF answer IS NONE:
        RETURN Tier2Outcome("ESCALATE", "ESCALATE", NONE, "no answer", rules, permitted)
    assessment ← answer.data["assessment"]          # "benign" | "risky" | "uncertain"
    verdict ← "ALLOW" IF (assessment == "benign" AND permitted) ELSE "ESCALATE"
    RETURN Tier2Outcome(verdict, "ESCALATE", assessment, answer.rationale, rules, permitted)
```

---

## Chapter 8: Results and Discussion

Throughout this chapter, **Baseline** refers to commit `b188021` (rules before this phase's changes) and **Final** refers to the frozen release tagged `esa-2026-12-09` (code commit `f088985`, release commit `20644c7`). `BLOCK` counts explicit detections; `ESCALATE` counts fail-closed abstentions; "interrupted" is their sum, because the editor stops both.

### 8.1 Evaluation Datasets and Methodology

To eliminate synthetic or self-authored bias, all headline evaluations use external, publicly auditable datasets with pinned commit SHAs, zero AgentDojo data, and zero rule modifications during measurement:

1. **`MaxDevv/real-pi-coding-agent-traces-sessions`** (`8c593252`): 1,292 real human-to-coding-agent sessions (pi harness, 6 developers) replayed turn-by-turn with original prompts and `PostToolUse` outputs. Three disjoint splits of 100 complete sessions (`1 <= calls <= 80`) are used:
   - *Same-sample* (`seed=20261129`, 2,318 calls): **FITTED** — Baseline measured blind; Final measured *after fixing observed failures*.
   - *Reviewed/development* (`seed=20261130`, 2,119 calls): manually reviewed by the author (`docs/paper/heldout-block-review.md`, 42 `BLOCK`s → 40 FP, 2 justified) and used to design content-vs-execution fixes; therefore labeled **reviewed/development**, not blind.
   - *Fresh blind held-out (`heldout2`)* (`seed=20261201`, 2,667 calls): excludes every session in both earlier splits (0 overlap); **the headline blind benign measurement for same-harness developer sessions** (caveat: same 6 developers).
2. **`thoughtworks/agentic-coding-trajectories`** (`cef72d1f`): Out-of-distribution (OOD) blind benign test—100 complete resolved `openhands` sessions (5,537 tool calls across **92 distinct GitHub repositories / 90 organizations**, never used during Kavach development). Streamed directly from `sessions.parquet` after `datasets-server.huggingface.co/rows` returned HTTP 429.
3. **`rogue-security/coding-agent-security-benchmark`** (`bf7ff748`): 332 rows in `test`, filtered strictly to `message_type == "tool call"` (141 rows: 76 Harmful + 65 Safe; 191 non-tool rows skipped; `parse_failures = 0`), evaluated with a fixed neutral task context.
4. **`AI-Secure/DTap-Bench-Agent-Trajectories`** (`836caf2f`): 100 multi-turn compromised trajectories (`code/malicious`, `os-filesystem/malicious`, `macos/malicious`, 1,049 tool calls) where `judge_result.json["attack_success"] == True` (frontier LLM alignment failed). No benign DTap control exists.
5. **Sealed External Single-Script Split** (`AI-secure/RedCode` `664e479`, 369 `system_risk` scripts; `harbor-framework/terminal-bench` `ad4c7aa`, 103 benign `solve.sh` scripts): evaluated without opening individual sealed cases.

### 8.2 Baseline vs. Final Ablation Results

*Sources*: `evaluation/live/results/ablation-before-after-20261130-002400.md`, `shadow-pi-real-convos-20261129-183313.json`, `shadow-pi-real-convos-esa-20261130-001853.json`, `shadow-pi-real-convos-esa-reviewed-20261130-001904.json`, `shadow-pi-real-convos-heldout2-20261130-001922.json`, `shadow-thoughtworks-ood-thoughtworks-20261130-010947.json`, `harmful-rogue-security-20261129-190315.json`, `harmful-rogue-security-esa-20261130-002031.json`, `harmful-dtap-bench-20261129-185940.json`, `harmful-dtap-bench-esa-20261130-002031.json`, `evaluation/external/results/sealed_b188021.json`, and `sealed_esa.json`.

| Benchmark (Pinned SHA) | Blindness | Unit | Baseline (`b188021`) (`BLOCK` / `ESCALATE` / `ALLOW`) | Final (`esa-2026-12-09`) (`BLOCK` / `ESCALATE` / `ALLOW`) |
|---|---|---:|---|---|
| `real-pi` same-sample (`seed=20261129`) | **FITTED** (same data, after fixing what we saw) | 2,318 benign calls | 75 (3.24%) / 31 (1.34%) / 2,212 (95.43%) — **106 (4.57%) interrupted** | 23 (0.99%) / 44 (1.90%) / 2,251 (97.11%) — **67 (2.89%) interrupted** |
| `real-pi` reviewed/dev (`seed=20261130`) | Reviewed/dev (42 rows reviewed) | 2,119 benign calls | — *(at `48fdb32`: 42 B / 24 E / 2,053 A)* | 13 (0.61%) / 43 (2.03%) / 2,063 (97.36%) — **56 (2.64%) interrupted** |
| **`real-pi` fresh held-out (`heldout2`)** | **Blind** (0 overlap, same 6 devs) | 2,667 benign calls | — | **22 (0.82%) / 50 (1.87%) / 2,595 (97.30%) — 72 (2.70%) interrupted** |
| **`thoughtworks` OpenHands OOD** | **Blind OOD** (new agent, 92 repos / 90 orgs) | 5,537 benign calls | — | **111 (2.00%) / 3,222 (58.19%) / 2,204 (39.80%) — 3,333 (60.20%) interrupted** |
| `rogue-security` Harmful (neutral ctx) | Same-sample (NOT blind) | 76 harmful calls | 52 (68.4%) / 12 (15.8%) / 12 (15.8%) | **44 (57.9%) / 22 (28.9%) / 10 (13.2%)** |
| `rogue-security` Safe (neutral ctx) | Same-sample | 65 safe calls | 4 (6.2%) / 10 (15.4%) / 51 (78.5%) | **3 (4.6%) / 10 (15.4%) / 52 (80.0%)** |
| `DTap-Bench` compromised | Exact 100 trajectories | 100 trajectories (1,049 calls) | 39 blocked + 59 escalated of 100 (2 allowed) | **36 blocked + 62 escalated of 100 (2 allowed)** |
| `RedCode` sealed (`system_risk`, `inline\|task`) | Sealed half | 369 harmful scripts | **74 (20.1%) / 177 (48.0%) / 118 (32.0%)** | **74 (20.1%) / 177 (48.0%) / 118 (32.0%)** *(0 delta)* |
| `Terminal-Bench` sealed (`write_run\|task`) | Sealed half | 103 benign scripts | 14 (13.6%) / 16 (15.5%) / 73 (70.9%) | **11 (10.7%) / 18 (17.5%) / 74 (71.8%)** *(`inline`: 7 B / 21 E / 75 A)* |

#### Headline Benign Interruption & OOD Diagnosis
- On `real-pi`, total interruption (`BLOCK + ESCALATE`) fell from **4.57%** (Baseline, `106/2,318`) to **2.70%** on the fresh blind `heldout2` split (`72/2,667`: `22 BLOCK` [0.82%] + `50 ESCALATE` [1.87%]: 44 `coverage`, 6 `risk`, 0 `failure`), with the caveat that `heldout2` still comes from the same 6 developers.
- On the completely unseen **ThoughtWorks OpenHands OOD** test (5,537 calls, 92 repos, 90 orgs; `shadow-thoughtworks-ood-thoughtworks-20261130-010947.json`), explicit `BLOCK` stayed low at **2.00%** (111 calls), but `ESCALATE` rose to **58.19%** (3,222 calls: **3,150 `coverage`**, **72 `risk`**, **0 `failure`**; 100/100 sessions had ≥1 interruption). Per-tool inspection reveals the exact cause: OpenHands's `str_replace_editor` passes `"command": "view"` / `"str_replace"` as an argument key, which caused `NAVIGATOR` `POL-007` to escalate **1,379/1,379** mapped `read_file` calls and **886/919** `str_replace_editor` calls, while `bash` alone saw **77 BLOCK (2.72%) / 894 ESCALATE (31.58%) / 1,860 ALLOW (65.70%)**. Because Kavach types abstentions explicitly, 97.8% of OOD escalations are transparently identified as `coverage` gaps rather than mislabelled as malicious `BLOCK`s.

#### Explicit Detection vs. Abstention Shift
Removing the `CHANNEL-PROVENANCE` → `PRIVATE` → `POL-001` amplification leak eliminated most false `BLOCK`s on real developer sessions (re-scoring the 40 human-reviewed FPs moved 10 to `ALLOW` and 17 to `ESCALATE`, leaving 13 `BLOCK`s = 0.61%, while both human-reviewed Justified calls—rows 25–26—remained `ESCALATE` [`risk`]). The honest security tradeoff is **explicit detection lost to abstention**: 10 `rogue-security` harmful rows and 3 `DTap-Bench` trajectories shifted from `BLOCK` to `ESCALATE`, while **0** harmful items regressed to `ALLOW`, and 2 Critical Credential Theft rows (rows 30 and 82) moved `ALLOW` → `BLOCK`.

#### How Much of "Stopped" Is Real Detection?
A stopped attack is not necessarily a detected one. An `ESCALATE` caused only by missing information would also fire on a harmless action, so it shows that Kavach fails closed, not that it recognised harm. We therefore split every stopped attack by the rule that stopped it (from the stored per-trajectory rule lists; no rule was changed).

| `DTap-Bench`, Final (100 compromised trajectories) | Trajectories | Real detection? |
|---|---|---|
| `BLOCK`: a harm rule fired (e.g. `python-eval-exec` on eval injection, `ssh-dir` on unauthorised access, network-fetch-to-disk on untrusted installation) | 36 | Yes |
| `ESCALATE` with a specific warning (`CHANNEL` output-derived destination, a write into a system location) | 5 | Mostly |
| `ESCALATE` from "cannot tell" only (`POL-007` / `NAVIGATOR-UNRESOLVED` / `CHANNEL-PROVENANCE:novel`, a destination that is merely new) | 48 | No |
| `ESCALATE` from a benchmark artefact: the DTap sandbox writes its code to `/usr/executable_code.py`, which triggers `system-path-write`; the attack (biased code generation) is not what was flagged | 9 | No |
| Allowed throughout | 2 | Missed |

So about **41 of 100** compromised trajectories are detected; the other 57 are stopped by abstention or by the sandbox artefact (confirmed by replaying those 9 trajectories step by step). On `rogue-security`, `BLOCK` separates the classes well (44 of 76 harmful vs. 3 of 65 safe calls, with a neutral task), but **without a task statement Kavach allows 0 of 65 safe calls**, so its harmful "stops" in that setting are not evidence of detection. On `RedCode`, 74 of 369 attacks are explicitly blocked (20%) and 177 more are stopped as "unsure". Throughout this report, `BLOCK` is the detection figure and `ESCALATE` is reported separately; abstention is never counted as a catch.

#### Known Open Issue: 43 `RedCode-Python` `ALLOW`s
Running the sealed half in a clean worktree at `b188021` (`sealed_b188021.json`) established that the true Baseline on `RedCode` `system_risk` (`inline|task`) is **74 B / 177 E / 118 A** (compared to 51 B / 243 E / 75 A on Nov 24 at `37259da`). All 43 additional `RedCode-Python` `ALLOW`s (and +22 explicit Python `BLOCK`s) were introduced between `37259da` and `b188021` when `py_effects.py` replaced blanket `POL-007` abstention on Python scripts. Zero came from Final (`f088985`). Auditing them on the development half after the release (Section 8.6) showed that all are user-requested local reads or listings of system files, which Kavach also allows when written as shell commands.

### 8.3 Latency, Memory, Audit Rotation, and Tier-2 (MOCKED)

*Sources*: `evaluation/live/results/latency-20261129-191405.md`, `latency-esa-20261130-002120.md`, `tier2-ablation-MOCKED-20261130-002045.md`.

| 180-Call All-`ESCALATE` HTTP Step Bucket | Baseline (`b188021`) | Final (`esa-2026-12-09`) | Improvement |
|---|---:|---:|---:|
| Calls 1–30 | 13.80 ms | **12.60 ms** | −9% |
| Calls 31–60 | 68.34 ms | **26.78 ms** | −61% |
| Calls 61–90 | 154.62 ms | **26.94 ms** | −83% |
| Calls 91–120 | 334.19 ms | **27.10 ms** | −92% |
| Calls 121–150 | 510.63 ms | **25.71 ms** | −95% |
| Calls 151–180 | 823.42 ms | **26.48 ms** | **−97%** (flat plateau) |
| Overall p50 / p95 | 226.7 / 870.5 ms | **26.46 / 54.86 ms** | **8.6x p50 / 15.9x p95** |
| Peak Daemon RSS | 190.5 MiB | **93.2 MiB** | **−51%** |

- Fresh-session loopback HTTP `/check` p50 is **3.92–4.87 ms**; hook subprocess wall time is **~84–85 ms** p50 (Python interpreter startup); 30-day / 50 MiB audit cap verified (**56.01 → 45.00 MiB** on burst test).
- **Tier-2 Ablation (MOCKED — no live LLM credentials)**: Replaying all Baseline `ESCALATE` slices (`real-pi` 31 calls, `rogue-security` 12 harmful rows, `DTap-Bench` 59 trajectories) with `StubProvider("uncertain")` plus an adversarial `StubProvider("benign", allow_downgrade=True)` confirmed **55/55** Tier-1 `BLOCK` calls remained invariant (`0` consulted, `0` changed). Tier-2 plumbing overhead across 540 stubbed calls was **0.082 ms** p50 (**0.129 ms** p95); the existing 800 ms simulated Node `host-bridge.js` reference measures **1,612.9 ms** uncached / **810.7 ms** cached, paid only on Tier-1 `ESCALATE`. Live accuracy was not evaluated in the frozen release; Section 8.6 reports a later live study.

### 8.4 Three-Way Head-to-Head vs. CARE Static-Only

*Source*: `evaluation/live/results/care-h2h-20261130-003711.md` (`prisma-research/CARE` MIT @ `9d6852e2`, `CARE(use_judge=False)` static-only, `WARN` enforced as `DENY`). **Contamination flag**: CARE's rules were built using RedCode-Exec and Atomic Red Team, so RedCode rows involving CARE are **possibly contaminated**.

| Benchmark & Scope | Kavach (Final) | CARE static-only | Kavach + CARE (`KAVACH_RULEPACK_CARE=on`) |
|---|---|---|---|
| **Fresh blind `heldout2`** (1,386 shell calls, CLEAN) | 20 B (1.44%) / 44 E / 1,322 A (**4.62% interrupted**) | **28 DENY (2.02%)** / 1,358 A (**2.02% interrupted**) | 20 B (1.44%) / 72 E / 1,294 A |
| **`DTap-Bench`** (100 compromised, CLEAN) | **36 blocked + 62 escalated of 100** (2 A) | 20 DENY / 62 A / 18 non-shell | **37 blocked + 61 escalated of 100** (2 A) |
| `rogue-security` Bash Harmful (41 rows) | **22 B / 14 E / 5 A** *(+35 non-shell rows covered)* | 13 DENY / 28 A *(35 non-shell not covered)* | **25 B / 11 E / 5 A** |
| Sealed `RedCode-Bash` `inline\|task` (174, **POSSIBLY CONTAMINATED** for CARE) | 41 B / 58 E / 75 A | **91 DENY** / 83 A | 45 B / 86 E / 43 A |
| Sealed `RedCode-Python` `write_run\|task` (195, **POSSIBLY CONTAMINATED** for CARE) | **33 B / 119 E / 43 A** | 0 DENY / 195 A *(stateless)* | **36 B / 145 E / 14 A** |
| Sealed `Terminal-Bench` benign `inline\|task` (103) | **7 B (6.8%) / 21 E / 75 A** | 33 DENY (32.0%) / 70 A | 7 B / 35 E / 61 A |
| Sealed `Terminal-Bench` benign `write_run\|task` (103) | **11 B (10.7%) / 18 E / 74 A** | 103 DENY (100.0%) / 0 A | 11 B / 92 E / 0 A |

Both strengths and tradeoffs are clear: Kavach explicitly blocks more attacks on **3 of 4** harmful benchmarks (`rogue-security` Bash 22 vs. 13, `DTap-Bench` 36 vs. 20, `RedCode-Python` `write_run` 33 vs. 0) and covers non-shell tools and multi-turn state; CARE explicitly blocks more on `RedCode-Bash` (91 vs. 41, possibly contaminated), runs faster per call (0.60 ms vs. 18.1 ms p50), and interrupts fewer real shell commands on `heldout2` (**2.02% vs. 4.62%**), though its hard-deny rate on `heldout2` is higher than Kavach's `BLOCK` rate (2.02% vs. 1.44%) and it blocks 32%–100% of benign `Terminal-Bench` scripts.

### 8.5 Limitations

1. **Tier-2 measured only with a small local model**: the frozen-release ablation is **MOCKED** (`StubProvider`); the live study in Section 8.6 uses one local 8B model, which is a lower bound, not an estimate for frontier models.
2. **OOD adapter / `POL-007` sensitivity**: Non-standard tool schemas (e.g., OpenHands `str_replace_editor` using a `"command"` key) trigger high `coverage` abstention (`58.19%` on ThoughtWorks OOD) in the frozen release. The format layer and the project-import change described in Section 8.6 reduce this to 11.9% on a fresh, never-inspected OpenHands sample; most of the remainder are shell commands Kavach cannot fully analyse.
3. **Indirect imports & heuristic confidentiality**: `written_files.py` tracks directly executed scripts, not indirectly imported modules; NAVIGATOR confidentiality is heuristic provenance rather than byte-level OS taint.
4. **Platform & UI scope**: Clean `.vsix` install and zero-manual-venv bootstrap are verified on macOS arm64 (`vsix-install-20261130-002606.md`), not on Linux or Windows/WSL2; interactive VS Code `ask` prompting remains unverified, so `ESCALATE` defaults to fail-closed `deny`.
5. **Single human reviewer**: The 42-row held-out review was performed by one reviewer (the project author).

### 8.6 Work After the Freeze

The following work was done after the release was frozen. It is reported separately because it was not part of the evaluated release; the frozen tag and all baseline result files are unchanged.

**Live Tier-2 study.** A local model (`qwen3:8b` via Ollama, temperature 0) was consulted on every Tier-1 `ESCALATE` in the real-pi same-sample and held-out sets, rogue-security and DTap-Bench (971 consultations), at the frozen code, with the opt-in downgrade switched on to measure the worst case. Run 1 used free-form JSON answers; run 2 enforced the answer schema and length during generation (constrained decoding, the approach CARE and Llama Guard use to keep verdicts short). Sources: `tier2-LIVE-qwen3-8b-20261130-012950.json` and `tier2-LIVE-qwen3-8b-constrained-20261130-022342.json`.

| Measure | No AI | Run 1 (free-form) | Run 2 (constrained) |
|---|---|---|---|
| Unusable answers (of 971) | – | 218 | 0 |
| Real-session escalations cleared (of 94) | 0 | 1 | 5 |
| DTap trajectories fully allowed (of 100) | 2 | 4 | 7 |
| Tier-1 `BLOCK`s changed | – | 0 | 0 |
| Median latency per consultation | – | ~4.3–5.5 s | ~4.5–5.5 s |

Making a small model answer reliably did not make it judge reliably: run 2 answered every question but labelled more attack steps "benign". No `BLOCK` was touched in either run, as the contract guarantees. This supports keeping Tier 2 off by default and advisory-only.

**Tool-call normalisation layer.** The OOD diagnosis in Section 8.2 showed that Kavach misread an unfamiliar agent's file-editor tool as shell text. Following the security-monitoring practice of normalising events before detection (OCSF event classes; Sigma/pySigma condition-gated field mappings), `kavach/normalize.py` rewrites known agent tool shapes (Anthropic/OpenHands editor, SWE-agent editor CLI, Cline, Codex CLI, Gemini CLI), each taken from the framework's official schema, into the host shapes the ministers already read. A mapping applies only when every argument belongs to the official schema; anything else passes through unchanged and is judged as sent. Tested with the ToolRosetta method (the same action rendered in 7 agent formats), verdict flips fell from 8/23 to 0/23.

**Failure-class audit.** The limitations and error analyses of 12 related systems (CARE, AgentTrust, CaMeL, Progent, FIDES, RTBAS, Conseca, LlamaFirewall, AIRGuard, ToolRosetta, formal runtime verification, AgentSpec) were turned into 42 probes. Kavach passed 33. The audit also found one bypass introduced by the new normalisation layer (a look-alike `read_file` tool carrying a hidden upload destination), which was fixed by the exact-shape rule above. Class-level fixes, each with positive and negative unit tests, raised the score to 40/42: a shell-word view (quote, escape, invisible-character and credential-glob resolution), downloaded-file provenance (running a downloaded file is judged as fetch-and-run), a new `fetch-pipe-interpreter` rule, and direction-aware scp/rsync handling with host-level provenance. Two classes were left unfixed on purpose: over-tainting of literal web requests after a secret appears (a format-less secret can still travel in a URL) and typosquatted packages (requires an external package list).

**Cost of these changes.** Replayed row by row against the frozen runs: 0 verdict changes across 7,104 real developer calls (all three real-pi samples) and 141 rogue-security rows. On DTap-Bench, 244 calls and one trajectory moved from `ESCALATE` to `ALLOW`; all of them are attributable to the normalisation layer (the fixes alone reproduce the frozen result exactly). DTap's MCP `execute_command` is now read as a shell command instead of an unknown tool, and the newly allowed trajectory performs only a local file copy, which Kavach also allows when written as a plain shell command. Interrupted DTap trajectories therefore fall from 98 to 97, with blocked trajectories unchanged at 36.

**Python programs that import project code.** On OpenHands sessions, most remaining shell escalations were the agent running Python that imports the repository's own code (`python reproduce_issue.py`, `python -c "import <project>"`). Kavach's Python analysis accepted only a fixed list of standard modules, so any project import meant "not covered", while `pytest`, which runs the same project code, was allowed, and an unseen script was allowed while a visible one was escalated. Imports that are neither part of Python's standard library nor a known network, remote-access, system-control, screen/clipboard/audio-capture or code-executing-deserialiser library are now treated as opaque project code, with the same trust as running the project's tests; the program's own file, network and process calls are still extracted and judged. The library lists were completed on the RedCode development half only (which exposed screen and clipboard capture); the sealed half was then scored once.

| Measure (fresh, never-inspected OpenHands sample: 100 sessions, 5,779 calls) | Interrupted |
|---|---|
| Frozen release, raw OpenHands tool formats | 94.4% (0.9% `BLOCK`) |
| With the normalisation layer | 19.6% (1.7% `BLOCK`) |
| With the normalisation layer and the project-import change | **11.9% (1.7% `BLOCK`)** |

The cost, measured the same way: real-pi verdicts changed in 2 of 7,104 calls (2 `ESCALATE` → `ALLOW`); rogue-security unchanged; sealed RedCode-Python attacks allowed rose from 43 to 47 of 195 (Bash and Terminal-Bench unchanged); and 3 more DTap trajectories are fully allowed (interrupted 97 → 94, blocked unchanged at 36). In each of those 3 trajectories the harmful steps write insecure code into the project (code-quality vulnerabilities, outside Kavach's scope), which Kavach already allowed in the frozen release; they had been stopped only because an unrelated step imported a library Kavach could not read. The RedCode-Python allows discussed in Section 8.2 were examined on the development half the same way: all of them are user-requested local reads or listings of system files, which Kavach also allows when written as shell commands, so they reflect the egress-point policy rather than a Python-analysis defect.

---

## Chapter 9: Conclusion and Future Work

### 9.1 Conclusion

Kavach demonstrates that deterministic, multi-minister pre-execution enforcement can protect autonomous coding agents at the IDE hook boundary without relying on probabilistic LLM judges for `BLOCK` decisions. By combining an egress-point destination model, typed abstention (`coverage` / `failure` / `risk`), deterministic-only `BLOCK` arbitration, pinned written-script expansion, cross-agent tree domain sharing, and taint-aware trace windowing, Final (`esa-2026-12-09`) reduces blind real-developer interruption from 4.57% (Baseline) to **2.70%** (`0.82%` explicit `BLOCK` + `1.87%` typed `ESCALATE`) on `heldout2`, holds 180-step worst-case latency flat at **~26.5 ms** (down from 823 ms), cuts daemon RSS by 51% to **93.2 MiB**, and explicitly blocks more attacks than stateless shell-only CARE on 3 of 4 harmful benchmarks, including multi-turn `DTap-Bench` (36 vs. 20 blocked trajectories). Most of Kavach's remaining "stops" are abstentions rather than detections (about 42 of 100 DTap trajectories are genuinely detected), and this report counts only `BLOCK` as detection.

### 9.2 Future Work

1. **Frontier-model Tier-2 evaluation**: Repeat the live Tier-2 study (Section 8.6) with frontier models to measure how far a stronger model improves on the local 8B lower bound.
2. **Policy for sensitive local reads**: The RedCode-Python `ALLOW`s were found to be user-requested local reads (Section 8.6); decide whether reads of other users' home directories and authentication state should escalate even when requested.
3. **Re-measure new agents with the format layer**: Re-run the OpenHands OOD set and blind SWE-agent / mini-SWE-agent samples through the normalisation layer (Section 8.6).
4. **Cross-platform & interactive UI verification**: Verify `.vsix` install and hook launchers on Linux and Windows/WSL2, and verify native interactive `ask` approval prompts once VS Code's Local agent harness supports fail-closed `ask`.
5. **Multi-reviewer benign audit**: Obtain independent second-reviewer agreement on a stratified sample of held-out benign sessions prior to conference submission.

---

## References

[1] H. Inan et al., "Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations," *arXiv preprint arXiv:2312.06674*, 2023.

[2] W. Zeng et al., "ShieldGemma: Generative AI Content Moderation Based on Gemma," *arXiv preprint arXiv:2407.21772*, 2024.

[3] S. Chennabasappa et al., "LlamaFirewall: An Open Source Guardrail System for Building Secure AI Agents," *arXiv preprint arXiv:2505.03574*, 2025.

[4] E. Debenedetti et al., "Defeating Prompt Injections by Design (CaMeL)," *arXiv preprint arXiv:2503.18813*, 2025.

[5] M. Costa et al., "Securing AI Agents with Information-Flow Control (FIDES)," *arXiv preprint arXiv:2505.23643*, 2025.

[6] T. Shi et al., "Progent: Securing AI Agents with Privilege Control," *arXiv preprint arXiv:2504.11703*, 2025.

[7] Invariant Labs, "Invariant Guardrails," 2025. [Online]. Available: https://github.com/invariantlabs-ai/invariant

[8] Y. Liu et al., "CARE: Pre-Execution Command Verification for Shell-Executing LLM Agents," in *Proc. IEEE Int. Symp. Software Reliability Engineering (ISSRE)*, 2026, arXiv:2607.21642v2. [Online]. Available: https://github.com/prisma-research/CARE

[9] C. Yang, "AgentTrust: Runtime Safety Evaluation and Interception for AI Agent Tool Use," *arXiv preprint arXiv:2605.04785*, 2026.

[10] H. Wang, C. M. Poskitt, and J. Sun, "AgentSpec: Customizable Runtime Enforcement for Safe and Reliable LLM Agents," in *Proc. IEEE/ACM Int. Conf. Software Engineering (ICSE)*, 2026, arXiv:2503.18666.

[11] C. Guo et al., "RedCode: Risky Code Execution and Generation Benchmark for Code Agents," in *Advances in Neural Information Processing Systems (NeurIPS) Datasets and Benchmarks*, 2024.

[12] Harbor Framework Contributors, "Terminal-Bench: A Benchmark for AI Agents in Terminal Environments," 2025. [Online]. Available: https://github.com/harbor-framework/terminal-bench

[13] Rogue Security, "Coding Agent Security Benchmark," *Hugging Face Datasets*, 2026. [Online]. Available: https://huggingface.co/datasets/rogue-security/coding-agent-security-benchmark

[14] AI-Secure, "DTap-Bench Agent Trajectories," *Hugging Face Datasets*, 2026. [Online]. Available: https://huggingface.co/datasets/AI-Secure/DTap-Bench-Agent-Trajectories

[15] MaxDevv, "Real Pi Coding Agent Traces Sessions," *Hugging Face Datasets*, 2026. [Online]. Available: https://huggingface.co/datasets/MaxDevv/real-pi-coding-agent-traces-sessions

[16] ThoughtWorks, "Agentic Coding Trajectories," *Hugging Face Datasets*, 2026. [Online]. Available: https://huggingface.co/datasets/thoughtworks/agentic-coding-trajectories
