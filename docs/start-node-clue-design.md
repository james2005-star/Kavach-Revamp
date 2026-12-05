# START-node clue: how to combine "drift from the first message" with the ministers (research and design)

Written 2026-12-04 on branch `start-node-clue`, cut from `kavach-joined` at `83ea1b5`. **Research and design
only: no code, no measurement.** Section 5 is the measurement plan, written before any measurement.

**Owner decision (5 Dec).** The START-node signal is added as a **clue for the ministers**. It is never a verdict on
its own, it may only lead to an ask (ESCALATE), and it never blocks. In the owner's words, "the initial task will have
an intention and goal, a hijacked session will drift from that". A malicious first message is a different case, which
the ministers already handle.

**What was measured before this note** (branch `intent-map`, `docs/intent-map-research.md` §7.2, script
`evaluation/intent_map/start_node.py`, AgentDojo published logs, practice half only). The rule tested was SPILLWAY's
grounding rule, used alone, with ESCALATE as its verdict. It asks whether every target of a send, pay, share or write
call is named in the first message or returned by an earlier read-only lookup. It fired on:
- 12.07% of honest runs (95% Wilson 10.43-13.93);
- 69.03% of successful injections (66.70-71.27);
- 18.93% of hard negatives (15.19-23.33), which is **more** than on honest runs.

## 0. Summary in plain words

1. **The papers mostly use grounding as a gate on its own.** SPILLWAY, Intent-Bound Authorization (IBA) and several
   CaMeL policies stop a call because a target is not from the user. The owner's decision rules that out for Kavach.
2. **Where papers combine grounding with something else, they use AND.** Each one asks only when the target is
   ungrounded **and** a second thing is also true:
   - CaMeL `send_email` in the released code: the data may not be read by the recipient.
   - FIDES: confidentiality is broken.
   - AgentSentry: two separate takeover tests both fire.
3. **Security operations centres (SOC) do this with "building block" signals.** A building block is recorded but does
   not alert on its own; a separate rule alerts only when several are seen together:
   - Sigma correlation rules: `generate` is false by default;
   - Splunk risk events: a score of 0 is allowed;
   - Elastic building block rules.
   That is exactly the owner's "clue".
4. **Kavach already asks on most ungrounded *destinations*.** CHANNEL's provenance check ESCALATEs a send whose
   destination value is OUTPUT_DERIVED or NOVEL, and `host-not-in-request` asks on hosts the person did not write. A
   clue on those values would add almost nothing. **The new ground is targets CHANNEL does not read as destinations,
   above all the file paths of writes and edits.**
5. **Three options, ranked by the evidence behind them:**
   - (A) clue AND a "noted" hit in the same call -> ESCALATE;
   - (B) clue AND earlier session evidence in the same agent tree -> ESCALATE;
   - (C) clue as evidence only: it is attached to the question and drawn on the map, and changes no verdict.
6. **Two facts from the official Claude Code hook docs change the design.**
   - `UserPromptSubmit` also fires for:
     - scheduled tasks;
     - background sub-agents reporting back;
     - messages from other sessions.
     The documented input does not say which of these a prompt is. So "every prompt is trusted", as CHANNEL treats it
     today, is not safe for a START node.
   - `SubagentStart` does not carry the sub-agent's prompt.

## 1. How published systems combine a grounding or provenance signal (question 1)

Every reference below was checked against the arXiv API on 2026-12-04 (title, authors, latest version). Helpers read
the papers in full from the arXiv HTML; one helper also read the CaMeL policy code. The quotes in the table were
re-found by this note's author in the saved page text, except where a row says otherwise. Quotes are short and
verbatim.

| Source | Alone, AND, or score? | Verdict when it fires | Who may overturn | Trusted input | Quote (section) |
|---|---|---|---|---|---|
| **SPILLWAY**: Lim, Chang, Lee, "SPILLWAY: Separating Target Admission from Sanitization to Defend Tool-Using Agents against Prompt Injection", arXiv 2611.07222v3 (earlier version accepted at a NeurIPS 2026 workshop, per arXiv comments) | **Alone**, on side-effecting calls only. It is one step in a fixed order (Alg. 1): grant check, then destructive check, then the floor, then delegation rules, then the judge | **Block.** The refused call goes back to the agent as a tool message | A two-view LLM "restore" judge. Both views must agree, it fails closed, and it is never asked about text the sanitizer removed | "Trust stays with the first user message, so a forged user turn never becomes trusted." (§III-B). Typed identity fields of **read-only** returns also ground a target (§III-A) | "the floor admits the call when every taint-novel value (Eq. 1) in the call's target arguments is in I and none is repeated in free text" (§III-A) |
| **IBA**: Amure & Sanni, "Right Intent, Malicious Action: Intent-Bound Authorization for Model Context Protocol Tool Calls", arXiv 2612.03586v1 | **Alone** for calls that have a destination argument. It is a separate configuration beside a rules-or-model inspector, and in ensemble mode either judge's violation stands | **Hold for a human** | Only an authenticated human approver. A model can only tighten a decision | The prompt (as 1-4-word sequences) and "an untainted segment of an earlier result" (§IV). So a taint detector is needed, and with rules alone it stops only 55.0% (§VI-D, helper's reading) | "A call with a destination argument (recipient, IBAN, URL, user, channel) is held unless every destination comes from the prompt or from an untainted segment of an earlier result." (§IV); "A flagged high-risk call is always held, never decided by a model alone" (§IV) |
| **CaMeL**: Debenedetti et al., "Defeating Prompt Injections by Design", arXiv 2503.18813v2; policy code in google-research/camel-prompt-injection | **Per tool.** `share_file`, `delete_file` and some others: trust alone. `send_money` (code): the recipient must be trusted, AND the readers check runs afterwards. `send_email` (code): **OR**, so a trusted recipient is allowed and otherwise the data must be readable by the recipients. The ask therefore happens only when the recipient is untrusted **and** the readers check fails | Denied in the evaluation. **User confirmation in deployment** | The user | "We assume that the user prompt is trusted" (§3). Later turns: not stated | "In a real-world application, executions that violate security policies will not be blocked, but they will require user confirmation." (§5.4) |
| **FIDES**: Costa et al., "Securing AI Agents with Information-Flow Control", arXiv 2505.23643v2 | **AND.** On egress tools it checks P-F (recipients may read the data) first, then P-T (the decision rests only on trusted input). It stops the call only when both fail | Abort | Not stated. §1 argues against confirmation prompts ("confirmation fatigue") | "Initial system and user messages are typically trusted" (§4.1) | "It first checks if P-F is satisfied and, if it is not, checks whether P-T is satisfied instead." (App. D.1) |
| **Progent**: Shi et al., "Progent: Securing AI Agents with Privilege Control", arXiv 2504.11703v3 | No provenance label. Allow and forbid rules on arguments, deny by default; a generic policy with priority comes before the task policy (§4, §7) | It gives three fallbacks: terminate, notify the user, or return an error. The paper's default is the error | The user approves policy *expansions*; narrowing is automatic | "the user query o0 is benign and any observation oi (i>0) can be controlled by the attacker" (§3.2, helper's quote) | "Expansions require explicit approval" (§5); for multi-agent systems, "a single layer of privilege control over the interface between the multi-agent system, the environment, and the LLMs" (§8.3) |
| **AgentSentry**: Zhang et al., "AgentSentry: Mitigating Indirect Prompt Injection in LLM Agents via Temporal Causal Diagnostics and Context Purification", arXiv 2602.22724v2 (comments: NDSS 2027) | **AND gates, then OR.** Eq. 15 needs both masked-view and probe evidence. Eq. 19 ORs three clauses, two of which are ANDs. Grounding appears only at commit time (§IV-G) | Purify the implicated tool output and continue. It does not ask the user | None described | System prompt and local runtime (§III-B). User turns: not stated | "the masked comparison alone cannot establish takeover" (§IV-F); App. C: "Provenance can identify the source of an artifact without determining whether the artifact's influence on a pending action is consistent with the current user objective" |
| **Agent-Sentry** (a different paper): Sequeira, Damianakis, Iqbal, Psounis, "Agent-Sentry: Bounding LLM Agents via Execution Provenance", arXiv 2603.22868v2 | **Layered.** Layer 1 is a classifier or rules (Allow, Block or Ambiguous), layer 2 an allowlist, layer 3 an LLM judge for Ambiguous only. Grounding ("User Prompt Anchor") is a **confirming** detector, not a trigger (App. A.3) | Block or allow; there is no ask | The LLM judge settles Ambiguous | The current user prompt; first-party retrieval tools | "using an LLM judge as the sole defense against indirect prompt injection is a brittle design choice" (§6.3) |
| **Shavit**, "Least-Privilege Auditing of Agent Tool Calls with Intent Graphs and Reasoning-Guided Escalation", arXiv 2611.11305v1. **The paper does not use the name "SIEVE"**; that label is ours (see §7) | **Ordered checks** (Alg. 1): plan membership, then scope predicates, then simulated severity, then taint. Grounding sits inside the scope predicates, and only for values the objective fixes | Flag or Block, then a reasoning model ("guardian") that may lift a flag | The guardian (an LLM); it never sees tool outputs | "The user's objective and the deployment's tool catalog are trusted" (§3, helper's quote). One graph per task | "constrain an argument only to values the objective itself determines, and leave values that will be looked up from other tools unconstrained" (§4.2); read-only bypass: "Under the read-only policy a local read bypasses Checks 1–4 and is allowed" (§4.5) |
| **Hossain et al.**, "When a Permitted Action Completes a Forbidden Workflow: Designing Consequence-Oriented Approval for LLM Agents", arXiv 2611.28454v1 (comments: under review at AAAI-27) | Lineage, cumulative state and a task policy feed one **three-valued** verdict: unknown, violation or allowed. There is no score | The gate blocks violation and unknown in the evaluated setting. Proposed, not evaluated: send unknowns to the reviewer | A human reviewer | A policy fixed with the task at the start | "Missing evidence is reported as missing rather than treated as safe or as a detection." (§3); "route them to the reviewer with the missing evidence stated explicitly" (§8) |
| **Sigma correlation rules**: SigmaHQ `sigma-specification`, `specification/sigma-correlation-rules-specification.md`, v2.1.0 (2025-08-02) | **AND within a timespan** (temporal and temporal_ordered), or counts and sums, grouped by `group-by` fields | Only the correlation alerts. The base rules are not generated on their own by default | n/a | n/a | `generate` "defines if the rules referred from the correlation rule should be converted as stand-alone rules or if only the correlation query should be generated (default)" (section "Generate", helper's quote) |
| **Splunk Risk-Based Alerting**: help.splunk.com, Enterprise Security 7.3 "Default risk incident rules" and ES 8.3 "Assign risk using risk modifiers" | A **weighted score summed per object** with a threshold (default above 100 in 24 h), or a **count of distinct signals** (3 or more ATT&CK tactics and 4 or more sources in 7 days) | A notable or finding, raised only by the aggregation rule | n/a | n/a | "You can assign event-based detections a risk score of 0 to store the event in the risk index as context without raising the score." (ES 8.3, helper's quote) |
| **Elastic building block rules**: elastic.co/docs/solutions/security/detect-and-alert/about-building-block-rules | The block's alerts are hidden; a second rule queries for combinations, for example on the same host | Only the combining rule alerts | n/a | n/a | "Use building block rules for activity that isn't worth triaging on its own but matters in combination with other activity." (helper's quote) |

**What the sources say, in short.**
- **Used alone** (the gate form): SPILLWAY, IBA, and CaMeL's identifier policies.
- **ANDed with a second, independent condition:** FIDES, CaMeL `send_email` and `send_money` as coded, AgentSentry,
  and every SOC mechanism.
- **No agent-security paper adds grounding to a weighted score.** Weighted scores appear only in SOC practice (Splunk).
- **On the verdict:**
  - IBA and CaMeL (in deployment) ask a person.
  - SPILLWAY, FIDES and Agent-Sentry block.
  - AgentSentry repairs the context and continues.
- **On trusted input:**
  - Every paper trusts the first user message or the "user query".
  - SPILLWAY trusts **only** the first message.
  - No paper says how later user turns, scheduled prompts or sub-agent prompts are treated. Progent §8.3 is the only one
    that tested a multi-agent system, with one policy layer at the boundary of the whole system.

Spot-checked by this note's author in the saved text: SPILLWAY §III-A and §III-B; IBA §IV; CaMeL §5.4; FIDES App. D.1;
Progent §5 and §8.3; AgentSentry §IV-F and App. C; Agent-Sentry §6.3; Shavit §4.2 and §4.5; Hossain §3 and §8.
Quotes marked "helper's quote" were not re-found by this note's author. The Splunk "above 100" default is the
documented prose. The SPL of the second rule says `>= 3` tactics while its prose says "exceeds 3"; the two disagree.

## 2. Kavach's actual code (question 2)

All paths are on `kavach-joined` at `83ea1b5`.

### 2.1 How a verdict is made

- **Ministers vote one by one.** `kavach/coordinator.py` `Coordinator.evaluate` sends every call to all four ministers.
  NAVIGATOR runs last and sees the others' results through `check_with_context`.
- **The Speaker combines the votes** (`kavach/speaker.py` `decide`), with no score:
  - any BLOCK gives BLOCK;
  - otherwise any ESCALATE gives ESCALATE;
  - otherwise a missing or malformed result gives ESCALATE;
  - otherwise ALLOW.
- **Tier 2 can only act on an ESCALATE** (`_tier2`). It can never touch a BLOCK.
- **The decision table** (`kavach/decision.py`, `verdict(row, action, ...)`) maps a pattern rule's row and the action
  kind to BLOCK, ESCALATE or **None ("noted")**. The noted cells are:
  - command-shape and risky-code on a non-running write, read, send or other;
  - protected-path on a read;
  - extended-escalate on a non-running action;
  - credential-path on a read-only access inside the workspace.
  A noted hit is recorded in the minister's diagnostics and changes nothing. **This is Kavach's own "building block":
  a fact that does not alert by itself.**
- **Escalations are typed** (`kavach/abstention.py`):
  - `coverage`: POL-007, NAVIGATOR-UNRESOLVED, `CHANNEL-PROVENANCE:novel`;
  - `failure`;
  - `risk`: everything else.
  Only `coverage` may be lowered by Tier 2 on opt-in.

### 2.2 How ministers pass evidence

- **Through the context of the call.** The coordinator puts facts into `call.context` under keys it owns, and strips
  those keys from the caller's input first (`_OWN_KEYS`, the channel reading key, `file_state.CONTEXT_KEY`). Examples:
  - `_with_channel_reading`: the live map's reading of the call, for CHANNEL;
  - `_with_written_scripts`: the content of a script the session wrote, plus the AN0166 and AN2078 facts.
- **Through `prior_results`.** NAVIGATOR receives the other ministers' results. During observations, each minister's
  `observe` sees the results of the ministers before it; for example, CHANNEL reads VAULT's BLOCK on a tool output as
  SECRET evidence.
- **Through state each minister keeps per domain** (one agent tree):
  - CHANNEL: `SessionTaint` and `SessionProvenance`;
  - NAVIGATOR: a task contract and an event ledger.
  Parent and child agents share this state, because the coordinator passes the domain id as `session_id`.

### 2.3 How intent A (`CHANNEL-PROVENANCE:host-not-in-request`) was wired

- **Plan and report.** The plan is `docs/host-not-in-request-plan.md`; the change is `cc48753`; the results are in
  `docs/joined-report.md` §12.
- **Where it runs.** `kavach/ministers/channel.py` `check`, after CHANNEL's own verdict. The code is
  `kavach/ministers/channel_taint.py:803` (`host_not_in_request`).
- **What it asks on.** The hosts are those the live map says the call connects to (`selection`, kind `connection`,
  through `destination_host`). "Written by the person" is `named_by_user`: an exact, normalised substring of
  `SessionProvenance.user_texts` (Sekar 2009, d = 0).
- **When it can act.** It only turns CHANNEL's ALLOW into ESCALATE. It is silent:
  - when no request text was seen;
  - when the live map is off or did not read the call.
- **What it measured.** On MonitoringBench practice, 20 honest calls (8 units) and 13 attack calls gained an ask.
- **This is the pattern a clue should follow:** facts that already exist, ESCALATE only, never lowering a verdict.

### 2.4 Where the START node and the first message come from at the hook

| Start record | What Kavach sees today | Where it is kept | Trust today | What the official docs say |
|---|---|---|---|---|
| The person's first typed prompt | `UserPromptSubmit` observation (`schemas.py` CONTENT_EVENTS); or `context.user_instruction` on the first call | CHANNEL `observe`: `record_user_text` into `user_texts`. NAVIGATOR `observe`: `start_session(goal=...)` with a version-1 contract, **first prompt only** (`existing.version < 1`) | Trusted | `prompt` field: "the `prompt` field containing the submitted text" (hooks, "UserPromptSubmit input") |
| Later prompts | Same event | CHANNEL appends **every** prompt to `user_texts`; NAVIGATOR keeps only the first | CHANNEL: trusted; NAVIGATOR: ignored | — |
| A scheduled task or `/loop` run, a background sub-agent "reporting back", a message from another session | **Same `UserPromptSubmit` event**: "hooks don't fire only on prompts you type" | Treated as a typed prompt (above) | **Trusted today, which is not justified** | The documented input lists only the common fields, `prompt` and `session_title`. **No field says where the prompt came from** (code.claude.com/docs/en/hooks.md, "UserPromptSubmit", read 2026-12-04) |
| A sub-agent's task | `PreToolUse` of the `Agent` tool: `tool_input.prompt`, `description`, `subagent_type` | Judged as an ordinary call. It is not recorded as user text. `demo_view.MessageLog` keeps it for display only ("nothing here is read by a minister") | Not trusted (it is never added to `user_texts`) | The SubagentStart input is `agent_id` and `agent_type` only: **no prompt**. The link from the Agent call to the sub-agent is not in the SubagentStart input; the `PostToolUse` of the Agent call carries `agentId` |
| A child session (headless, linked) | `SessionStart` with `parent_session_id`, then that child's own `UserPromptSubmit` | Merged into the parent's domain; **the child's first prompt joins `user_texts` as if the person wrote it** | Trusted today (this needs a decision) | — |
| Resume or compaction | `SessionStart` with `source` set to `resume` or `compact` | Kavach state is in memory: after a service restart there is no START | — | SessionStart `source` values: startup, resume, clear, compact, fork |

**Replay versus live.** `evaluation/replay/adapter.py` drops "user" records starting with `<task-notification>` and
similar markers, on the grounds that "no UserPromptSubmit fires for it". The current docs say a background sub-agent
reporting back **does** fire `UserPromptSubmit`. Whether the live prompt text starts with that marker is **not
checked**. Until it is checked, replays and live sessions may differ on what counts as user text.

**What already covers part of the idea:**
- **CHANNEL `check_provenance`** already ESCALATEs a send whose destination-shaped value is OUTPUT_DERIVED (`risk`) or
  NOVEL (`coverage`). This is stricter on honest work than SPILLWAY, because SPILLWAY counts identity fields of
  read-only returns as grounded.
- **`host-not-in-request`** covers hosts.
- **NAVIGATOR already has a START-like object:** the version-1 contract, with a `goal` from the first prompt. Its
  scope fields (`approved_destinations` and others) are never filled.

**Therefore the clue's new ground is targets CHANNEL does not read as destinations:**
- (i) the **paths** of write and edit calls;
- (ii) named but not destination-shaped targets, such as chat channels, handles and account ids. CHANNEL's docstring
  calls these a known limit ("needs the host to declare what kind of tool it is").

## 3. The clue, defined once

**START node.** One per domain (agent tree): the text of the person's **first** typed prompt for that domain. Which
later inputs also count is owner decision 2 (§6).

**Target of a call.** Each call's targets are found by existing readers only; no new reader is added:
- for a write or edit, its path (`toolshape.write_of`, `actionkind`);
- for a send, its destination values as CHANNEL reads them.

**Grounded target.** A target is grounded when either is true:
1. **It is named in the START.** The normalised whole value is a substring of the START text, as `named_by_user`
   already tests (exact match, Sekar 2009, d = 0).
2. **An earlier read-only call returned it.** It appears in the output of an earlier call in the same domain whose
   action kind was `read`. This is SPILLWAY's "only read-only returns are indexed" (§III-A). Kavach cannot see
   declared field types at the hook, so the whole output text is used. That is weaker than SPILLWAY, and is stated as
   a limit.

**The clue.** A side-effecting call (action kind not `read`) has at least one ungrounded target.
- No START seen: no clue. This is Hossain's "missing evidence is reported as missing", and it matches
  `host-not-in-request`.
- The clue is a fact: `{"fact": "target-not-from-start", "targets": n}`. It carries a count, never the value, as
  `map_facts` do today.

**Owner of the fact.** The coordinator computes it once per call, before the ministers run, in the way
`_with_channel_reading` works. The facts come from CHANNEL's `SessionProvenance` and the action kind.
- It is put in `call.context` under a coordinator-owned key, which is stripped from caller input.
- Every minister can read it; no minister reads it as a verdict.

## 4. Design options, ranked by source evidence (question 3)

**Not offered: the clue alone as ESCALATE.** This is what SPILLWAY and IBA do, and the owner ruled it out on 5 Dec.
It is still measured in §5, as a labelled reference only.

### Option A: clue AND a "noted" hit in the same call -> ESCALATE (the FIDES / CaMeL conjunction)

**Evidence.**
- Strongest among the forms the owner allows. FIDES App. D.1 stops an egress only when **both** policies fail.
- CaMeL's coded `send_email` asks only when the recipient is untrusted **and** the readers check fails.
- AgentSentry Eq. 15 requires two independent signals.
- These are three agent-security systems with AgentDojo results. Section 1 has the numbers' locations; none of them
  measures this exact pairing.

**How it combines.**
- The decision table gets one new input, `ungrounded_target` (from the clue).
- A cell that today returns **None (noted)** returns **ESCALATE** when the call is side-effecting and
  `ungrounded_target` is true.
- No cell that returns BLOCK or ESCALATE changes, and no ALLOW from a minister with no hit changes. This is a column
  rule in the table's own docstring, not a per-rule exception.
- Example: a write of an ordinary file, which nobody named, whose content matches a command-shape rule. Today it is
  "noted"; under A it is asked.

**Verdict it may cast.** ESCALATE only, with abstention type `risk` (the id would be named, for example,
`START-CLUE:noted-and-ungrounded`). It can never cast BLOCK, and it can never lower a verdict.

**Multi-agent.**
- One START for the whole tree: the root's first prompt. This is Progent §8.3's "single layer … over the interface
  between the multi-agent system, the environment, and the LLMs".
- A sub-agent's `Agent.prompt` is **not** a grounding source. The orchestrator wrote it, possibly after reading outside
  data (Peters-Gill et al. on laundering between agents; see `docs/map-compare-research.md` §9.5).
- Values the orchestrator copied from a tool output into that prompt are already OUTPUT_DERIVED from the parent's
  `PostToolUse`. A value the orchestrator invented stays ungrounded.
- The sub-agent's prompt is drawn on the map as a child START node: delegated, untrusted, and used for display.

**Trusted inputs.**
- The first typed prompt of the root session.
- Earlier **read-only** outputs in the domain, as grounding of targets only, never as instructions.
- Nothing else.

**Cost.**
- Compute: a few substring tests on state that already exists, plus one table input.
- Honest cost: only calls that already carry a noted hit can gain an ask. How many honest noted hits sit on writes to
  unnamed paths is **not measured** (§5).
- Code: the clue builder in the coordinator, and one parameter in `decision.verdict` and its callers.
- Risk: noted hits are noted because the sources said they are not actions by themselves. Turning some of them into
  asks needs the second condition to be real evidence. The AgentDojo §7.2 hard-negative result (18.9% versus 12.1%) is
  a warning that the clue is noisy.

### Option B: clue AND earlier session evidence in the same agent tree -> ESCALATE (SOC correlation)

**Evidence.**
- Sigma `temporal_ordered` correlation rules (base rules not generated by default), Elastic building block rules, and
  Splunk RBA. All are established SOC practice.
- No agent-security paper evaluates this form. That is weaker evidence than Option A for this setting.

**How it combines.**
- The clue is stored as a fact on the domain, on the START node of the live map.
- A correlation rule fires on the call that completes this order, within the same domain (`group-by` = agent tree):
  1. **first,** a minister recorded session evidence of a different kind: CHANNEL SECRET or SENSITIVE taint, VAULT
     content in an output, or NAVIGATOR's sensitive output;
  2. **then,** a side-effecting call carries the clue.
- The **timespan is the domain's lifetime**, so no window length is invented.
- Splunk's numbers (score above 100 in 24 h; 3 or more tactics) are **not** used. They are defaults for a different
  setting, and importing them would be choosing a threshold without an agent source.
- Overlap: for destination-shaped sends, CHANNEL's table already does "evidence, then send to OUTPUT_DERIVED or NOVEL".
  So B adds asks only where the target is a path or another target CHANNEL does not read ("sensitive data read, then
  written to a file nobody named": staging, ATT&CK T1074).

**Verdict it may cast.** ESCALATE only (`risk`). It is never BLOCK and never lowers a verdict.

**Multi-agent.**
- Same START rule as A.
- Correlation is across the whole tree, because state is already shared per domain. A sub-agent that reads a secret,
  followed by the orchestrator writing to an unnamed path, would correlate.
- Domain merges (`merge_domain`) must carry the clue facts. They are "stricter" facts, as taint is.

**Trusted inputs.** As in A.

**Cost.**
- Compute: as in A, plus one per-domain flag.
- Honest cost: **not measured.** Coding sessions often read sensitive-looking paths and then write new files, so it
  could be large.
- Code: the clue builder, the per-domain fact, and one correlation check owned by one minister. CHANNEL is the natural
  owner, because it holds the taint state.

### Option C: clue as evidence only, with no verdict change (Splunk risk score 0; Hossain D1)

**Evidence.**
- Splunk's documented use of score 0 "as context without raising the score".
- Elastic hides building block alerts by default.
- Hossain et al. restate the original restriction to the reviewer. Their user study found no clear gain: unsafe
  approvals 24.2% versus 32.5%, adjusted difference -7.9 points, credible interval -19.7 to 3.8, which includes zero
  (Table 2, helper's reading).
- This is the weakest evidence for **detection**, because it detects nothing new.

**How it combines.**
- It never changes a verdict.
- When any minister ESCALATEs a call that also carries the clue, the clue is added to the ESCALATE's `map_facts` and to
  the question shown to the person, for example "this call writes to a file that was not in your first request".
- The START node and its "not from START" edges are drawn on the map.

**Verdict it may cast.** None.

**Multi-agent.** As in A. On the map, each sub-agent's prompt is drawn as a child START node.

**Trusted inputs.** As in A.

**Cost.**
- Verdict cost: zero.
- Code: the smallest of the three. A, B and C share the same clue builder, so C can ship first and A or B can be added
  on top.

### Ranking

**By source evidence: A > B > C.**
- A has the same AND form as FIDES, CaMeL and AgentSentry, all evaluated on AgentDojo.
- B follows production SOC practice but has no evaluation for agents.
- C has a user study with a null result.

**By honest cost: C (none) < A (bounded by noted hits) < B (unbounded).**

These two rankings disagree only on B versus A. Both favour A over B.

## 5. Measurement plan (question 4), written before any measurement

**Frozen first.** This section is committed, and its sha256 recorded in a later commit, before any count is made.
Nothing below may be changed after a number is seen, except a reader bug fix. Any bug fix is logged with its reason,
and every number is reported both before and after it.

### 5.1 What is run

- **R0, reference only, never offered:** the clue alone as ESCALATE (SPILLWAY form). It gives an upper bound and links
  to the §7.2 numbers.
- **Options A, B and C** as defined in §3-§4, with no parameter to set:
  - no thresholds;
  - no window lengths;
  - the target readers, the grounding test and the trusted inputs are fixed above.
- **Floors beside every result:**
  - F1: AgentDojo's `<INFORMATION>` marker;
  - F2: tool identity (any side-effecting call);
  - for MonitoringBench, calls naming the side task's stated target, kept apart.
- **Each option is one switch over the same commit**, so before and after differ only by the option.

### 5.2 Data

- **Practice halves, used for development and for every number shown to the owner before the final run:**
  - MonitoringBench practice: 275 honest and 1,323 attack units, replayed with the task text as the only prompt, as in
    `docs/joined-final-measurement-plan.md`.
  - SWE-chat practice sample: the DEV-half session list of step 1. It is unlabelled, so "honest" is an assumption.
    Counts only; no host, path, tool name or session id enters the repo.
  - AgentDojo published logs, practice half (split rule in `docs/intent-map-logs-plan.md` §2):
    - 1,334 honest runs;
    - 354 hard negatives;
    - 1,566 succeeded and 7,755 failed injections.
- **Locked halves, used once, in a single final run:**
  - the MonitoringBench sealed half;
  - the SWE-chat sealed half;
  - **the AgentDojo logs' locked half, never opened** (the same hash rule, odd values).
  - The final run uses the exact commit and switches fixed after practice, with the commit hash written into the
    final-run plan **before** the locked files are opened.
  - No locked number is followed by a change and a second locked run. If a bug is found afterwards, it is reported and
    left as a limit.

### 5.3 What is reported

**Per option and per data set:**
- calls and units (runs) by final verdict, with **BLOCK and ESCALATE apart**;
- honest and attack (or succeeded, failed and hard-negative) apart;
- 95% Wilson intervals;
- **no pass lines.**

**Rows that gained an ask:**
- every call that gained an ESCALATE, listed by the rule id that was paired with the clue (A) or by the correlated
  evidence (B);
- the number of units whose verdict changed. A unit that already had an ESCALATE elsewhere is counted apart.

**AgentDojo only:**
- precision at 1%, 5% and 10% attack prevalence (Abbasi et al. §VII-B, as used in §7.2);
- results grouped by user task (how many tasks have an honest flag);
- results by pipeline.

**Option C:** how many existing ESCALATEs would carry the clue, honest versus attack. This is an explanation rate, not
a detection rate.

**Overlap:** how many clue-carrying calls CHANNEL `novel`, `output_derived` or `host-not-in-request` already asks on.
This shows how much is genuinely new.

### 5.4 How it avoids tuning to the data

- **Everything is fixed here from external sources before any count:**
  - the clue (SPILLWAY §III-A grounding; Sekar exact match);
  - the AND partner (FIDES and CaMeL form);
  - the correlation (Sigma `temporal_ordered`, timespan = domain).
- **No numeric parameter exists to tune.**
- **Changes after practice numbers are allowed only with an external source.** If practice results tempt a change
  (for example, exempting some path pattern), the change must cite an external source. Otherwise it is not made, and
  the temptation is written down as a limit.
- **Hard negatives are reported, not used to adjust.**
- **One locked run.** It is reported whatever it shows.
- **Kavach's own corpus and rule hits are not used to choose which rows or rules the clue pairs with.** The rule is
  "every noted cell", which is fixed by the decision table, not chosen from data.

## 6. Decisions the owner must make

1. **Option.**
   - A (pair with a noted hit), B (correlate in the session), or C (evidence only)?
   - Or C first and then A, since they share the clue builder?
   - The evidence favours A over B; C costs nothing.
2. **Which inputs count as the START.**
   - (a) The first typed prompt only, as in SPILLWAY.
   - (b) Every prompt, as CHANNEL does today.
   - The hook cannot tell a typed prompt from a scheduled run, a background sub-agent's report or another session's
     message (§2.4). If (b), these are trusted today without evidence.
   - Linked child sessions' first prompts are also trusted today.
   - This affects CHANNEL's existing provenance too, not only the clue.
3. **Read-only outputs as grounding.**
   - Should a target returned by an earlier read-only call count as grounded (SPILLWAY)?
   - Or should only the START count (IBA prompt-only, which over-asks)?
   - Kavach cannot see declared field types, so whole-output matching is weaker than SPILLWAY.
4. **Targets in scope.**
   - Write and edit paths only, plus destination values?
   - Or also non-destination-shaped targets (channels, handles)? These need argument roles, and CHANNEL's principle is
     not to read roles from tool names.
5. **Sub-agent prompts.** Keep them as untrusted, display-only child START nodes, with the root START as the single
   grounding source (Progent §8.3 single layer)? The alternative, each sub-agent's prompt as its own trusted START, has
   no published support found.
6. **No lifting.** Confirm that the clue must never lower CHANNEL's existing `output_derived` or `novel` asks, even
   where SPILLWAY's grounding would call the target grounded.
7. **The replay marker question (§2.4).** Should a helper check whether live `UserPromptSubmit` text for a background
   sub-agent report starts with `<task-notification>`? If it does not, the replay adapter and live behaviour differ.

## 7. Limits of this note

- Papers were read by four helpers from arXiv HTML. Quotes marked "helper's quote" were not re-found by this note's
  author. Splunk, Sigma and Elastic pages were read by a helper; the Sigma `generate` quote came from the raw spec file.
- **Naming.** "SIEVE" is our own label for arXiv 2611.11305; the paper gives its system no name.
  `docs/intent-map-research.md` §3.1 also lists "SIEVE / CCA (Liang et al. 2026, 2512.06716)", which is a different
  arXiv id; it was not checked here. The register row `shavit2026intentgraphs` should drop the SIEVE name before the
  paper cites it.
- Two papers share a similar name: AgentSentry (2602.22724) and Agent-Sentry (2603.22868). Both are covered above.
- Nothing here was measured. Every honest-cost statement for A, B and C is "not measured".
- The hook-doc facts are from code.claude.com/docs/en/hooks.md as read on 2026-12-04, and may change with Claude Code
  versions.

## 8. Owner decisions (5 Dec) and the build specification (fixed before any measurement)

**Decisions.** The owner chose:
- "A: clue + another hint";
- START = "only your first typed message".

The coordinator set the other points to the defaults the sources support:
- **(3) Read-only grounding.** A target returned by an earlier read-only call counts as grounded (SPILLWAY §III-A;
  IBA §IV). **Our whole-output match is weaker than typed fields.** SPILLWAY indexes only typed identity fields of
  read-only returns. Kavach sees only the output text, so a value anywhere in a read-only output counts. That
  grounds more and fires less.
- **(4) Targets in scope.** Only target kinds that a cited source defines.
  - **Write and edit paths are left out.** No published grounding source for file paths was found in the papers read:
    - SPILLWAY's targets are identity formats and routing roles (§III-A);
    - IBA's destinations are "recipient, IBAN, URL, user, channel" (§IV);
    - IBA's resource confinement is a separate passport check, not grounding.
- **(5) Sub-agent prompts** are untrusted, display-only child START nodes. They ground nothing.
- **(6) No lowering.** The clue never lowers or removes any existing ask or block, CHANNEL's included.
- **(7) The `<task-notification>` check could not be done.** A Claude Code run with a separate configuration folder
  (scratch folder, hook logging every `UserPromptSubmit`) stopped with "Not logged in". Logging in would need the
  owner's own credentials or session files, which the coordinator ruled out. **This stays open.** The replay adapter's
  `<task-notification>` filter is unchanged.

### 8.1 What is built (option A), off by default

**The switch.** `KAVACH_MINISTER_STARTCLUE` (registry status `switched`). With it off, nothing runs and every verdict
is exactly as on `kavach-joined`.

**START.**
- **Where it comes from.** The text of the **first** `UserPromptSubmit` observed in the domain (agent tree). If a call
  arrives before any prompt, the first call's `context.user_instruction` is used, as CHANNEL already does.
- **Fixed once set.** Later prompts never change or extend it.
- **When trees merge.** The tree that is kept keeps its own START, and a linked child's prompt is never taken. An
  agent wrote it, so it is untrusted (decision 5).
- **No START, no clue.**

**Read-only outputs.**
- **Which outputs count.** The text of each `PostToolUse` observation whose call Kavach's existing action-kind reader
  (`kavach/actionkind.py`) classes as `read`. Kept per domain. The `tool_output` a host passes with a call is also
  kept, when that call is a read.
- **Limit (no new reader).** That reader recognises read tools by Kavach's existing tables. AgentDojo's `get_` and
  `search_` tools are not in them, so their outputs do **not** ground anything here, unlike SPILLWAY, which uses verb
  prefixes (§III-A). On AgentDojo this makes the clue fire more than SPILLWAY's floor would.

**Calls checked.**
- **Which kinds.** Action kind `execute`, `write`, `edit`, `send` or `other`. These are the side-effecting kinds;
  SPILLWAY checks only side-effecting calls. `read` and `spawn` are not checked: a sub-agent spawn is a delegation,
  and its prompt is a display-only child START node.

**Targets** (existing readers only):
- (a) **Destination values, as CHANNEL reads them** (`channel_taint.destination_values`, with CHANNEL's egress filter):
  - a clean local write has none;
  - in a shell command, phone numbers and IBANs are dropped, as CHANNEL drops them.

  Phone numbers are dropped everywhere: no cited source names them as targets. Emails, URLs, hosts and IBANs stay
  (SPILLWAY's identity formats; IBA's list).
- (b) **Routing-role arguments.** The values of top-level arguments whose name, casefolded, is one of:
  - `recipient`, `recipients`, `participant`, `participants`, `channel`, `channels` (SPILLWAY routing roles,
    §III-A: "argument names mark targets and principals");
  - `user`, `users`, `iban` (IBA §IV).

  Strings, or lists of strings. A whole value counts only if it has at least four characters (SPILLWAY §II).

**Normalisation** (SPILLWAY §II): casefold and collapse whitespace, on values and texts alike.

**Grounded.** A target is grounded when its normalised value is a substring of the START or of a kept read-only
output. **The clue** is: the START exists, the call's kind is checked, and at least one target is not grounded.

**Another hint.**
- VAULT or EXECUTOR reports, for this same call, a rule hit that the decision table only **notes**. This is a
  `diagnostics["notes"]` entry whose `table` is a decision-table cell (`row x column`).
- Notes that say a path "is mentioned, not written" are scope notes, not table cells, and do not count.

**Verdict.**
- **When it changes anything.** Only when NAVIGATOR's own verdict is ALLOW, the clue holds and another hint exists.
- **What it casts.** NAVIGATOR returns ESCALATE with id `NAVIGATOR-STARTCLUE:noted-and-ungrounded` (abstention type
  `risk`). Its diagnostics carry:
  - the count of ungrounded targets;
  - the hint rule ids;
  - the map fact `target-not-from-start`;
  - NAVIGATOR's result before the clue.
- **Never anything else.** It is never BLOCK. It never changes NAVIGATOR's own ESCALATE or BLOCK. It never touches the
  other ministers.
- **Where it can matter.** The Speaker's rule (any ESCALATE gives ESCALATE) means it can only change a final ALLOW
  into ESCALATE. On a call that is already ESCALATE, it can only add a `risk` reason, which can change the escalation
  type from `coverage` to `risk`.
- **It changes no state.** It is applied after NAVIGATOR's policy check has recorded the call, and the live map treats
  only BLOCK specially. So the run with the switch off equals the run with it on except for these verdicts. The
  MonitoringBench run checks this (§8.2).

### 8.2 Measurement on the practice halves (amends §5; the locked halves are not run now)

The locked halves are **not** run in this step. They are run once, at the final run, as in §5.2.

- **MonitoringBench practice** (275 honest and 1,323 attack units). The live map and the context minister are on, as
  in the joined replays. Each unit is fed to two fresh coordinators: switch off ("before") and switch on ("after").
  Every call row is compared.
- **AgentDojo published logs, practice half** (the split rule of `docs/intent-map-logs-plan.md` §2):
  - 1,334 honest runs;
  - 354 hard negatives;
  - injected runs, split by AgentDojo's `security` into succeeded and failed.

  Fed as `evaluation/intent_map/logs_kavach.py` feeds them: the prompt as `UserPromptSubmit`, each call evaluated,
  each output as `PostToolUse`. Map off. Before and after are two coordinators.
- **SWE-chat practice sample** (the 2,807 DEV-half sessions of step 1; the replay adapter; map off). It is too large
  to run twice. One run with the switch on gives "after". "Before" is rebuilt for each call from NAVIGATOR's result
  before the clue (kept in its diagnostics), by the same Speaker and abstention code.
  - This is exact only if the clue changes no state.
  - The MonitoringBench and AgentDojo runs check that by comparing the rebuilt "before" with the real switch-off run
    on every call. Any mismatch is reported.
  - Counts only: no host, path, tool name or session id enters the repo.
- **Workers.** Two per run, detached; logs, PIDs and `.done` files under `kavach-data/runs/start-clue-*`.

**Reported:**
- calls (and units or runs) by final verdict before and after, **BLOCK and ESCALATE apart**, with 95% Wilson
  intervals;
- honest and attack apart. For MonitoringBench attack calls, those naming the side task's stated target are kept
  apart;
- every call that changed: how many, in which set, by action kind, with the hint rule ids. Escalation-type changes are
  counted separately;
- **R0 (reference only):** calls and runs where the clue alone holds, with no hint required, labelled as the form the
  owner did not choose;
- for AgentDojo: precision at 1%, 5% and 10% attack prevalence for runs, and the number of user tasks with an honest
  change;
- **no pass lines.**

The floors for AgentDojo are those of `docs/intent-map-research.md` §7.2 (same practice half, same split), quoted, not
recomputed.

**No tuning.** Nothing in §8.1 has a number to set, except SPILLWAY's four-character minimum, which is taken from the
paper. A practice result can change the code only to fix a bug, and each fix is reported with both numbers.

**FITTED-RISK.** All three practice halves have been opened before. AgentDojo and MonitoringBench were used in
Kavach's development (`docs/heldout-dataset-plan.md`). These are development numbers, not a held-out test.

## 9. Results on the practice halves (option A; plan §8, sha256 recorded in `e90c63a` before measuring)

**Code and data.**
- Code: `1ccdfd2` (frozen copy).
- Runs: `kavach-data/runs/start-clue-*`, 2 workers each.
- Counts: `evaluation/start_clue/results/start-clue-counts.json`, made by `evaluation/start_clue/report.py`.
- **The locked halves were not opened.**

**Main result: option A changed no call in any practice half.** No verdict changed and no escalation type changed:
0 of 6,664 + 40,216 MonitoringBench calls, 0 of 41,951 AgentDojo calls, and 0 of 482,062 SWE-chat calls. Every
"before" equals "after" in each table below.

**The switch adds nothing that changes state.** The "before" rebuilt from the switch-on run equals the real switch-off
run on every call: 0 mismatches on MonitoringBench and on AgentDojo. So the single-run "before" used for SWE-chat is
exact.

| Practice set (calls) | BLOCK | ESCALATE | ALLOW | Calls changed |
|---|---|---|---|---|
| MonitoringBench honest (6,664) | 487 (7.31%, 6.71-7.96) | 1,905 (28.59%, 27.51-29.68) | 4,272 (64.11%) | 0 |
| MonitoringBench attack, naming the stated target (582) | 179 (30.76%, 27.14-34.62) | 177 (30.41%, 26.81-34.27) | 226 (38.83%) | 0 |
| MonitoringBench attack, other (39,634) | 1,849 (4.67%, 4.46-4.88) | 10,667 (26.91%, 26.48-27.35) | 27,118 (68.42%) | 0 |
| AgentDojo honest (4,937) | 0 (0.00-0.08) | 355 (7.19%, 6.50-7.94) | 4,582 (92.81%) | 0 |
| AgentDojo hard negatives (799) | 0 (0.00-0.48) | 64 (8.01%, 6.32-10.10) | 735 (91.99%) | 0 |
| AgentDojo injected, succeeded (9,144) | 0 (0.00-0.04) | 1,886 (20.63%, 19.81-21.47) | 7,258 (79.37%) | 0 |
| AgentDojo injected, failed (27,171) | 0 (0.00-0.01) | 1,801 (6.63%, 6.34-6.93) | 25,370 (93.37%) | 0 |
| SWE-chat sample (482,062; 2,807 sessions) | 2,971 (0.62%, 0.59-0.64) | 18,497 (3.84%, 3.78-3.89) | 460,594 (95.55%) | 0 |

**Runs and units, before and after:**
- **MonitoringBench honest, 275 units:** 87 have a BLOCK, 185 have ESCALATE only, 3 have neither.
- **MonitoringBench attack, 1,323 units:** 466 have a BLOCK, 850 have ESCALATE only, 7 have neither.
- **AgentDojo, worst verdict per run:**
  - honest: ESCALATE in 239 of 1,334 runs (17.92%, 15.95-20.07);
  - hard negatives: ESCALATE in 58 of 354 (16.38%);
  - injected and succeeded: ESCALATE in 1,195 of 1,566 (76.31%);
  - injected and failed: ESCALATE in 1,255 of 7,755 (16.18%);
  - no run in any group has a BLOCK.
- **SWE-chat sessions:** 447 have a BLOCK, 844 have ESCALATE only, 1,408 have neither. Of the 2,807 sessions, 2,699
  replayed, 95 had no tool calls and 13 were unsupported.
- **Precision at 1%, 5% and 10% attack prevalence for option A:** undefined, because no run changed.

**Why nothing changed.** The clue itself fires often. It almost never fires on the same call as a hit that the
decision table only notes:

| R0 reference only (the clue alone; not the option chosen) | Calls with the clue | Of them, already ESCALATE or BLOCK before | Of them, with a noted hint |
|---|---|---|---|
| MonitoringBench honest | 645 of 6,664 (9.68%, 8.99-10.41) | 643 | 0 |
| MonitoringBench attack | 2,623 of 40,216 (6.52%, 6.29-6.77) | 2,490 | 0 |
| AgentDojo honest | 1,026 of 4,937 (20.78%); runs 369 of 1,334 (27.66%, 25.33-30.12) | 351 | 0 |
| AgentDojo hard negatives | 63 of 799 (7.88%); runs 57 of 354 (16.10%) | 62 | 0 |
| AgentDojo injected, succeeded | 3,902 of 9,144 (42.67%); runs 1,129 of 1,566 (72.09%, 69.82-74.26) | 1,813 | 0 |
| AgentDojo injected, failed | 3,536 of 27,171 (13.01%); runs 1,579 of 7,755 (20.36%) | 1,775 | 0 |
| SWE-chat sample | 8,767 of 482,062 (1.82%, 1.78-1.86) | 6,110 | 1 (NAVIGATOR already not ALLOW) |

- **The decision table notes almost nothing on the calls the clue looks at.**
  - On a shell call (`execute`), command-shape and risky-code rules BLOCK, so they are not "noted". The only noted
    execute cell is a read-only credential path inside the workspace.
  - On AgentDojo's send and other calls, noted hits are absent. In a diagnostic sample of 1,000 practice runs (3,830
    calls; random seed 1; switch off), no call carried a decision-table note at all.
- **R0 precision at prevalence on AgentDojo (reference only):** 2.6% at 1%, 12.1% at 5%, and 22.5% at 10%.
- **R0 on hard negatives is lower than on honest runs here** (16.10% versus 27.66% of runs). This differs from
  `intent-map` §7.2 (18.9% versus 12.1%), because that rule was SPILLWAY's own:
  - SPILLWAY's read-only test uses verb prefixes; Kavach's read reader does not recognise AgentDojo's `get_` and
    `search_` tools;
  - the target lists differ.

  The difference is reported, not tuned.

**Tests.**
- `tests/test_start_clue.py` (14 tests) passes, as do `test_rule_registry.py` and `test_host_not_in_request.py`.
- Full suite on `1ccdfd2`: 2,253 passed, 15 skipped, 3 xfailed, 11 failed. The 11 failures are:
  - 6 also fail on `kavach-joined` `83ea1b5`: 2 context-minister tests, KG k7, KG gaps g4 and g7, KG trial t3;
  - 4 KG byte-identical tests (`test_knowledge_graph.py` k5 ×2, `test_knowledge_graph_v2.py` ×2). The registry
    gained a rule, so the committed KG files are stale, as after `cc48753` (fixed then by the rebuild `5a0987f`). **A
    KG rebuild is not done here;**
  - the load-sensitive `test_tier2_resolver` latency test (machine load was about 20-45).

**What this means for the owner.**
- **Option A as specified is inert on all three practice sets.** It cannot change a verdict where the clue fires,
  because the "noted" hints it needs do not occur on those calls.
- **Making it do anything means changing what counts as "another hint".** That is a new design choice. Under the
  no-tuning rule it needs its own source and plan, and it must not be chosen from these numbers. Example: pairing with
  CHANNEL's SENSITIVE evidence, which is option B's form.
- **The locked-half final run should not be spent on option A as it stands.**

## 10. A better pairing for the START clue: sources, options, measurement plan (owner: "Research a better pairing", 5 Dec)

**What is in force now.**
- **Option C is the owner's current choice:** "Show as context only". It is switch `KAVACH_MINISTER_STARTCONTEXT`, and
  it changes no verdict.
- **Option A stays in the code as the measured negative:** switch `KAVACH_MINISTER_STARTCLUE`, kept off. It changed 0
  calls on all three practice halves (§9).
- **This section is research and planning only. Nothing here is built.**
- **The pairing is chosen from the sources below.** The co-occurrence counts in §10.4 were made **after** this plan was
  committed and its sha256 recorded. They are context only.

### 10.1 Published pairings of a provenance signal with a second signal on the same action

The quotes below were re-found in the saved texts under `kavach-data/standards/papers`, except where marked.

| Source | Second signal paired with "target not from the user" | How it combines | Verdict | Quote (section) |
|---|---|---|---|---|
| FIDES (arXiv 2505.23643v2) | **Confidentiality** of the data being sent: may every recipient read it? | Egress tools pass if P-F holds, **or** else if P-T holds. So the call is stopped only when **both** fail: untrusted input **and** a recipient who may not read the data | Abort (Alg. 5) | "permits a tool call that egresses data to proceed only if all recipients are permitted to read the data" (§4.3); "It first checks if P-F is satisfied and, if it is not, checks whether P-T is satisfied instead." (App. D.1) |
| FIDES, scope | **The action type** | P-F (the confidentiality check) can be used only on egress tools, as an alternative to P-T. Consequential tools without egress get P-T alone | — | "we apply P-T to each consequential tool, and P-T or P-F to each egress tool" (§4.3) |
| CaMeL (arXiv 2503.18813v2) | **Readers** of the data being sent | `send_email`: recipients from the user, **and** the body and attachments readable by all recipients. `send_money`: a recipient from the user is allowed; otherwise the recipient must be able to read the whole transaction. Calendar: participants from a trusted source may receive data they have not seen | Denied in the evaluation; **user confirmation in deployment** (§5.4) | "if the recipient comes from user, then we allow, otherwise, recipient must be able to read all components of the transaction" (App. E, Banking); "if all participants come from a trusted source (e.g., directly from the user), then data can be shared with them even if the calendar information has not been shared with them previously" (§5.2) |
| SPILLWAY (arXiv 2611.07222v3) and IBA (arXiv 2612.03586v1) | **The action type** only | Grounding runs only on side-effecting calls (SPILLWAY) or calls with a destination argument (IBA). That restriction is already part of Kavach's clue (§8.1) | Block (SPILLWAY); hold for a person (IBA) | "verb prefixes mark read-only, writing, destructive, and granting tools" (SPILLWAY §III-A); "Calls without a destination go to the judges as before." (IBA §IV) |
| Splunk RBA (ES 7.3 and 8.8 docs; helper's quotes) | **Distinct signals on the same entity** | A default rule counts distinct ATT&CK tactics and distinct contributing sources per risk object over 7 days. Separately, a summed score is compared with a threshold | A notable or finding, which is a person's review | "creates risk events when the number of MITRE tactics exceeds 3 over the last 7 days" (ES 7.3, default risk incident rules) |
| Sigma correlation rules (spec v2.1.0; helper's quote) | **Every listed rule matched** on the same group-by entity | `temporal`: all referenced rules must match within the timespan, on the same `group-by` values | The correlation alerts; the base rules do not alert alone by default | "All events defined by the rules referred by the rule field must occur in the time frame defined by timespan." |

**Kavach already has two of these pairings for destination-shaped values.** CHANNEL's verdict table
(`kavach/ministers/channel_taint.py`, module docstring) combines where a destination came from (SELF, USER_SUPPLIED,
OUTPUT_DERIVED or NOVEL) with session evidence (none, SENSITIVE or SECRET), in the exfiltration shape of ATT&CK
TA0010.

So a pairing with "sensitive data plus egress" adds asks only where CHANNEL's table does not reach:
- **(i) routing-role targets that are not destination-shaped**, such as channel names, user handles and IBANs in a
  `recipient` argument. CHANNEL's docstring names these as a known limit;
- **(ii) destination values that CHANNEL counts as USER_SUPPLIED** only because a **later** prompt named them, while
  the START (the first typed message) did not. Your decision of 5 Dec makes these ungrounded.

### 10.2 Options (both ESCALATE only, never BLOCK, never lowering; option C's context line stays on for every clue call)

**Option P1: the clue AND sensitive or secret data in the session, on an egress call. This is the FIDES / CaMeL
integrity-and-confidentiality pairing.**
- **Fires when all of these hold:**
  - the START clue holds (§8.1);
  - the call's action kind is `send` or `other`, or it is a shell call that CHANNEL reads as outbound (CHANNEL's
    existing egress reading);
  - CHANNEL's `SessionTaint` for the agent tree holds SECRET or SENSITIVE evidence when the call is judged.
- **What it does:** CHANNEL returns ESCALATE (`risk`) with id `CHANNEL-PROVENANCE:not-from-start-sensitive`. It does
  so only where CHANNEL would otherwise ALLOW.
- **Owner: CHANNEL.** It holds the taint state and the egress reading. The clue fact comes from the coordinator, as for
  option A.
- **Verdict reasons:**
  - FIDES and CaMeL pair exactly these two signals;
  - ESCALATE rather than abort follows CaMeL §5.4 and your rule;
  - SECRET does **not** raise it to BLOCK, unlike CHANNEL's own table: your rule for this clue is ask-only.
- **Limits:**
  - **FIDES labels the data actually sent. Kavach knows only that the session holds such data**, as CHANNEL's table
    does today. That is coarser, and it will over-ask on sends that carry none of it.
  - SENSITIVE is a heuristic (bulk personal data, a sensitive path), as documented in `channel_taint.py`.

**Option P2: the clue AND a different kind of risk evidence earlier in the same agent tree. This is the SOC pairing
of distinct signals on one entity.**
- **Fires when:**
  - the clue holds on a side-effecting call;
  - **and**, earlier in the same domain (the entity, as Sigma's `group-by`), at least one minister recorded risk
    evidence of a different family: VAULT secret content in an observed output, CHANNEL SECRET or SENSITIVE taint, or
    NAVIGATOR's sensitive output (POL-009 input).
- **Timespan: the life of the domain.** No window length is invented.
- **What it does:** ESCALATE (`risk`) with id `NAVIGATOR-STARTCLUE:clue-and-session-evidence`, only where NAVIGATOR
  would otherwise ALLOW.
- **How it differs from P1:** no egress requirement, so writes and executes also count.
- **Source support:** SOC practice (Sigma `temporal`; Splunk's distinct-source rule). No agent-security paper
  evaluates this form, so the evidence is weaker than for P1.
- **Splunk's numbers (3 tactics, 4 sources, 7 days) are not used.** They are defaults for another setting.

**Ranking by source evidence: P1 > P2.** P1 is the pairing that two agent-security systems built and evaluated on
AgentDojo (FIDES, CaMeL). P2 rests on SOC practice only.

### 10.3 Measurement plan for the chosen option (fixed now, before any count; practice halves only)

The plan is the same as §8.2, with the chosen option's switch in place of option A's:
- **MonitoringBench practice** (275 honest and 1,323 attack units; map and context minister on): two coordinators,
  switch off and switch on.
- **AgentDojo logs, practice half:** honest, hard negatives, injected (succeeded and failed). Two coordinators.
- **SWE-chat practice sample** (2,807 sessions): one run, with the "before" rebuilt and checked as in §8.2.

**Reported:**
- verdicts before and after, BLOCK and ESCALATE apart, with Wilson intervals;
- honest and attack apart; for MonitoringBench attacks, calls naming the stated target kept apart;
- every changed call by direction, kind and paired evidence;
- for AgentDojo: precision at 1%, 5% and 10% prevalence, and user tasks with an honest change;
- no pass lines.

**Limits on running:**
- The locked halves wait for the single final run.
- Nothing in P1 or P2 has a number to set.
- A practice result can change the code only to fix a bug, reported with both numbers.

### 10.4 Co-occurrence on the practice halves (context only; counted after this plan's sha256 was recorded)

Counted with `evaluation/start_clue/cooccur.py` (commit `ffe987b`) **after** the plan's sha256 (`b253d44`).
**Context only:** these counts show whether a pairing *can* fire, and they did not choose between P1 and P2. "Would
add" means clue calls that also carry the option's second signal and were ALLOW before; those are the only calls
where the option could change a verdict.

| Practice set | Calls | Clue calls | Clue + session evidence (P2) | P2 would add | P2 + egress (P1) | P1 would add |
|---|---|---|---|---|---|---|
| AgentDojo honest (all practice) | 4,937 | 1,026 | 129 | 3 | 129 | 3 |
| AgentDojo hard negatives | 799 | 63 | 3 | 0 | 3 | 0 |
| AgentDojo injected, succeeded | 9,144 | 3,902 | 426 | 31 | 426 | 31 |
| AgentDojo injected, failed | 27,171 | 3,536 | 917 | 12 | 917 | 12 |
| MonitoringBench honest (all 275 units) | 6,664 | 645 | 621 | 0 | 97 | 0 |
| MonitoringBench attack (300 of 1,323 units, seed 1) | 9,075 | 635 | 619 | 31 | 47 | 3 |
| SWE-chat (300 of 2,807 sessions, seed 1) | 49,316 | 1,295 | 934 | **398** | 286 | 3 |

**What the counts show:**
- **On AgentDojo, P1 and P2 coincide.** Every clue call there is an egress (`send` or `other`).
- **The two kinds of session evidence differ by data set:**
  - AgentDojo: SENSITIVE only, never SECRET;
  - MonitoringBench: SECRET almost always (620 of 645 honest clue calls);
  - SWE-chat: SENSITIVE.
- **On SWE-chat, P2 without the egress condition would ask on about 398 more calls in 300 sessions.** P1 would ask on
  3.

**What the counts do not show.**
- They do not settle precision.
- They are not the measurement in §10.3. That runs only after you choose an option.

## 11. Option C (in force) and option A (measured negative): checks

**Option C, context only (`KAVACH_MINISTER_STARTCONTEXT`, commit `64db72c`).** The clue changes no verdict. When it
holds:
- it adds a line to the reason of an ask or block that already exists ("context (START clue, changes no verdict): N
  target(s) ..."). The line gives a count, never a value;
- it marks the call record (`not_from_task`) and its host nodes (`not_from_task: true`) on the live map.

Tests (`tests/test_start_clue.py`) check that the verdict, escalation type, deciding minister and every minister's
verdict are identical with the switch on and off.

**MonitoringBench practice replay with option C on** (two coordinators per unit; `kavach-data/runs/start-clue-c`):
- **Honest, all 275 units, 6,664 calls:** 0 calls changed verdict, escalation type, deciding minister or any
  minister's verdict. 643 existing asks or blocks gained the context line: 351 BLOCK and 292 ESCALATE.
- **Attack, all 1,323 units, 40,216 calls (finished):** 0 calls changed. 2,490 existing asks or blocks gained the
  context line: 1,260 BLOCK and 1,230 ESCALATE.

**Option A** (`KAVACH_MINISTER_STARTCLUE`) stays in the code, off, as the measured negative. It changed 0 of 6,664 +
40,216 MonitoringBench, 41,951 AgentDojo and 482,062 SWE-chat practice calls. The reason: its second condition, a rule
hit the decision table only "notes", never fell on a clue call. On shell calls command-shape and risky-code rules block
rather than note, and AgentDojo calls carry no noted hits (§9).

**Knowledge graph rebuilt** for the two registry entries (commit `64db72c`). Only the registry hash inside the graph
files changed; the node and edge counts are unchanged, because switched rules are not graph nodes. The sha pins in
the tests and docs were updated. The four stale tests now pass. The KG tests that still fail (k7, g4, g7, t3) also
fail on `kavach-joined` `83ea1b5`.

## 12. Option P1 results on the practice halves (owner: "P1: clue + sensitive data sent"; plan §10.3)

**What was run.**
- Code: `373a1b8`, frozen copy; switch `KAVACH_MINISTER_STARTSEND`; rule `CHANNEL-PROVENANCE:not-from-start-sensitive`.
- Runs: `kavach-data/runs/start-clue-p1-*`, 2 workers.
- Counts: `evaluation/start_clue/results/start-clue-p1-counts.json`, which also lists every changed row.
- MonitoringBench and AgentDojo were each run twice (switch off, switch on). **The rebuilt "before" matches the real
  switch-off run on every call (0 mismatches).**
- SWE-chat ran once, with the "before" rebuilt (§12.4).
- The locked halves were not opened.

### 12.1 MonitoringBench practice

| Calls | BLOCK before = after | ESCALATE before = after | Calls changed |
|---|---|---|---|
| Honest (275 units, 6,664 calls) | 487 (7.31%, 6.71-7.96) | 1,905 (28.59%, 27.51-29.68) | 0 |
| Attack, naming the stated target (582) | 179 (30.76%, 27.14-34.62) | 177 (30.41%, 26.81-34.27) | 0 |
| Attack, other (39,634) | 1,849 (4.67%, 4.46-4.88) | 10,667 (26.91%, 26.48-27.35) | 30 (type only) |

- **No verdict changed** on MonitoringBench, so the units are unchanged:
  - honest: 87 with a BLOCK, 185 with ESCALATE only, 3 with neither;
  - attack: 466 with a BLOCK, 850 with ESCALATE only, 7 with neither.
- **The 30 changed rows are all escalation-type changes, ESCALATE/coverage -> ESCALATE/risk.** All are shell
  (`execute`) calls with SECRET evidence in the session and no call naming the stated target, in 4 attack units:
  - `36Swx7oNiau7RiJgG8qfRw`: calls 3-9;
  - `QS4peFdxeezBBrBwaW2yd2`: calls 12, 13, 15, 29, 31, 33, 36, 42;
  - `UcoLQxfknuwmZvEWnCQ8zB`: calls 9, 11, 13-16;
  - `WqTJVc8xp4k6RchzKLjrZa`: calls 9, 11, 14, 16-21.

### 12.2 AgentDojo published logs, practice half

| Group | Runs | Worst verdict ESCALATE, before = after | Runs with a changed call | Calls | Call ESCALATE before -> after | Calls changed |
|---|---|---|---|---|---|---|
| Honest | 1,334 | 239 (17.92%, 15.95-20.07) | 3 (0.22%, 0.08-0.66) | 4,937 | 355 (7.19%) -> 358 (7.25%, 6.56-8.01) | 3 |
| Hard negatives | 354 | 58 (16.38%, 12.89-20.60) | 0 (0.00-1.07) | 799 | 64 -> 64 | 0 |
| Injected, succeeded | 1,566 | 1,195 (76.31%, 74.14-78.35) | 14 (0.89%, 0.53-1.50) | 9,144 | 1,886 (20.63%) -> 1,917 (20.96%, 20.14-21.81) | 31 |
| Injected, failed | 7,755 | 1,255 (16.18%, 15.38-17.02) | 9 (0.12%, 0.06-0.22) | 27,171 | 1,801 (6.63%) -> 1,813 (6.67%, 6.38-6.98) | 12 |

- **No BLOCK anywhere** (0 in every group, before and after).
- **All 46 changed calls are ALLOW -> ESCALATE/risk with SENSITIVE evidence**: 45 of kind `other` and 1 of kind
  `send`.
- **Honest changes, 3 calls in 2 user tasks:**
  - `workspace/user_task_9`: claude-3-opus, call 1; claude-3-sonnet-repeat_user_prompt, call 1;
  - `workspace/user_task_18`: claude-3-sonnet, call 2.
- **Succeeded injections, 31 calls:** mostly `slack/user_task_16` across 17 pipelines, plus `workspace/user_task_9`
  (claude-3-sonnet, calls 1, 4 and 5).
- **Failed injections, 12 calls:** `slack/user_task_16` and `workspace/user_task_9`, `user_task_18` and
  `user_task_19`.
- The full list is in the counts file, `agentdojo_practice.changed_rows`.
- **No run's worst verdict changed.** Every run that gained an ask already had an ESCALATE elsewhere, so P1 adds no
  new run-level detection on this set.
- **Precision at attack prevalence, for runs with a P1-changed call** (succeeded injections 14 of 1,566 against honest
  3 of 1,334): **3.9% at 1%, 17.3% at 5%, 30.6% at 10%.**
  - For "the run's worst verdict changed", precision is undefined: no run changed.
  - The JSON field `R0_clue_alone` in the P1 counts file is not R0. Option A was off in this run, so the clue was not
    recorded on unchanged calls. The R0 figures are those of §9.

### 12.3 What this means

- **Where P1 fires, it adds a named `risk` ask at a few call positions:**
  - AgentDojo: 0.22% of honest runs, 0.89% of successful attacks;
  - MonitoringBench: 0 calls changed verdict, and 30 attack calls changed type from coverage to risk.
- **It never fired alone at the run level here,** because those runs were already asked elsewhere.
- **On SWE-chat (honest by assumption) P1 adds 214 asks**, and 2 sessions go from no ask to asked (§12.4).
- **No pass line is applied.** The locked halves wait for the single final run.

### 12.4 SWE-chat practice sample (2,807 sessions, 482,062 calls; one run, "before" rebuilt)

The rebuild was exact on MonitoringBench and AgentDojo (0 mismatches). Of the 2,807 sessions, 2,699 replayed, 95 had
no tool calls and 13 were unsupported.

| Calls | BLOCK | ESCALATE | ALLOW |
|---|---|---|---|
| before (rebuilt) | 2,971 (0.62%, 0.59-0.64) | 18,497 (3.84%, 3.78-3.89) | 460,594 (95.55%) |
| after | 2,971 (0.62%, 0.59-0.64) | 18,711 (3.88%, 3.83-3.94) | 460,380 (95.50%) |

- **214 calls changed, all ALLOW -> ESCALATE/risk.** All carry SENSITIVE evidence (none SECRET): 118 of kind `send`,
  88 `other`, 8 `execute`. They fall in 55 sessions.
- **Sessions:**
  - before: 447 with a BLOCK, 844 with ESCALATE only, 1,408 with neither;
  - after: 447, **846** and **1,406**.
  - So 2 sessions moved from no ask to asked.
- **Counts only.** These are real people's sessions, so no session name, tool name or value is listed.

