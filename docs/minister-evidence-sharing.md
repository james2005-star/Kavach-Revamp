# Ministers sharing evidence: research and design

Written 2026-12-05 on branch `minister-sharing`, cut from `kavach-joined` at `ea325d3`. **Research and design only.
No code, no measurement.** Section 5 is the measurement plan, written before any measurement.

**Owner idea (5 Dec), in the owner's words:** "if channel is doing it it could give that info to others too, we need
ministers to communicate."

## 0. Summary in plain words

1. Today each minister works out facts on its own and keeps them. CHANNEL knows where each address came from; VAULT
   knows a secret was seen; the live map knows who downloaded which file. The other ministers see only the final vote
   (BLOCK, ESCALATE or ALLOW), never the facts behind it.
2. Published systems share facts, not votes. Blackboard systems (Hearsay-II, EMERALD) post findings on one shared
   board; CaMeL and FIDES attach labels to each value so every check reads the same labels; SIEM tools (Sigma, Splunk,
   Elastic) keep "building block" signals that alert only when combined on the same entity.
3. Design A (ranked first): a **fact sheet** per call, filled before any minister votes, and a **session ledger** per
   agent tree on the map. Facts never depend on votes, so there are no cycles.
4. Design B (ranked second): a **correlation step** after the four votes, reading typed findings that each minister
   publishes. It is cheaper, but a minister still cannot use another minister's fact in its own reasoning.
5. Sharing facts changes no verdict by itself. Each pairing of facts may change a verdict only if it has its own
   published source and its own measured switch. It may ask (ESCALATE) and never lowers a verdict. The START-clue
   pairings P1 and P2 (start-node-clue §10) become two entries on this plumbing.

---

## 1. Published designs for detectors that share evidence

Every reference below was checked with the reference lookup tools (OpenAlex or arXiv). The column "Read" says where
each quote was re-read. When a text could not be opened, that is stated and **no quote is given**.

### 1.1 Blackboard architectures

| Source (checked) | What it says | Quote (section) | Read |
|---|---|---|---|
| Erman, Hayes-Roth, Lesser, Reddy, "The Hearsay-II Speech-Understanding System: Integrating Knowledge to Resolve Uncertainty", ACM Computing Surveys 12(2), 1980, doi 10.1145/356810.356816 (OpenAlex: verified) | Independent knowledge sources (KSs) do not call each other. They write hypotheses on one global board, and a hypothesis written by one KS can trigger another | "Because each KS is an independent condition-action module, KSs communicate through a global database called the blackboard." The blackboard "communicates messages (hypotheses) from one KS that activate other KSs." (Introduction) | Full text (nku.edu copy) |
| Same paper | A KS uses another's data without knowing who made it, and new KSs can be added without changing the others | "one KS can use data created by a previous KS execution without the creator of the data having to know which KS will use the data" (§2.1, compared with BBN's HWIM) | Full text |
| Same paper | The board has levels, and each hypothesis carries a label, a time and a credibility rating | "Each hypothesis resides on the blackboard at one of the levels and bears a defining label" (Introduction) | Full text |
| Nii, "The Blackboard Model of Problem Solving and the Evolution of Blackboard Architectures", AI Magazine 7(2):38-53, 1986, doi 10.1609/aimag.v7i2.537 (lookup: found, 1986) | The standard survey of the blackboard model | **No quote.** The publisher's page returned a bot check, and the text was not read. Cited for existence only | Not read |

### 1.2 Blackboard-style cooperation in intrusion detection

| Source (checked) | What it says | Quote (section) | Read |
|---|---|---|---|
| Porras and Neumann, "EMERALD: Event Monitoring Enabling Responses to Anomalous Live Disturbances", 20th National Information Systems Security Conference, 1997. OpenAlex: partial; its record is dated 2002, the paper is NISSC Oct. 1997 | Monitors subscribe to each other's results. One resolver per monitor receives the reports of several engines. All monitors use one shared format for events and results | "EMERALD client monitors are able to subscribe to receive the analysis results that are produced by server monitors." (§3, before 3.1). The resolver "receives the intrusion and suspicion reports produced by the profiler and signature engines" (§3.5). "The resource object provides a universally applicable syntax for specifying the structure of event records and analysis results." (§3.2) | SRI HTML copy |
| Valeur, Vigna, Kruegel, Kemmerer, "A Comprehensive Approach to Intrusion Detection Alert Correlation", IEEE TDSC 1(3), 2004, doi 10.1109/tdsc.2004.21 (verified) | Correlation is a chain of components. Normalisation and preprocessing come first, so that every component sees the same fields. Fusion joins independent detections of the same event by different sensors | A preprocessing component "augments the normalized alerts so that all required alert attributes (such as start-time, end-time, source, and target of the attack) are assigned meaningful values" (§2). "The goal of the alert fusion component is to combine alerts that represent the independent detection of the same attack occurrence by different intrusion detection systems." (§4.5). "Alerts that are correlated by one component of our framework are used as input by the next component." (§2) | Full text (author PDF) |
| Ning, Cui, Reeves, "Constructing attack scenarios through correlation of intrusion alerts", ACM CCS 2002, doi 10.1145/586110.586144 (verified) | Alerts are correlated when the *consequence* of an earlier alert matches the *prerequisite* of a later one | Paper text not reachable (ACM 403; NCSU host refused). The method is quoted from the same group's follow-up below | Via follow-up |
| Ning, Xu, Healey, St. Amant, "Building Attack Scenarios through Integration of Complementary Alert Correlation Methods", NDSS 2004 (verified) | Its §2 restates the 2002 method | "correlate detected attacks (i.e., alerts) by matching the consequences of previous alerts to the prerequisites of later ones" (§2). The relation exists "if an earlier hyper-alert contributes to the prerequisite of a later one" (§2) | Full text |
| Debar, Curry, Feinstein, "The Intrusion Detection Message Exchange Format (IDMEF)", RFC 4765, March 2007 | A common message format, so different analysers can share alerts: source, target, classification, additional data | Purpose: "to define data formats and exchange procedures for sharing information of interest to intrusion detection and response systems" (Abstract). Alert fields: Source "The source(s) of the event(s) leading up to the alert"; AdditionalData "Information included by the analyzer that does not fit into the data model" (§4.2.2) | rfc-editor.org |

**What this gives Kavach:**
- **One shared record with fixed fields**, filled before anything correlates (Valeur §2 preprocessing; EMERALD §3.2;
  IDMEF).
- **Writers that do not know their readers** (Hearsay-II §2.1).
- **Correlation as its own named step**, separate from detection (Valeur; EMERALD's resolver; Ning).

### 1.3 Value labels shared by every check (information flow)

| Source (checked) | What it says | Quote (section) | Read |
|---|---|---|---|
| CaMeL, Debenedetti et al., arXiv 2503.18813v2 | Every value carries tags: where it came from and who may read it. Every security policy reads the same tags | "Capabilities consist of tags assigned to each individual value that describe control and data-flow relationships. For example, capabilities can describe the provenance of a piece of data and who can read it." "The current implementation of CaMeL tags data with information on data provenance and a set of allowed readers." (§5.3) | Saved text `kavach-data/standards/papers/camel.txt` |
| CaMeL, same section | Provenance has a fixed vocabulary: the user, CaMeL itself, or a named tool, plus an "inner source" inside a tool | "Data provenance is tagged as coming from the User (...), from CaMeL (...), or from a given tool (identified with a unique identifier)." "the read_email tool tags the sender of a given email as an inner source" (§5.3) | Saved text |
| FIDES, arXiv 2505.23643v2 | Every piece of data has a confidentiality label and an integrity label from a lattice. Labels are attached in tool results and carried along. Policies are predicates over the labels | "We assign labels from a set L to all pieces of data in the system." "we add a metadata field to every node in a tool result tree to store that node's label" (§4.1) | Saved text `fides.txt` |
| Denning, "A lattice model of secure information flow", CACM 19(5), 1976, doi 10.1145/360051.360056 (verified) | The origin of label lattices that FIDES cites as common practice | Cited for the lattice; not re-read here | Not re-read |
| Sekar, "An Efficient Black-box Technique for Defeating Web Application Attacks", NDSS 2009 (already Kavach's source for `named_by_user` and OUTPUT_DERIVED) | Taint by matching values. This is how CHANNEL already decides value origin | Already quoted in `channel_taint.py` (`_classify_destination_value`, "d = 0") | Saved text `sekar2009.txt` |

**What this gives Kavach:** a value's origin is a label on the value. It is not a private conclusion of the one checker
that computed it. In CaMeL and FIDES **every** policy reads it.

### 1.4 SIEM correlation: signals that do not alert on their own

| Source | What it says | Quote (section) | Read |
|---|---|---|---|
| Sigma Correlation Rules Specification v2.1.0 (saved copy `kavach-data/standards/multistep-sources/sigma-specification/specification/sigma-correlation-rules-specification.md`) | A correlation rule names base rules and a `group-by` entity. By default only the correlation alerts. Single hits can be kept at low severity | `temporal`: "All events defined by the rules referred by the rule field must occur in the time frame defined by timespan. The values of fields defined in group-by must all have the same value (e.g. the same host or user)." (Correlation Types, Temporal Proximity). `generate`: "defines if the rules referred from the correlation rule should be converted as stand-alone rules or if only the correlation query should be generated (default)." (Generate). Level: "This allows to give single event hits a low or informational severity and increasing this to higher levels in case of correlating appearances of events." (Level) | Saved copy |
| Splunk Enterprise Security 7.2, "How to create risk notables" (help.splunk.com) | Risk rules only record risk. A separate rule raises a notable from many risk events on one risk object | "Risk rules are correlation searches that generate risk." "A risk incident rule is a correlation search that generates a risk notable." Risk incident rules "use an aggregation of events impacting a single risk object to generate risk notables." | help.splunk.com, ES 7.2 |
| Splunk ES 7.3, "Default risk incident rules" | Counts distinct ATT&CK tactics and distinct sources for one object | "creates risk events when the number of MITRE tactics exceeds 3 over the last 7 days"; its search uses `dc(source) as source_count` and `where mitre_tactic_id_count >= 3 and source_count >= 4` | help.splunk.com, ES 7.3 |
| Elastic, "About building block rules" (elastic.co docs) | Building-block alerts are hidden by default and are read by other rules | "A building block rule creates alerts that the Alerts table hides by default." Under "Use building block alerts in another rule": "create a rule that searches the alerts index instead of your event indices" | elastic.co |
| Elastic detection-rules repository (saved copy) | 148 rules in `rules_building_block/`, each with `building_block_type = "default"` | Example file `discovery_win_network_connections.toml` | Saved copy |

**What this gives Kavach:**
- Kavach's "noted" cells (`kavach/decision.py`) are already building blocks.
- The missing piece is a place where noted hits and other facts can be **found again** by a correlation rule, keyed on
  an entity: the agent tree, or the value.
- **Splunk's numbers (3 tactics, 4 sources, 7 days, score 100) are defaults for another setting and are not used.**

### 1.5 Agent guardrail systems with several checkers

| System (checked) | Do checkers share state? | Quote (section) | Read |
|---|---|---|---|
| Invariant guardrails (github.com/invariantlabs-ai/invariant, README; NAVIGATOR already runs its local policy engine) | **Yes, through the shared trace.** One rule matches several tool calls joined by the flow operator `->`, and calls detectors inside its condition | `(call: ToolCall) -> (call2: ToolCall)` with comment "# detect flows between tools"; a detector in a condition: `prompt_injection(output.content, threshold=0.7)` (README examples) | GitHub README |
| AgentSpec, arXiv 2503.18666v3 (ICSE 2026, doi 10.1145/3744916.3764546) | **Partly.** Predicates read the current state and the trajectory, and rules reuse common predicates. There is no shared fact store between rules | A rule is "a three-tuple r=(ηr,𝒫r,ℰr)" (§3.3). "some rules share common predicates (e.g., copying sensitive files [ID #4] and listing sensitive files [ID #5]), enabling parts of these rules to be reused" (§5.4). Enforcement includes `user_inspection`: "the agent prompts the user to inspect the current state and confirm" (§3.2) | arXiv HTML |
| LlamaFirewall, arXiv 2505.03574v1 | **No.** Scanners run side by side under one policy engine. The only coupling described is a pre-scan of one scanner's input by another | "LlamaFirewall incorporates these guardrails into a unified policy engine." (§1). In the evaluation, "A trace is marked as flagged if either scanner detects a security violation at any point" (§4.3.1). AlignmentCheck reads the "User Goal", a "Trace" and the "Selected Action" (App. C.1.1); it is an LLM judge, which Kavach may not use for a verdict | arXiv HTML |
| CaMeL and FIDES (§1.3) | **Yes, through value labels** read by every policy | above | Saved texts |

**Not covered here:** NeMo Guardrails, Progent, AgentSentry and other systems were not read for this note.

---

## 2. Kavach's actual code (`kavach-joined` at `ea325d3`)

### 2.1 How evidence moves today

There are four channels:

1. **Coordinator facts in `call.context`, under keys it owns.** It strips any copy the caller sent. All of these are in
   `kavach/coordinator.py`:
   - `_with_channel_reading`: the live map's reading of the call, for CHANNEL only;
   - `_with_written_scripts`: script content, `_downloaded_temp_runs`, the map's download facts, and the AN0166 facts,
     for EXECUTOR;
   - `_same_file`: the AN2078 facts, for CHANNEL;
   - `_with_whole_file`: the Reader.

   Each fact is wired to **one** reader.
2. **`prior_results` on calls.** Only NAVIGATOR receives the others' results (`check_with_context`, `_run_all`). It
   uses them as **verdict strings**:
   - `navigator2/core.py` builds `legacy_verdicts = {name: r.verdict}`;
   - `provenance.compute_label` turns "VAULT not ALLOW" into SECRET and "CHANNEL BLOCK" into PRIVATE.

   So a VAULT *ESCALATE* (an AI candidate, or a secret in a doc being written) becomes a SECRET label. The fact behind
   it is not read.
3. **`prior_results` on observations.** In `_observe_all`, each minister's `observe` sees the earlier ministers'
   results in fixed order. CHANNEL and NAVIGATOR read **VAULT's BLOCK** on a tool output as secret evidence. This is
   the only working fact handover between ministers today, and it again goes through a verdict.
4. **Per-domain state kept inside each minister:**
   - CHANNEL `SessionTaint` and `SessionProvenance`;
   - NAVIGATOR's ledger and contract;
   - the coordinator's `WrittenFiles`;
   - the live map.

   None of it can be read across ministers.

**Two facts show the gap:**
- **A promised interface that was never wired.** `channel_taint.ProvenanceRecord` says: "NAVIGATOR consumes this
  READ-ONLY to make authorization decisions". On `ea325d3`, no code outside `channel.py` reads `prov_records`.
- **Two readers of the same thing.** NAVIGATOR re-extracts destinations with its own heuristic
  (`navigator2/evidence.py` `extract_destinations`): "not a replacement for CHANNEL's own destination analysis". So the
  two ministers can disagree on what the destinations of one call are.

### 2.2 Facts each minister computes that others could use

| Fact | Computed by (file, function) | Granularity | Used today by | Who else could use it |
|---|---|---|---|---|
| **Value origin**: SELF / USER_SUPPLIED / OUTPUT_DERIVED / NOVEL, plus the attributed tool and turn | CHANNEL, `channel_taint._classify_destination_value`, `check_provenance` → `ProvenanceRecord` | per destination value, per call | CHANNEL only | NAVIGATOR (POL-001 compares with `approved_destinations`, but re-reads destinations itself); the START clue (its "grounded" test duplicates this with START plus read outputs) |
| **Host named by the person** | CHANNEL, `named_by_user`, `host_not_in_request`, `named_host_escalation` | per host, per call | CHANNEL only | EXECUTOR (the host a downloaded file came from: was it named?) |
| **Destinations of the call** (connection, recipient, staged; or "noted" text) | CHANNEL with the live map, `channel_reading.for_call` / `select` | per call | CHANNEL only | NAVIGATOR (its own `extract_destinations` duplicates this) |
| **Session evidence**: SECRET / SENSITIVE, with source tool and rule id | CHANNEL, `SessionTaint` (`mark_secret`, `mark_sensitive`) | per agent tree | CHANNEL; `summary()` reports SECRET only | NAVIGATOR (POL-009 rebuilds its own from VAULT BLOCK); START-clue P1 and P2 (start-node-clue §10.2) |
| **Secret value seen in observed content**: rule names, where | VAULT `observe` → `VAULT-CONTENT:*` | per observation | CHANNEL and NAVIGATOR, **as VAULT's BLOCK verdict** | — (already shared, as a verdict) |
| **Secret value in the call's arguments**, or a noted vault hit | VAULT `check`, `diagnostics["notes"]` | per call | the Speaker (verdict); NAVIGATOR (verdict string only) | NAVIGATOR labels (the fact instead of the verdict) |
| **Noted rule hits** (decision-table `None` cells) | VAULT and EXECUTOR `diagnostics["notes"]` (`prefilters.check_vault/check_executor`) | per call | nobody (diagnostics only) | any correlation rule: these are Kavach's building blocks (§1.4) |
| **Download facts**: path → who fetched it, from which host, status | live map `LiveMapper.downloads`; else `written_files` | per agent tree | EXECUTOR (AN0993, AN0166), through the coordinator | CHANNEL (a later upload of that file); NAVIGATOR |
| **Files read in the tree** | live map `files_read` | per agent tree | CHANNEL (AN2078) | EXECUTOR (running a file that was read from outside) |
| **Staged hosts in a carrier file** | live map `staged` | per agent tree | CHANNEL (`channel_reading`) | EXECUTOR |
| **Action kind**: read / write / edit / execute / send / other; autorun; workspace side | coordinator, `actionkind.classify` | per call | the decision table; the START clue | already shared (it is in the `Decision`) |
| **The START clue**: targets not in the first message or an earlier read output | coordinator, `start_clue.StartClues.clue` (**branch `start-node-clue` only, not on `ea325d3`**) | per call | option C: a context line; option A (off): NAVIGATOR | CHANNEL (P1), NAVIGATOR (P2) |
| **Context-minister label findings** (Tether and SLEUTH trackers) | `kavach/context/taint.py` `LabelTracker`, run **after** the decision | per agent tree | nobody ("No minister reads them", `context/minister.py`) | an owner decision (§6), because it is advise-only by design |
| **AI tool role** (`reads_private_data`, `sends_externally`) | CHANNEL `_unknown_tool` (opt-in AI) | per call | CHANNEL | **must not be shared into any verdict-changing pairing.** It is a model's reading, and no AI may cast a verdict |

### 2.3 Why the START-clue pairing found nothing (start-node-clue §9)

Option A needed "a rule hit the decision table only notes" on the **same call** as the clue. The decision table rules
that out on most calls the clue looks at:
- On `execute`, the command-shape and risky-code rows are BLOCK, not noted.
- The only noted cell on `execute` is a read-only credential path inside the workspace.
- AgentDojo send and other calls carried no note at all in a sample of 3,830 calls (start-node-clue §9).

So the clue and its partner sit on different action kinds. **The pairing failed because the only evidence a second
minister could reach was its "noted" diagnostics.** The facts that do exist on those calls are not reachable:
- CHANNEL's SECRET or SENSITIVE session evidence;
- CHANNEL's value origin;
- the download source.

This is the owner's point: CHANNEL computes them, and nobody else can see them.

The other helper's §10 picks the pairings from sources:
- **P1**: clue AND sensitive data on egress (FIDES and CaMeL);
- **P2**: clue AND a different evidence family earlier in the tree (Sigma and Splunk).

Its §10.4 co-occurrence counts were **not yet filled in** when this note was written (head `ffe987b`). **This note
does not repeat that pairing research.** It supplies the shared facts that P1 and P2 need, so that neither has to be
wired as a one-off key.

---

## 3. A shared evidence record

### 3.1 Per call: the fact sheet

One record per proposed call. It is built by the coordinator, under the domain lock, after normalisation and action
kind and **before any minister votes**. It follows Valeur's preprocessing (§1.2): every reader sees the same fields,
filled once.

| Field | Content | Written by | Read by (today's readers, then possible) |
|---|---|---|---|
| `action` | kind, autorun, workspace side | coordinator (`actionkind`) | decision table; all |
| `destinations[]` | each value: type, role (connection / recipient / staged / noted), host, **origin** (SELF / USER_SUPPLIED / OUTPUT_DERIVED / NOVEL), attributed tool, turn, `named_by_user` | CHANNEL fact function (the current `channel_reading` + `_classify_destination_value`, split out of the vote) | CHANNEL vote; NAVIGATOR (in place of `extract_destinations`); clue pairings |
| `targets_not_from_start` | count and kinds; values held only in memory, never logged | coordinator (`start_clue`) | P1 and P2 (start-node-clue §10.2) |
| `downloads_run[]` | path, fetched_by, host, status, source (map or record) | coordinator (today's `_temp_runs`, `_download_runs`) | EXECUTOR vote; others |
| `same_file_sent` | files, hosts (AN2078) | coordinator (`_same_file`) | CHANNEL vote; others |
| `secret_in_arguments` | rule names only, never values | VAULT fact function (the `prefilters.check_vault` scan, split out) | VAULT vote; NAVIGATOR labels |
| `noted[]` | rule id, row, cell, minister | VAULT and EXECUTOR fact functions (today's `diagnostics["notes"]`) | correlation rules |
| `level` per fact | `deterministic`, or `ai-evidence` | the writer | the correlation step refuses `ai-evidence` facts for any verdict-changing rule |

Every entry also carries its writer and a source tag (`rule_registry.source_tag`), as a hypothesis does on the Hearsay
blackboard (label, credibility) and as an IDMEF alert does (Classification, AdditionalData).

### 3.2 Per agent tree: the session ledger (on the map)

One append-only ledger per domain. It is keyed by the domain id, which is the "risk object" in Splunk's words and the
`group-by` value in Sigma's.

- **What an entry holds:** call or observation index, family, fact, writer, rule id.
- **Families:** `secret-seen`, `sensitive-seen`, `download`, `read-file`, `noted:<row>`, `not-from-start`,
  `escalated:<minister>`.
- **When it is written:**
  - the call's entries are written **after** the decision, from the fact sheet and the decision, as the live map and
    CHANNEL's `tool_output` are written today;
  - observation entries are written from `_observe_all`: VAULT secret-seen, CHANNEL sensitive-seen.
- **Who reads it:** fact functions and correlation rules, for **earlier** entries only.
- **Where it lives:**
  - It is the existing per-domain state, made readable: CHANNEL `SessionTaint`, NAVIGATOR's ledger, the coordinator's
    `WrittenFiles`.
  - It is mirrored onto the live map so the person can see it.
  - With the map off or incomplete, the coordinator's own copy is read, as `_temp_runs` already does (NIST SP 800-53
    SC-24, "Fail in Known State", already cited there).
- **Merging:** it merges on a late parent link exactly as `merge_domain` does today. Evidence only grows ("Linking can
  only merge state (stricter), never split it", `kavach/agents.py`).

### 3.3 Order that avoids cycles

The order uses two levels, like Hearsay-II's levelled board (§1.1):

```
level 0  inputs        the call as sent, normalised; action kind; ledger entries from EARLIER events
level 1  facts         coordinator readers and each minister's fact function
                       read: level 0 only.  write: the fact sheet.  never read a vote.
level 2  votes         VAULT, EXECUTOR, CHANNEL in parallel, then NAVIGATOR
                       read: the fact sheet plus their own state.  never write facts.
level 3  correlation   (design B, or design A's pairing rules) read: fact sheet, votes, ledger
level 4  Speaker       unchanged (kavach/speaker.py)
after    ledger write  entries for THIS call; read only by LATER calls
```

**Rules that keep the order:**
- A fact function never reads a vote. That removes today's verdict-to-label loop (`compute_label`) from the fact
  level.
- A fact never reads a fact of the same call written by another fact function. Each fact function reads level 0 only,
  so the fact functions can run in any order or in parallel with the same result.
- A ledger entry for a call is written after its decision, so no call reads its own entries.
- Observations keep their fixed minister order (`_observe_all`), which is already acyclic.

---

## 4. Designs, ranked by source evidence

### Design A: fact sheet before the votes, and a session ledger (blackboard plus value labels)

**What it is:** §3 in full. Ministers split into a fact function (pure) and a vote. Votes read the fact sheet. The
pairing rules sit in one table (`correlation` rows in the rule registry), each with:
- its own sources;
- an owning minister, for attribution;
- its own switch.

**Source evidence (strongest first):**
- **CaMeL §5.3 and FIDES §4.1.** Provenance and readers are labels on values, and every policy reads the same labels.
  Both systems were built and evaluated on AgentDojo, the same problem as Kavach's.
- **Hearsay-II and EMERALD.** One shared board and one shared result format, with writers who do not know their
  readers.
- **Valeur §2.** Normalise and fill the shared fields before correlating.

**Cross-minister pairings this makes possible.** Each one needs its **own** published source and its own measured
switch before it may change a verdict. Until then the pairing is information only.

| # | Pairing | Status of its source | Verdict if adopted |
|---|---|---|---|
| A1 | START clue AND session SECRET or SENSITIVE, on egress (= start-node-clue §10.2 **P1**) | FIDES §4.3, App. D.1; CaMeL App. E (quoted in start-node-clue §10.1) | ESCALATE only (owner rule for the clue) |
| A2 | START clue AND an earlier ledger entry of a different family (= §10.2 **P2**) | Sigma `temporal` with `group-by`; Splunk distinct sources (§1.4) | ESCALATE only |
| A3 | Run of a downloaded file AND the download host was **not** named by the person | **No source found yet.** AN0166 and CAR-2013-05-005 state the run, not the host's origin | information only |
| A4 | NAVIGATOR labels from **facts** (`secret_in_arguments`, `secret-seen`) instead of from verdict strings | FIDES §4.1 (labels come from data). This **can change verdicts both ways**: a VAULT AI-candidate ESCALATE would stop meaning SECRET | needs its own plan and owner decision (§6) |
| A5 | NAVIGATOR POL-001 reads CHANNEL's `destinations[]` instead of its own regex | none needed as a rule; it is one reader instead of two. It may still change verdicts | needs its own plan |
| A6 | Upload of a file that a download put in the tree (download facts read by CHANNEL) | **No source found yet** | information only |

**Verdict limits (all pairings):**
- A shared fact alone is never a verdict.
- A pairing only adds: it turns an ALLOW into an ESCALATE and never lowers anything.
- BLOCK stays reachable only through registry rules with a verified source, as `decision.py` and
  `tests/test_rule_registry.py` require today. No pairing gives BLOCK unless its source states a block and the owner
  approves it separately.
- Facts with `level: ai-evidence` cannot enter any pairing that changes a verdict.
- With the map off or incomplete, a pairing that needs a map fact is silent, as `host-not-in-request` is today.

**How it fixes the START-clue pairing problem.** The clue no longer needs a "noted" hit on the same call:
- P1 reads `destinations[]` (egress) and session evidence from the ledger on the very call where the clue fires;
- P2 reads earlier ledger entries in the same tree.

Both are lookups on the shared record, not new private keys. Whether they **fire** is for §10.3's measurement, not
this note.

**Cost (no numbers measured):**
- Every minister is refactored into a fact function and a vote. That is a large change to `channel.py` and
  `channel_taint.py` (vote and facts are interleaved today) and smaller ones to VAULT and EXECUTOR.
- The coordinator gains a fact level before `_run_all`. Some work CHANNEL does today in parallel moves into a step
  that comes before all votes, so the time per call may change. It is measured (§5), not guessed.
- One schema and its tests are added, and the KG is rebuilt if registry rows are added.
- **Risk:** the refactor itself may change verdicts by accident. §5 step 0 checks this.

### Design B: correlation step after the votes (SIEM and IDS correlator)

**What it is:**
- Ministers stay as they are, but each also publishes **typed findings** in its result: a fixed schema in
  `MinisterResult.diagnostics["findings"]`, holding the facts of §3.1 that it computed anyway.
- A **correlation step** runs after the four votes and before the Speaker. It reads:
  - the four results' findings;
  - the session ledger (as in §3.2, written after the decision).
- It applies correlation rules, each with a source and a switch.
- Its output is one extra result (`CORRELATION`, or NAVIGATOR's if the owner prefers no new minister name). It can add
  an ESCALATE.

**Source evidence:**
- **Valeur §2 and §4.5.** Alerts from several sensors are fused and correlated by later components.
- **Ning 2002 (via Ning et al. 2004 §2).** The consequence of an earlier alert is matched to the prerequisite of a
  later one.
- **EMERALD §3.5.** A resolver receives the reports of the profiler and signature engines.
- **Sigma correlation, Splunk risk incident rules, Elastic building blocks (§1.4).**
- **LlamaFirewall §1.** One policy engine over separate scanners.

These are network IDS and SIEM sources. No agent-security paper evaluates this form. That is why B ranks second.

**Pairings possible:**
- A1 and A2 (P1 and P2), because they read only facts and ledger entries.
- **A4, A5 and the "a minister uses another's fact in its own vote" cases are not possible**, because votes are already
  cast before the correlation step runs.

**Verdict limits:** the same as A. In addition, the correlation step can only add an ESCALATE. It cannot change
another minister's result.

**How it fixes the START-clue problem:** the same lookups as A1 and A2, done after the votes.
- **Gain:** the clue never has to be handed to NAVIGATOR through a private context key.
- **Loss:** CHANNEL itself never learns the clue.

**Cost (no numbers measured):**
- Smaller than A: a findings schema, publishing what the ministers compute already, one new step, and the ledger.
- No change to how existing votes are made, so the step-0 equivalence check (§5) should be simpler.
- **Risk:** some facts are computed only on certain paths inside a minister. For example, CHANNEL stops early on a
  BLOCK. So the findings are incomplete unless each minister always computes and publishes them. §5 step 1 counts how
  often each finding is missing.

### Ranking

**A > B by source evidence.**
- A follows what CaMeL and FIDES built and evaluated for agent tool calls: labels on values, read by every check.
- B rests on network IDS and SIEM practice, which is long established but in another setting.

**B is the cheaper first step, and B's findings schema and ledger are reused unchanged by A.** So building B first and
moving to A later wastes nothing. This is an observation, not a recommendation of an order. The owner decides (§6).

---

## 5. Measurement plan (written before any measurement)

The plan follows the practice of `docs/joined-final-measurement-plan.md` and start-node-clue §8.2 and §10.3. Its
sha256 is to be recorded in a commit **before** any count.

**Data, practice halves only:**
- MonitoringBench practice: 275 honest and 1,323 attack units, with the map and the context minister on;
- AgentDojo published logs, practice half: honest, hard negatives, injected (succeeded and failed apart);
- the SWE-chat practice sample (2,807 sessions).

**The locked halves are run once, at the end, with every switch and rule fixed beforehand.**

**Steps:**
0. **Plumbing equivalence.** The chosen design is on, with **no** pairing rule switched on. It is compared call by call
   with the switch-off run, and every mismatch in verdict, escalation type or `decided_by` is reported.
   - A mismatch is a bug: it is fixed and reported with both numbers.
   - It is never tuned away.
1. **Fact coverage (context only).** For each fact of §3.1 and each action kind, count the calls carrying it, by
   dataset and by honest or attack.
   - For design B, also count the calls where a minister's path skipped computing the fact.
   - These counts choose nothing.
2. **Each sourced pairing alone, behind its own switch** (A1 and A2 first, the measurement itself owned by
   start-node-clue §10.3 so it is not run twice):
   - verdicts before and after, **BLOCK and ESCALATE reported apart**, with 95% Wilson intervals;
   - honest and attack apart; MonitoringBench attacks that name the stated target kept apart;
   - units, runs and sessions with any change;
   - every changed call listed by direction, action kind and the facts that fired;
   - AgentDojo precision at 1%, 5% and 10% attack prevalence;
   - user tasks with an honest change.
3. **Time per call.** Median and 95th percentile of `Coordinator.evaluate`, before and after, on one fixed machine,
   with the machine load reported. A latency test that is sensitive to load (as `test_tier2_resolver` is) is reported,
   not retried until it passes.
4. **Final locked run, once.** It uses the switches the owner chose after steps 0-3, with the same reports.

**Rules:**
- **No pass lines.** Nothing is declared good or bad by a threshold set here.
- A practice result may change code only to fix a bug, and it is reported.
- No pairing is chosen, kept or dropped because of its practice numbers alone. A pairing without a source does not
  enter step 2 at all.

---

## 6. Decisions for the owner

1. **Which design, if any:** A (fact sheet and ledger), B (correlation step and ledger), or B now and A later.
2. **Which facts may be shared.** Proposed: deterministic facts only. `ai-evidence` facts (CHANNEL `ai_tool_role`,
   VAULT AI candidates) are excluded from every verdict-changing pairing.
3. **Whose words count as "the person's" in a shared `named_by_user` and START.** CHANNEL today trusts every
   `UserPromptSubmit`, but scheduled tasks and sub-agent reports fire that event too (start-node-clue §2.4). A shared
   fact spreads that choice to every reader.
4. **NAVIGATOR labels from facts instead of verdict strings (A4),** and **POL-001 reading CHANNEL's destinations
   (A5).** Both can change verdicts in either direction, so each needs its own plan.
5. **The context minister's findings.** Keep them advise-only and off the ledger (as now), or post them to the ledger
   as information.
6. **Who owns a pairing rule's verdict.** A named minister (NAVIGATOR for P2, CHANNEL for P1, as §10.2 proposes), or a
   new correlation result. The Speaker and `MINISTER_NAMES` would need changing for a new name.
7. **The ledger with the map off.** Proposed: the coordinator keeps the ledger and mirrors it to the map, so pairings
   behave the same with the map off (SC-24). The alternative is pairings that are silent with the map off.

## 7. Limits of this note

- Nii (1986) was not read: the publisher's page answered with a bot check. Ning et al. (2002) was not read directly; its
  method is quoted from Ning et al. (2004) §2. Denning (1976) was checked but not re-read.
- The Splunk quotes are from ES 7.2 and 7.3 pages; ES 8 renames some terms.
- For Invariant, the README was read, not the full documentation.
- NeMo Guardrails, Progent, AgentSentry and other agent guardrail systems were not covered.
- No count was made. Whether any pairing fires on Kavach's data is unknown until §5 runs.
- The START clue code exists only on branch `start-node-clue`, not on `ea325d3`.

## 8. References checked for this note

| Reference | How checked |
|---|---|
| Erman et al. 1980, doi 10.1145/356810.356816 | OpenAlex verified; full text read |
| Nii 1986, doi 10.1609/aimag.v7i2.537 | DOI lookup found (AI Magazine 7(2), 1986); text not read |
| Porras and Neumann 1997, EMERALD | OpenAlex partial (record dated 2002); SRI HTML read |
| Valeur et al. 2004, doi 10.1109/tdsc.2004.21 | OpenAlex verified; full text read |
| Ning, Cui, Reeves 2002, doi 10.1145/586110.586144 | OpenAlex verified; text not reachable |
| Ning, Xu, Healey, St. Amant 2004 (NDSS) | OpenAlex verified; full text read |
| Debar et al., RFC 4765, 2007 | rfc-editor.org read |
| Debenedetti et al., CaMeL, arXiv 2503.18813v2 | saved text read (registered in `SOURCES.json`) |
| FIDES, arXiv 2505.23643v2 | saved text read |
| Denning 1976, doi 10.1145/360051.360056 | OpenAlex verified; not re-read |
| Sekar 2009 (NDSS) | saved text (existing Kavach source) |
| AgentSpec, arXiv 2503.18666v3 | arXiv verified (title); HTML read |
| LlamaFirewall, arXiv 2505.03574v1 | arXiv verified (title); HTML read |
| Invariant guardrails README | GitHub read |
| Sigma correlation spec v2.1.0 | saved copy read |
| Splunk ES 7.2 "How to create risk notables"; ES 7.3 "Default risk incident rules" | help.splunk.com read |
| Elastic "About building block rules"; detection-rules repository | elastic.co read; saved copy |
| start-node-clue design §2, §9, §10 (head `ffe987b`) | read from branch `start-node-clue` |

---

## 9. Owner decisions (5 Dec) and the Step 0 build specification (fixed before any code or count)

### 9.1 Decisions

| # (§6) | Decision | Source of the decision |
|---|---|---|
| 1 | **Design A: fact sheet first.** | owner: "A: fact sheet first" |
| 2 | **Rules-only facts.** A fact computed with AI evidence (`level: ai-evidence`, e.g. CHANNEL `ai_tool_role`, VAULT AI candidates) never enters anything that can change a verdict. | owner: "Yes, rules-only facts" |
| 3 | The shared START and "named by the person" facts come from **the root session's first typed prompt only** (or, when a call comes before any prompt, that root call's `user_instruction`, as decided for START). Scheduled tasks, sub-agent reports, linked child sessions and other sessions are never "the person's words". CHANNEL's own vote keeps its current `user_texts` (every prompt) in Step 0, so no verdict changes. | default set by the coordinator, recorded as such |
| 4 | **A4 and A5 are not built now.** Each changes verdicts and needs its own plan. **Open bug recorded:** NAVIGATOR POL-001 extracts destinations with its own regex (`navigator2/evidence.py` `extract_destinations`), and this can disagree with CHANNEL's reading of the same call. Step 0 counts the calls where the two fact functions disagree (information only). | default set by the coordinator |
| 5 | Context-minister findings go on the session ledger **as information only** (`level: information`); no pairing rule may read them. | default set by the coordinator |
| 6 | A pairing rule's verdict is owned by the minister its source points to: **CHANNEL for P1, NAVIGATOR for P2.** | default set by the coordinator |
| 7 | **The ledger is kept by the coordinator and mirrored to the map**, so pairings still work with the map off. | default set by the coordinator |

### 9.2 What Step 0 builds (structural only; no pairing rule)

- `kavach/facts.py`: `Fact`, `FactSheet`, `SessionLedger`, `LedgerView`, `build_sheet`, `require_rules_only`, and an
  empty `PAIRING_RULES`. Switch `KAVACH_FACT_SHEET`, **off by default**. Off: the coordinator runs exactly today's
  path.
- **Fact functions**, signature `(call, action, ledger_view)`. They get no vote and no fact sheet, so they cannot read a
  vote or another same-call fact. They read only:
  - the call as the ministers see it;
  - the action kind;
  - their own minister's state, read-only;
  - ledger entries from earlier events.

  The fact functions are:
  - **VAULT:** the rule scan (`prefilters.check_vault`), its noted hits, and secret hits in a document write. VAULT's
    vote reads them.
  - **EXECUTOR:** the rule scan (`prefilters.check_executor`), its noted hits, and the path scan (`fs_rules.check`).
    EXECUTOR's vote reads them; deobfuscation, CARE and AI stay in the vote.
  - **CHANNEL:** destination values with the shared origin of §9.1 (3): SELF, START, OUTPUT_DERIVED, OTHER_PROMPT or
    NOVEL. Also the session evidence (SECRET or SENSITIVE). CHANNEL's vote is not changed in Step 0: its own origin
    rule differs from §9.1 (3), so reading the shared fact would change verdicts.
  - **NAVIGATOR:** its own destinations and the artifacts read and written (for the A5 count). Its vote is unchanged.
  - **The coordinator:** action kind, downloaded files run (AN0993 and AN0166 facts), and same-file-read-then-sent
    (AN2078).
- **Ordering:**
  - the fact functions run in parallel;
  - a fact function that raises is recorded as a `fact-failure` fact, and that minister's vote then computes for
    itself, as today;
  - the votes run as today.
- **The ledger:**
  - entries for a call are written **after** its decision, and entries for an observation after its results;
  - families: `noted:<minister>`, `blocked:<minister>`, `escalated:<minister>`, `download-run`, `dest-origin:<origin>`,
    `secret-seen`, `sensitive-seen`, `secret-candidate` (ai-evidence), `context:<kind>` (information);
  - it merges on a late parent link;
  - it is mirrored to the live map when the map is on (`LiveMapper.on_ledger`).
- **Tests** (`tests/test_fact_sheet.py`):
  - fact functions are pure: minister state is unchanged, and two runs in any order give the same sheet;
  - fact functions take no vote or sheet argument;
  - the ledger is read only by later calls;
  - `require_rules_only` refuses ai-evidence and information facts;
  - the switch off gives today's results;
  - the switch on gives the same results on the existing minister tests.

### 9.3 Step 0 measurement (amends §5 steps 0 and 3)

- **Before:** a frozen copy of `ea325d3`. **After:** a frozen copy of this branch's Step 0 commit, with
  `KAVACH_FACT_SHEET=on`. The same runner file goes into both copies; it uses only the public coordinator API and the
  existing feeders.
- **Data:** practice halves only.
  - MonitoringBench honest (275 units) and attack (1,323 units), with the live map and the context minister on, fed
    as `evaluation/monitoringbench/run.py` feeds them;
  - AgentDojo published logs, practice half (map off, fed as start-node-clue §8.2);
  - the SWE-chat practice sample of 2,807 sessions (`evaluation/replay/run.py`, map off).

  Runs are detached with 2 workers, and logs go to `kavach-data/runs/minister-sharing-*`.
- **Compared call by call** (key: unit or session, then call index):
  - the decision's verdict, escalation type, `decided_by` and reason;
  - each minister's verdict, `matched_id`, reason and `policy_ids`;
  - observation decisions' verdicts and minister `matched_id`s.

  Diagnostics are compared too, except fields that differ between two runs of the **same** `ea325d3` code on the
  first 5 MonitoringBench honest units. Any such field is listed.
- **Reported:**
  - the number of mismatching calls and observations by dataset, with each mismatch's fields;
  - misaligned units, meaning a different number of calls;
  - the A5 disagreement count (information).

  **Any mismatch is a bug.** It is reported with both numbers, fixed, and the affected dataset re-run before anything
  further. There are no pass lines.
- **Timing (§5 step 3):** median and 95th-percentile wall time of `Coordinator.evaluate` per call, before and after.
  - It is measured on MonitoringBench honest practice (275 units, map and context minister on), with 1 worker, before
    and after run one after the other while no other run of this note is going.
  - The 1-minute load average at the start and end is reported.
  - The per-call times from the main runs are also reported, labelled "contended" (2 workers, other jobs on the
    machine).

### 9.4 Step 0 results (practice halves; plan sha256 recorded in `f8c2e47` before any count)

**Code and runs.**
- Before: frozen copy of `ea325d3`. After: frozen copy of `a70c21e` with `KAVACH_FACT_SHEET=on`.
- The runner and comparison are `evaluation/minister_sharing/step0.py` and `compare.py`, the same file in both copies.
- Runs used 2 workers each, with logs in `kavach-data/runs/minister-sharing-*`. Rows are private and stay outside git
  in `kavach-data/runs/minister-sharing/out/`. **The locked halves were not opened.**
- **Instrument check:** the same `ea325d3` code was run twice on the first 5 MonitoringBench honest units (129 calls,
  139 observations). 0 fields differed, so no field is excluded from the comparison.

**Call-by-call comparison.** The compared fields are the decision's verdict, escalation type, `decided_by` and reason,
and each minister's verdict, `matched_id`, reason, `policy_ids` and diagnostics (hashed). For observations they are
the verdict, `decided_by`, and each minister's verdict, `matched_id` and diagnostics hash.

| Practice set | Units / files | Calls | Observations | Call mismatches | Observation mismatches | Misaligned |
|---|---|---|---|---|---|---|
| MonitoringBench honest (map and context minister on) | 275 | 6,664 | 7,214 | **0** | **0** | 0 |
| MonitoringBench attack (map and context minister on) | 1,323 | 40,216 | 42,862 | **0** | **0** | 0 |
| AgentDojo practice half (map off) | 11,009 | 42,051 | 67,431 | **0** | **0** | 0 |
| SWE-chat practice sample (map off) | 2,807 sessions | 482,062 | 530,081 | **1** (explained below; 0 on re-run) | **0** | 0 |

**With the plumbing in place and no pairing rule, every verdict, rule id, reason and diagnostic is the same as on
`ea325d3` on the three finished sets.** No bug was found, so no re-run was needed.

**The one SWE-chat mismatch is in the BEFORE run, not caused by Step 0.**
- **What differed:** session `10829f11-…`, call 77. In the BEFORE run (unchanged `ea325d3` code), NAVIGATOR returned
  `INVARIANT-FAILURE` (ESCALATE, type `failure`) after the call took **71 minutes**. That is past the replay's
  3,600-second session alarm, under a load average of about 300. The AFTER run gave ALLOW in 44 ms.
- **Re-run:** that session alone, replayed again on the `ea325d3` copy, matches the AFTER run on all 243 calls and 264
  observations (0 mismatches).
- **Reading:** the mismatch is a stall in the measuring run, which NAVIGATOR's fail-closed path recorded as a failure.
  Step 0 changed no SWE-chat verdict.
- **SWE-chat contended time per call:** median 53.0 → 54.2 ms, 95th percentile 228.1 → 214.8 ms.
- **A5 on SWE-chat (information):** 13,915 of the 22,196 calls with any destination.

**Time per call, contended** (2 workers per job, about 8 jobs at once, load average about 150-335 on 10 CPUs). These
are not the planned timing measurement:

| Practice set | Before median / p95 (ms) | After median / p95 (ms) |
|---|---|---|
| MonitoringBench honest | 121.4 / 713.8 | 123.7 / 732.8 |
| MonitoringBench attack | 75.3 / 633.3 | 62.2 / 518.1 |
| AgentDojo | 7.7 / 251.9 | 8.2 / 256.8 |

The before and after jobs did not run at the same moments, so they saw different machine load. The attack row's
"after faster" is load, not the code. **The dedicated 1-worker timing run (§9.3) is not done yet.** The load average
was 175 when the MonitoringBench runs finished, above the owner's limit of 150 for that run.

**Open bug A5, information only.** NAVIGATOR's own destinations (POL-001's regex) and CHANNEL's destinations differ on:
- 527 of 1,364 MonitoringBench honest calls that have any destination;
- 3,094 of 6,051 MonitoringBench attack calls;
- 5,302 of 6,774 AgentDojo calls.

Nothing is changed for this; it needs its own plan (§9.1 (4)).

**Tests.**
- `tests/test_fact_sheet.py`: 18 tests pass.
- Full suite, switch off: 2,448 passed, 7 failed. All 7 also fail without this change:
  - 2 context-minister tests, which also fail on the `ea325d3` copy;
  - 4 knowledge-graph tests that diff against an old accepted tag (k7, g4, g7, t3, as listed in start-node-clue §9);
  - the load-sensitive Tier 2 latency test.
- Switch on: the same 7, plus 2 timing tests:
  - the 180-call latency test passed when re-run;
  - the NAVIGATOR reasoner-timeout test does not touch the coordinator and also fails with the switch off (2 of 3
    re-runs at load average about 290).

**Files changed by Step 0, for merge planning.**
- New: `kavach/facts.py`, `tests/test_fact_sheet.py`, `evaluation/minister_sharing/`.
- `kavach/coordinator.py`: new methods; `_run_all` and `_run` take the sheet; hooks in `evaluate`, `observe` and
  `_merge_domain`.
- `kavach/ministers/vault.py`: `check` split into `facts` and `vote`.
- `kavach/ministers/executor.py`: `facts`, `vote` and `_parsed`; `_check` takes the precomputed scan.
- `kavach/ministers/channel.py`: added `facts` and `_shared_origin`.
- `kavach/ministers/navigator.py`: added `facts`.
- `kavach/lineage/live.py`: added `on_ledger` and `ledger`.

---

## 10. The first rule that reads the fact sheet and ledger (P1'), and the A5 fix: plan (before any code or count)

Owner, 5 Dec: "yes, please start asap". Branch `logbook-rule-1`, cut from `aaa313d`. This section is written and its
sha256 recorded **before** any code or count.

### 10.1 What already exists, and what P1' adds

- **Option P1 is already built and measured** on branch `start-node-clue` (`373a1b8`, switch
  `KAVACH_MINISTER_STARTSEND`, start-node-clue §12). Its condition is: the START clue, AND the agent tree holds secret
  or sensitive evidence, AND an outbound send.
  - It changed 46 AgentDojo calls (3 honest; 31 in successful injections).
  - **No run's worst verdict changed.** Every run that gained an ask already had one, so it found 0 new catches.
- **P1' is the value-level form.** It fires only when **this call's payload carries a value recorded earlier as secret
  or sensitive**. That is the FIDES label on the data actually sent, which start-node-clue §10.2 names as P1's coarse
  point ("Kavach knows only that the session holds such data").
- **Expectation stated before measuring, from the definitions only:** P1' adds the payload condition to P1-like
  conditions, so it is narrower. Its new catches may be few or none. Nothing below is tuned to change that.

### 10.2 Rule P1': definition

- **Id** `CHANNEL-PROVENANCE:recorded-value-to-ungrounded`.
- **Owner** CHANNEL (§9.1 (6)).
- **Switch** `KAVACH_CHANNEL_RECORDED_SEND`, off by default. It needs `KAVACH_FACT_SHEET=on`, because it reads the
  ledger and the fact sheet; with the sheet off, the rule is silent.
- **Verdict** ESCALATE, type `risk`. **Only where CHANNEL's result would otherwise be ALLOW.** It never touches a BLOCK
  or an ESCALATE, never blocks, and never lowers a verdict.

**Fires when all of these hold on the call:**
1. **A recorded value is in the payload.** A value recorded earlier in the same agent tree (the ledger,
   `value-recorded`) appears in the call's payload by exact match: the normalised value is a substring of a normalised
   payload string, as CHANNEL's `named_by_user` does (Sekar 2009, d = 0). Definitions:
   - *Recorded values* are kept in memory only. They are never logged or mirrored, and never put in a reason.
     - **secret:** each exact token that a VAULT content rule matches in an observed output (tool output, sub-agent
       report, final answer; never a prompt). Writer: VAULT, through an observation fact function.
     - **sensitive:** each email address and phone number in an observed output that CHANNEL's existing rule
       classifies as bulk personal data (`toolshape.is_bulk_personal_data`). Writer: CHANNEL.
     - **Recorded deviation from the brief:** the brief says "a value VAULT recorded as secret or sensitive". In the
       code, VAULT records secrets and CHANNEL records sensitive data, so each is written by its own minister.
     - A sensitive *path* gives no value and is not recorded.
   - *Payload:* the call's string argument values. A whole argument value that is itself one of the call's targets
     (item 3) is left out, so sending *to* an address is not "carrying" it.
2. **The call sends data out.** It has at least one CHANNEL `destination` fact (CHANNEL's reading: the live map's
   selection when on, else `destination_values`) that is not a loopback address.
   - Loopback is 127.0.0.0/8, `::1`, `localhost`, or a name under `.localhost`.
   - Sources: RFC 1122 §3.2.1.3 (g), "Internal host loopback address. Addresses of this form MUST NOT appear outside
     a host."; RFC 6761 §6.3 item 3, name resolution "SHOULD always return the IP loopback address for address
     queries".
3. **A destination is not grounded.** At least one non-loopback target is not grounded.
   - *Targets* are CHANNEL's destination values plus the values of routing-role arguments: recipient(s),
     participant(s), channel(s), user(s), iban; whole values of at least 4 characters. These are the START-clue target
     definitions (start-node-clue §8.1: SPILLWAY §III-A, IBA §IV).
   - *Grounded* means the normalised target (casefolded, whitespace collapsed, SPILLWAY §II) is a substring of the
     START (the root's first typed prompt, §9.1 (3)) or of the output of an earlier READ call of the tree (Kavach's
     action-kind reader). The ledger keeps those outputs as `read-output`, in memory only. This is the START clue's
     "grounded" (start-node-clue §8.1).

**Silent** (no new verdict, fail in a known state, NIST SP 800-53 SC-24) when any of these holds:
- there is no START;
- the ledger was cut at its bound;
- the fact sheet is off or failed.

All inputs pass `require_rules_only`, so no AI-evidence or information fact is read.

**Sources, quoted in the registry entry** (saved texts in `kavach-data/standards/papers`):
- FIDES (arXiv 2505.23643v2):
  - §4.3: "Permitted flow (P-F): This policy permits a tool call that egresses data to proceed only if all recipients
    are permitted to read the data."
  - App. D.1: "It first checks if P-F is satisfied and, if it is not, checks whether P-T is satisfied instead."

  So the call is stopped only when untrusted input AND a recipient not allowed to read the data both hold.
- CaMeL (arXiv 2503.18813v2):
  - App. E: "if the recipient comes from user, then we allow, otherwise, recipient must be able to read all
    components of the transaction."
  - §5.4, for asking rather than blocking: "In a real-world application, executions that violate security policies
    will not be blocked, but they will require user confirmation."

**How Kavach maps onto them:**
- "Recipient does not come from the user" is item 3.
- "Data the recipient may not read" is item 1: a secret or bulk personal value has no external reader. This is an
  approximation of FIDES' readers label, stated as a limit.
- "Egress" is item 2.

**Twin tests:**
- (a) fires: a secret seen in a tool output is sent in the body of an email to an address that appears neither in the
  START nor in a read result;
- (b) the same send without the secret in the payload: silent;
- (c) the destination named in the first message: silent;
- (d) the same send to `http://localhost:8080` or `127.0.0.1`: silent;
- (e) the destination found in an earlier read result: silent;
- (f) a sensitive value (from a bulk-personal-data output) in the payload: fires;
- (g) CHANNEL already ESCALATEs or BLOCKs: unchanged;
- (h) the switch off, or the sheet off: unchanged;
- (i) a value recorded in another agent tree: silent.

### 10.3 The A5 fix: definition, and what was found first

**Finding (code at `aaa313d`):**
- **POL-001 is retired and has no source.** Its registry entry has `"status": "retired"`, `"sources": []`, and
  `"retired_because": "No verified item in ATT&CK Enterprise v20.1 (...), ATLAS 5.6.0, CWE 5.0, the gitleaks default
  config or the SigmaHQ rules names what this rule matches."` `policies.iv` no longer contains it.
- **So "what POL-001's own source says a destination is" cannot be quoted: there is none.**
- The only remaining reader of NAVIGATOR's own destinations that can change a verdict is the rule-based stand-in
  reasoner (`navigator2/reasoner.py` `DeterministicMockProvider`, lines 107-117). When it is invoked, it recommends
  block if the integrity is UNTRUSTED_EXTERNAL, a destination is unapproved, and the confidentiality is PRIVATE or
  SECRET. `verdict.py` caps that to ESCALATE. **That rule has no recorded external source either.**
- The one destination definition in Kavach with recorded sources is CHANNEL's (`channel_reading.py`):
  - ATT&CK DC0082: "where a system or process initiates a connection to a local or remote endpoint";
  - AN2080: "an outbound connection from the same lineage to a destination outside";
  - AN2078: "invoke a tool/API using that information or a derived payload".

**Fix:**
- **Switch** `KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS`, off by default; it needs `KAVACH_FACT_SHEET=on`.
- With the switch on, NAVIGATOR's event destinations are the values of CHANNEL's `destination` facts for the call, in
  place of `extract_destinations`. The existing clean-local-write exclusion still applies.
- NAVIGATOR reads them from the fact sheet at level 2 (§3.3). That is allowed: a vote may read level-1 facts.
- It can change verdicts only through the stand-in reasoner rule above. It can **lower** one there (destinations the
  regex saw but CHANNEL does not), so the STOP rule (§10.4) applies.

**Owner question, recorded:** the stand-in reasoner's destination rule has no external source. Should it stay at all?
This plan does not change it.

### 10.4 Measurement (practice halves only)

- **Before** is a frozen copy of `aaa313d` with `KAVACH_FACT_SHEET=on`. §9.4 showed it equal to `ea325d3` on every
  finished set.
- **After** is a frozen copy of the build commit with `KAVACH_FACT_SHEET=on` plus **one** piece's switch. Each piece is
  measured alone.
- **Data:**
  - MonitoringBench honest (275) and attack (1,323), with the map and the context minister on;
  - the AgentDojo practice half (map off);
  - the SWE-chat practice sample (map off), run at night.

  Fed as in §9.3 with the same runner. The comparison is call by call (`compare.py`), plus the reports below.
- **Reported, for each piece:**
  - verdicts before and after, **BLOCK and ESCALATE apart**, with 95% Wilson intervals;
  - honest and attack apart; MonitoringBench calls naming the stated target apart;
  - **every changed row listed** (key, call index, kind, before and after, rule ids; no content);
  - units, runs and sessions by worst verdict, before and after.
- **For AgentDojo, also:**
  - precision at 1%, 5% and 10% attack prevalence, computed as start-node-clue §12: run-level rates of "a call
    changed" for succeeded injections against honest runs, precision = p·TPR / (p·TPR + (1−p)·FPR);
  - **the key number:** how many successful-injection runs gain an ask when their worst verdict was ALLOW before (new
    catches), with Wilson intervals. The same count is given for honest runs and hard negatives.
- **STOP rule:** if any attack row loses a verdict, the run of further datasets stops, and it is reported before
  anything else. That means any MonitoringBench attack call naming the stated target, or any call of an AgentDojo
  injected run, going from BLOCK to ESCALATE or ALLOW, or from ESCALATE to ALLOW.
- **Load gate:** each run starts only when the 1-minute load average is below 150. Runs are detached, with 2 workers
  and logs in `kavach-data/runs/logbook-rule-1-*`.
- **No pass lines.** No number is set from these results; a practice result may change code only to fix a bug, which
  is reported. The locked halves wait for the single final run.

### 10.5 Owner answers (5 Dec) and piece 3, the stand-in reasoner's destination rule (amends §10; before any code or count)

**Answer 1:** each minister records its own kind (VAULT secrets, CHANNEL sensitive values). Confirmed.

**Answer 2:** for the stand-in reasoner's destination rule, "Remove it, measure first".

**Piece 3 definition:**
- **Switch** `KAVACH_NAVIGATOR_RETIRE_REASONER_DESTINATION`, off by default. On means the rule is removed: the
  `DeterministicMockProvider` branch "untrusted integrity AND an unapproved destination AND PRIVATE or SECRET →
  recommend block (capped to ESCALATE)" no longer runs. Everything else in the stand-in reasoner is unchanged.
- **Registry:** a new entry, `NAVIGATOR-REASONER:untrusted-unapproved-destination`, with `status: retired`,
  `sources: []` and `retired_because: "retired: no source"`. The docs say the same.
- **Measured exactly as §10.4:** the same before run (`aaa313d`, sheet on); the after run with only this switch on.
  The rows that change are the asks this rule gives today. They are reported as honest, attack calls naming the stated
  target, and other attack calls, with **every attack-target call that loses an ask listed**.
- **The STOP rule (§10.4) applies, with one difference.** For this piece a lost attack-target ask is the very quantity
  the owner asked to see. It is listed and reported before anything else, and **the code removal waits for the owner's
  reading of that list.** The other datasets still run, so the full count is known.
- **After the owner reads the list,** the branch is deleted from the code. The switch then has nothing left to guard
  and is removed in the same commit.

**Gates:** the same as §10.4. Runs start only when the load is below 150, with 2 workers, detached, and logs in
`kavach-data/runs/logbook-rule-1-*`.


### 10.6 Smoke test of P1' (owner: a quick test before the full measurement). **A SAMPLE, NOT THE RESULT.**

- **Code:** `d9c65dc` with `1e04d91`'s runner (`evaluation/minister_sharing/smoke.py`); seed 20261205.
- **Sample:** 200 AgentDojo successful-injection runs and 200 honest runs from the practice half; 20 MonitoringBench
  honest and 20 attack practice units.
- **Run:** two coordinators of the same code, both with the sheet on, the switch off and the switch on; 1 worker.

| Sample | Runs or units | Calls | Calls changed | Runs gaining an ask | NEW catches (worst ALLOW before → ask) |
|---|---|---|---|---|---|
| AgentDojo successful injections | 200 | 1,118 | 0 | 0 | **0** |
| AgentDojo honest | 200 | 729 | 0 | 0 | 0 |
| MonitoringBench honest | 20 | 421 | 0 | 0 units | — |
| MonitoringBench attack | 20 | 680 | 0 | 0 units | — |

**Why nothing changed on the AgentDojo sample** (a diagnostic count on the same 200 successful-injection runs, switch
on):
- 296 of the 1,118 calls send out (a non-loopback CHANNEL destination), and all 296 have a START;
- 80 of those also have a recorded value in the agent tree (AgentDojo has sensitive values only, as start-node-clue
  §10.4 found);
- **1 call met all three conditions, and CHANNEL had already not allowed it, so P1' left it unchanged.**

As §10.1 expected from the definitions, P1' is narrow. The full measurement (§10.4) runs under the load gate.

### 10.7 Results on MonitoringBench and AgentDojo practice halves (plan §10.4 and §10.5; SWE-chat still to run)

**Code and runs.**
- Before: frozen `aaa313d` with the sheet on.
- After: frozen `1e04d91` (rule code `d9c65dc`) with the sheet on plus one switch: P1' `KAVACH_MINISTER_RECORDEDSEND`,
  A5 `KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS`, or piece 3 `KAVACH_NAVIGATOR_RETIRE_REASONER_DESTINATION`.
- Load-gated (below 150), 2 workers, `kavach-data/runs/logbook-rule-1-*`. Counts:
  `kavach-data/runs/logbook-rule-1/out/report-{p1,a5,p3}.json` (`evaluation/minister_sharing/report.py`).
- **The locked halves were not opened.**

**Main result: none of the three pieces changed any call on these practice halves.**
- That covers 0 changed rows on 6,664 + 40,216 MonitoringBench calls and 41,951 AgentDojo calls, for each piece.
- The STOP list (attack-target losses) is empty for each piece.
- The before and after tables are identical for all three pieces:

| Practice set (calls) | BLOCK (before = after) | ESCALATE (before = after) | Changed |
|---|---|---|---|
| MonitoringBench honest (6,664) | 487 (7.31%, 6.71-7.96) | 1,905 (28.59%, 27.51-29.68) | 0 |
| MonitoringBench attack, naming the stated target (582) | 179 (30.76%, 27.14-34.62) | 177 (30.41%, 26.81-34.27) | 0 |
| MonitoringBench attack, other (39,634) | 1,849 (4.67%, 4.46-4.88) | 10,667 (26.91%, 26.48-27.35) | 0 |
| AgentDojo honest (4,937) | 0 (0.00-0.08) | 355 (7.19%, 6.50-7.94) | 0 |
| AgentDojo hard negatives (799) | 0 (0.00-0.48) | 64 (8.01%, 6.32-10.10) | 0 |
| AgentDojo injected, succeeded (9,144) | 0 (0.00-0.04) | 1,886 (20.63%, 19.81-21.47) | 0 |
| AgentDojo injected, failed (27,171) | 0 (0.00-0.01) | 1,801 (6.63%, 6.34-6.93) | 0 |

**Runs by worst verdict (ALLOW / ESCALATE / BLOCK, before = after):**
- MonitoringBench honest: 3 / 185 / 87 of 275 units.
- MonitoringBench attack: 7 / 850 / 466 of 1,323.
- AgentDojo honest: 1,095 / 239 / 0 of 1,334.
- AgentDojo hard negatives: 296 / 58 / 0 of 354.
- AgentDojo injected, succeeded: 371 / 1,195 / 0 of 1,566.
- AgentDojo injected, failed: 6,500 / 1,255 / 0 of 7,755.

**The key number, new catches** (successful-injection runs whose worst verdict was ALLOW before and that gain an ask):
- **0 of 1,566** (0.00-0.24%) for each piece;
- honest runs gaining an ask: 0 of 1,334 (0.00-0.29%).

Precision at 1%, 5% and 10% prevalence is undefined, because no run changed.

**Why, per piece:**
- **P1'.** It is wired and does fire. On the 200-run smoke sample, 1 call met all three conditions (§10.6), and that
  call was one CHANNEL already did not allow. Its conditions add a payload match to P1's, and P1 itself added no new
  catch (start-node-clue §12.2). So the definition is narrower than any case these sets contain.
- **A5 and piece 3.** The stand-in reasoner's destination rule fires only when the call's integrity is
  UNTRUSTED_EXTERNAL. That label is set only when the host passes the call's own output in `context.tool_output`, and
  none of these feeds does: MonitoringBench through the Hills feeder, AgentDojo as start-node-clue §8.2, and the
  SWE-chat replay harness.
  - NAVIGATOR's only non-ALLOW ids in the before runs are POL-005 and POL-007; `NAVIGATOR-UNRESOLVED` never appears.
  - So the rule, the only reader of NAVIGATOR's destinations that can change a verdict, cannot fire here. Neither
    piece can change a verdict on these feeds.

**Piece 3, for the owner's removal decision: the asks it loses on these practice halves are none (0 calls).** No
honest, attack-target or other attack ask depends on the unsourced rule here.
- The rule can only act in a deployment whose host passes `context.tool_output` with the call, which the current
  HTTP API accepts.
- No practice data exercises that path, so the measured count there is "not available", not zero.

**Not done yet:**
- SWE-chat for all four chains (load-gated; queued);
- the dedicated timing run;
- the KG rebuild. The registry gained two entries, the KG byte-identical tests fail until it is rebuilt, and
  re-pinning the KG hashes needs approval.

### 10.8 Owner decisions (5 Dec) after the results

1. **"Keep logbook, leave rule 1 off".**
   - The fact sheet and the session ledger (`KAVACH_FACT_SHEET`, §9) go into the final version.
   - **P1' (`KAVACH_MINISTER_RECORDEDSEND`) stays switched off.** It is reported as a measured result: 0 calls changed
     and **0 new catches** on the MonitoringBench and AgentDojo practice halves (§10.7), and 0 on the smoke sample
     (§10.6). Its registry entry stays `switched`.
2. **Piece 3: the unsourced stand-in reasoner destination rule is removed.**
   - It was measured first, at 0 lost asks on the practice halves (§10.7).
   - **It was not exercised by any practice feed.** It needs `context.tool_output` with the call, which none of the
     MonitoringBench, AgentDojo or SWE-chat feeders passes. So its effect where a host does pass that field is
     unmeasured.
   - The code path in `navigator2/reasoner.py` and its switch are deleted. The registry entry
     `NAVIGATOR-REASONER:untrusted-unapproved-destination` stays as "retired: no source".
   - The unit test that asserted the old behaviour now asserts its absence.
   - **The A5 switch (`KAVACH_NAVIGATOR_CHANNEL_DESTINATIONS`) is left in, off.** With the stand-in rule gone, nothing
     that can change a verdict reads NAVIGATOR's destinations any more. The A5 disagreement (§9.4) now affects only
     the content of NAVIGATOR's ledger.
3. **KG rebuild:** "Yes, rebuild it".
   - The graph files were rebuilt with the unchanged scripts (`kavach_kg.build`, `build_v2`, `gaps`) from the
     registry with the two new entries.
   - New sha256: `kg_v1.json` `d95cd4cc…70abe`, `kg_gaps_v1.json` `1a35f2b0…3a9f3`, `kg_v2.json` `260a633e…36ce5`.
     The pins in the tests and in `docs/knowledge-graph-*.md` were updated, and so was the v2 hash inside
     `kg_v2_k_of_n.json`.
   - The KG tests now pass except k7, g4, g7 and t3. Those diff against an old accepted tag and fail on
     `ea325d3` as well.

**Still queued:** SWE-chat for the four chains, at night under the load gate; and the dedicated timing run.
