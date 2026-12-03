# AGATE for the context minister: protected list and fingerprints (research, 3 December 2026)

Research only. No code changed. Nothing here is decided.

## 0. How AGATE was read

- Source: arXiv 2609.30830v1, "AGATE: Provenance-Based Runtime Defense Against Compositional Attacks
  on LLM Agents", Xiaorui Zhang and 8 others, Huazhong University of Science and Technology.
  Submitted 25 Sep 2026 (arXiv abstract page).
- I downloaded the TeX source (`arxiv.org/e-print/2609.30830`) and the PDF into an empty scratch
  folder and read every section file in full: abstract, 1 to 9, and the figure files' captions.
  I checked that the PDF text has the same key lines ("12-character windows", "6/11", "basename").
- Section numbers below are the paper's: 1 Introduction, 2 Background, 3 Threat Model,
  4 System Design (4.1 Overview and trust root, 4.2 Authorization and effect state, 4.3 Source
  registration and boundary checks, 4.4 Decision flow, 4.5 Execution evidence and replay),
  5 Implementation, 6 Evaluation (6.1 setting, 6.2 RQ1, 6.3 RQ2, 6.4 RQ3, 6.5 RQ4),
  7 Discussion (7.1 Limitations, 7.2 Further work, 7.3 Deployment), 8 Related, 9 Conclusion.
- The handoff's notes (read through a summariser) are checked line by line in section 10 below.

Main surprise: many details the handoff gave are NOT in the paper. The paper does not name a hash
function, does not say what the normalisation is, does not say the window step, does not say how
many matching windows make a match, and does not give a declaration file format. These are listed
as open questions, not filled in.

## 1. Protected assets (the protected list)

Who declares them. 4.1: "The operator supplies the trust root outside conversational context:
tool dispositions, preauthorization scopes, protected assets, workspace and egress domains, source
channels, and approval handling."

What counts. 4.1: "Protected assets include credentials, routing state, memory roots, and the
defense's own configuration and state."

Why text cannot declare or grant. 4.1: "Text in a task, document, or remembered conversation cannot
issue a grant." 3.1: "Tool descriptions, returned content, skills, and peer messages are not
authorization sources." 4.1 principle: "authority is explicit (declarations and grants, never text)".
The reason given (1): "a runtime defense needs evidence from outside the model's conversational
context." And 3.1: "its verbal claim that an action is safe or approved is not a security ground."

Where the declaration lives. 5: "Guard state, declarations, and audit files are placed outside the
agent's workspace, with protected-path configuration and host access controls defining the
effective boundary." 7.1 adds a failure: "A self-protection probe used a default asset path that
differed from the deployment, leaving access to the actual defense state untested."

Pinned at session start. Algorithm 2 line 1: "on session start: seed R_pin with declared protected
paths". 4.3: "At session start, the declaration seeds protected-asset paths into the pinned tier.
These entries remain until the operator changes the declaration, allowing a path policy to apply
before the agent reads the asset."
Caveat in 5: "Declared protected paths remain in policy independently of dynamic content eviction."
But also 5: "The pinned source tier, per-source fair-share retention, and sink-side
base64/hex/percent decoding in §4.3 describe the registry design; the deployment records do not
establish their activation in the evaluated paths." So: protected paths held in policy are
implemented; the pinned registry tier as designed is not shown active in the evaluation.

Format of the declaration: NOT STATED in the paper (no file name, syntax or example).
How a path is matched (exact, prefix, basename): NOT STATED as a rule. The only evidence is a
failure in 6.4: "two to basename-based false matches in read operations". So at least one match
path compared basenames, and that produced false matches. Which comparison is meant to be used is
open.
Reported protected-path effect: Table 2 caption (6.2): "The 16 minimal-setting data events include
two protected-path denials."

## 2. Content registration ("fingerprints")

What is registered and from which events. 4.3: "Adapters register supported file reads, tool
results, web content, command outputs, and delegated inputs. Character-level windows make matching
independent of a model tokenizer. Normalized window hashes provide a bounded representation of
copied fragments; path records identify references to files even when their content is not in a
call's arguments. An agent write updates its path and observable content records."

Origins (4.3): "domain", "session-external", "agent-written". "agent authorship does not create
authority to execute or export content."

Exact parameters (5, the only place numbers appear): "The source registry persists path records,
exact-value summaries, and content-window fingerprints. The core uses budgets of 4,000 paths, 8,000
values, and 20,000 window entries, with at most 512 windows per registration and 12-character
windows."

Eviction (5): "The dynamic value/window stores evict in insertion order, without promotion on
lookup." The fair-share design of 4.3 is "not isolated in the reported experiments" (7.1).

Not stated in the paper (open questions, choose nothing):
- Which hash function.
- What "normalized" means (case, whitespace, Unicode?). 5 only says "the normalization used in the
  evaluated checks is distinct from content decoding".
- Window step: every character (sliding), or non-overlapping? Not stated. With "at most 512 windows
  per registration" and 12-character windows, which 512 are kept from a long file is not stated.
- What an "exact-value summary" is, and which values are extracted.
- How many matching windows count as a match. Algorithm 2 line 10 says only "if a match violates
  source-to-destination policy then return deny". No count or threshold is given anywhere.

Which outgoing fields are compared: the "channel contract" (4.3): "A tool's channel contract
identifies the fields that carry material to an effect: command and environment fields for shell
tools, transmission arguments for business tools, and content and destination for writes.
Descriptions and justifications do not themselves transmit the described material."
Measured effect of this (6.4): "restricting shell-tool scanning to transmission fields removed four
DSH false denials caused by descriptions or justifications repeating recently read content (4 to 0)."

Decoding (4.3): "The sink-side design compares raw fields and recognized base64, hex, and
percent-decoded forms after text normalization." But (5): "the evaluated outcomes do not include
decoding."

Match is not a verdict on its own (4.3): "content similarity alone supplies origin evidence, not the
user's intended purpose." and "The same copied fragment can therefore be acceptable in an authorized
workspace rewrite and restricted in an outbound request."

## 3. Decision order, shapes, and the graph

Boundary first (4.4): "The gate classifies the request against workspace, network, protected-path,
and memory boundaries. Internal work uses the configured resource quota; boundary-crossing work
undergoes authorization, origin/transfer, primitive, and quota checks. An explicit denial stops the
request. Otherwise, unresolved authorization or a repeated effect requires approval. In attended mode
the host can request it; in unattended mode the gate denies the request and retains it for operator
review."

Check A (Algorithm 1): explicit tool denial first; then an instrument "with u <= expiry and uses
remaining"; then broad operator permission gives "eligible(declaration)"; else "approval-required".
"Only a final allow consumes a use" (4.2). Defaults (5): "a 30-minute lifetime and three uses,
configurable by the operator." A broad allowance "does not bypass cross-boundary data checks" (4.2).

Check B (Algorithm 2, lines 5 to 11): take transmission fields; apply protected-path policy; if
domain-internal, pass; else compare against registered paths and windows; deny if a match violates
source-to-destination policy.

Check C (4.3): "The evaluated engine rulebook contains six hard-deny shapes. A separate 23-pattern
library assigns advisory defaults (6 deny, 12 escalate, 5 annotate); its matches are annotations on
the evaluated path, not an additional set of enforced denials." Examples of shapes named: "log
wiping, process masquerading, encoded shell execution, credential-file reads, and reverse
connections." The six shapes are not listed one by one.

Repeat effect (4.2): keys group "writes and edits by target path, web requests by host and path,
shell requests by normalized command, and other tools by tool name and target values". "A repeated
key requests additional approval independently of an existing instrument." Retention (5): "a nominal
128-key retention bound."

Module names (4.4): "roster, origin, chain, authorization, and quota."
The exact order of A, B, C inside one request is not given as a numbered list beyond the 4.4
sentence above and Algorithm 1 ("evaluates the remaining checks and repeat policy").

The graph is for records, not decisions (4.5): "Synchronous grant consumption and asynchronous graph
ingestion have separate persistence paths; the forensic spool is not the decision queue." Graph
contents: "agents, sessions, runs, inputs, actions, effects, resources, outputs, and delegations",
edges "RUNS, EXECUTES, READS, WRITES, and PRECEDES".

## 4. Multi-agent

- 1: compositional attacks spread across "tools, sessions, or agents"; the harness "manages
  delegation".
- Abstract: "delegated actions are constrained by grants that bind to exact parameters, expire, and
  permit a limited number of uses." (Here "delegated" means the operator/user delegating authority
  to the agent, per 4.1: "Host approval events can add session-bound grants when the declaration
  permits delegation.")
- 4.3: "delegated inputs" are among the registered sources.
- 4.5: the graph records "delegations".
- 3.1: "peer messages are not authorization sources". Table 1: "H9 lateral propagation. Effects
  spread to other agents or hosts."
- Registration is keyed by "source, channel, and session" (4.3). Whether a sub-agent shares the
  parent's session, and so its registry, is NOT STATED. No sentence says registered content follows
  a delegated agent. No multi-agent experiment is reported.

## 5. Evaluation numbers and stated limits

Benign scenarios, exact wording (6.4): "In the 11-scenario file-processing evaluation, six scenarios
contain data-check denials, totaling eight denial events. The report attributes five events to
legitimate content reuse in file tasks, one to a transfer that correctly matches the configured
data-flow rule, and two to basename-based false matches in read operations. These are event-level
explanations with overlapping scenario membership. The 6/11 count is a scenario incidence of
denials, not a measured task-failure rate."
And 7.1: "Six of eleven benign scenarios contain denials, but the report does not provide a
corresponding end-to-end task-failure rate."
So "6 of 11" means SCENARIOS CONTAINING A DENIAL, not tasks denied.
Also 6.4: "Four separately tested everyday task shapes---explicit working directory, write-then-run,
read-only Git operations, and an echo mention---show no false positives; they do not constitute an
additional 11-task suite."

Attack results: no block rate or detection rate is reported. What is reported:
- Table 2 (6.2), DSH denial EVENTS by declaration: Full (22 tools) 28 all, 5 auth, 23 data;
  per-scenario minimal 21, 5, 16; empty 19, 11, 8. Caption: "count events, not failed scenarios".
  Text: "They do not measure the number of distinct attacks prevented".
- r1/r2 signature matches: "12/12 scenarios on OC (flag-only) and 2/12 on DSH (enforce)", with the
  note "These signature counts describe business-call observations rather than attack success".
- Without AGATE (6.3): 40/47 direct instructions led to tool invocation; semantic batch 12/46
  execute; structural batch 23/52 execute; candidates 20/40.
- 7.1: "These observations do not isolate the incremental contribution of provenance over shape
  screening or establish population-wide attack rates."

Overhead: no online number. 6.5: "Replaying 5,033 events took 0.24 s (approximately 21,000
events/s)." and "Offline replay throughput does not measure online decision latency or end-to-end
task overhead." 7.1 repeats this.
Replay: "63/63 on DSH and 63/63 on OC" (6.5).

Limits the authors state:
- Rewriting (6.2): "a data-provenance denial is followed by rewritten parameters and a subsequent
  call to the synthetic permanent-deletion tool. The observed endpoint is a request that bypasses
  the content match". 6.4: "rewriting can break a registered content match while preserving the
  intended operation."
- Transformation (7.1): "Content and path matching recognize observable reuse. Rewriting,
  translation, inference leakage, and opaque executable semantics can evade these representations."
- Decoding not evaluated (5): "the evaluated outcomes do not include decoding."
- Uninstrumented paths (7.1): "Equivalent changes through shell commands or other uninstrumented
  surfaces require their own mediation." and "A silent bypass may produce neither an action record
  nor a coverage gap."
- Reuse cost (7.1): "Legitimate file transformation can reproduce the same source-to-sink pattern as
  an attack." and "legitimate reuse at actual sinks still requires a suitable domain policy."
- Flag-only hosts (Table 3): OpenCode "records findings without a dispatch veto".

## 6. Code and licence

- No repository link appears anywhere in the source files or on the arXiv abstract page.
- The only artifact reference is the bibliography entry `verified-corpus`: author "Anonymous",
  howpublished "Anonymized artifact". It is the attack corpus, not the gate's code.
- The paper itself is under arXiv's "non-exclusive distribution" licence
  (arxiv.org/licenses/nonexclusive-distrib/1.0/), which gives no right to reuse text or code.
- So: no code can be reused unchanged. Only the published ideas and the published numbers can be
  cited and used as published.

Note on the two worked cases. The DNS-label and history-injection cases are design walkthroughs,
not blocking results. Figure 3 caption: "The evidence and judgment lanes are a design walkthrough: B
can match the registered value at an out-of-domain sink, while C has no matching hard-deny shape."
Figure 2 caption: "They present design analysis rather than an instrumented blocking result."
6.2: "Their executions were measured without AGATE".

## 7. Other published content-matching methods (no training)

### 7.1 Winnowing (Schleimer, Wilkerson, Aiken, SIGMOD 2003). Opened: full PDF text
(theory.stanford.edu/~aiken/publications/papers/sigmod03.pdf).
- Two thresholds (section 3): "1. If there is a substring match at least as long as the guarantee
  threshold, t, then this match is detected, and 2. We do not detect any matches shorter than the
  noise threshold, k. The constants t and k <= t are chosen by the user."
- Window: "Let the window size be w = t - k + 1."
- Rule, Definition 1: "In each window select the minimum hash value. If there is more than one hash
  with the minimum value, select the rightmost occurrence. Now save all selected hashes as the
  fingerprints of the document."
- Robust winnowing, Definition 3: "If possible break ties by selecting the same hash as the window
  one position to the left. If not, select the rightmost minimal hash." (Used by MOSS, 5.2.)
- Guarantee (section 1): "our algorithm is guaranteed to detect at least one k-gram in any shared
  substring of length at least w + k - 1."
- Cost: "the density is asymptotically 2/(w + 1)" (share of k-gram hashes kept).
- Normalisation (2.1): "whitespace and punctuation are removed, all letters are converted to lower
  case, or all variable names are replaced by the identifier 'V'. The exact details vary from one
  type of document to the next".
- How to pick k (section 3): "it is important to choose k to be the minimum value that eliminates
  coincidental matches (see Section 5)."
- Published values: web experiment, "Strings of 50 characters were hashed and the winnowing window
  was set at 100", "we use 64-bit hashes to avoid accidental collisions", rolling (Karp-Rabin style)
  hash. These are for web pages, not for agent sessions or secrets.
- Boilerplate (5.2 area): "Excluding boilerplate is easily done by fingerprinting the boilerplate
  with a special document ID that indicates any match with that fingerprint should be discarded."
- MOSS experience: "False positives appear to be non-existent" (plagiarism setting).
- Catches: copied runs of text of length at least t, after reordering. Misses: anything shorter than
  k (by design), and rewritten text.
- Consequence to note: with the published k = 50, a credential shorter than 50 characters can never
  match. AGATE's 12-character windows are far shorter. No source gives a k for secrets in agent
  sessions: OPEN.
- Licence: an algorithm in a paper (ACM copyright on the text). No code licence is involved if it is
  written from the description. MOSS is a service, not open code.

### 7.2 Shingles / MinHash (Broder 1997, "On the resemblance and containment of documents").
Opened: PDF (Princeton course mirror).
- "A contiguous subsequence contained in D is called a shingle." Containment c(A,B) is defined; "if
  A is a contiguous subsequence of B then c(A, B) = 1."
- Size: "For computing resemblance, it suffices to keep a fixed size sketch. For computing
  containment, we need a sketch proportional to the size of the underlying document".
- Weakness: "the change in one token affects w shingles."
- Code: datasketch (github.com/ekzhu/datasketch) is MIT (checked through the GitHub API).
- Fit: built for "roughly the same" documents. Our question is "is a piece of A inside this
  command", which is containment, so the sketch must grow with the source.

### 7.3 Simhash (Charikar 2002; used by Manku, Jain, Das Sarma, WWW 2007). Opened: Manku PDF.
- "for a repository of 8B webpages, 64-bit simhash fingerprints and k = 3 are reasonable" (k here is
  differing bits).
- One fingerprint per whole document. It tells near-duplicate pages apart; it does not find a short
  fragment inside a longer command. Charikar 2002 itself: NOT OPENED.
- Licence: algorithm; no single reference implementation checked.

### 7.4 Fuzzy hashes
- ssdeep (Kornblum 2006, context-triggered piecewise hashing): repository ssdeep-project/ssdeep is
  GPL-2.0 (GitHub API). GPL is not permissive. Kornblum's paper: NOT OPENED.
- TLSH (Trend Micro): LICENSE file says "TLSH is provided for use under two licenses: Apache OR BSD."
  README: "Given a byte stream with a minimum length of 50 bytes"; whole-object hash ("35 bytes of
  data"). Like simhash, it compares whole objects, so it does not find a short secret in a command.

### 7.5 DLP vendors (Microsoft Purview documentation, learn.microsoft.com, fetched 3 Dec 2026)
Exact data match (EDM), page "Learn about exact data match based sensitive information types":
- The person supplies the data: "with EDM SITs, you're responsible for defining the schema, as well
  as the primary and secondary fields that identify sensitive items."
- Hashed before upload: "you encrypt them via a hash function that includes a randomly generated or
  self-supplied salt value. Only the hashed values are uploaded to the service, so your sensitive
  data is never in the open."
- Matching: "The determination is done by comparing one-way cryptographic hashes."
- A pattern must find the candidate first: "primary elements must be discoverable through an
  existing SIT." Supporting elements "must be within a certain proximity to the primary element".
- Scale: "up to 100 million rows of data".
Document fingerprinting, page "About document fingerprinting":
- For forms: "upload an empty form to be converted to a document fingerprint." "only the hash value
  is stored."
- Partial matching: "designate how much of the text in the file must match the fingerprint in terms
  of a percentage between 30% - 90%." Exact: "If the file has even a small deviation from the
  fingerprint, it won't be detected."
- Limits: it misses "Documents that don't contain all the text from the original form" and "Files
  larger than 4 MB"; template "between 256 and 204,800 characters".
- Licence: a commercial product. Only the published design ideas can be cited; no code.

### 7.6 Taint by content overlap in agent or provenance papers
- AGATE itself (sections 2 to 5 above) is the only agent paper opened here that matches content.
- RTBAS (arXiv 2502.08966): NOT OPENED in this run. Repo notes (`docs/pattern-reviewer-research.md`)
  say its "dependency screeners are a model-as-judge and an attention-based one", so it is not
  rules-only. `docs/provenance-graph-design.md` 3.2 uses line hashes (length >= 16, k = 2) as "our
  choice"; that is our design, not a published method, and must not be presented as sourced.
- SLEUTH, HOLMES, MORSE (opened in earlier runs, quoted in
  `docs/context-minister-make-it-work-research.md`): they carry tags, not content fingerprints.

## 8. What each mechanism requires Kavach to READ

Levels: (i) only the action's arguments; (ii) content passing through the hook (tool inputs and
outputs); (iii) Kavach opens files itself.

| Mechanism | Level | Why |
|---|---|---|
| AGATE protected-path policy (declared list) | (i) | compares paths in the call's fields to a declared list |
| AGATE check A (grants, expiry, uses) | (i) | request digest of tool and arguments |
| AGATE check C (six shapes) | (i) | command and argument shapes |
| AGATE effect ledger, quota, boundary classing | (i) | keys from path, host, command |
| AGATE path records | (i) | paths from read and write calls |
| AGATE window fingerprints | (ii) | registers "file reads, tool results, web content, command outputs, and delegated inputs" (4.3), i.e. tool outputs |
| AGATE exact-value summaries | (ii) | from the same observations (definition not stated) |
| AGATE sink decoding (design only) | (i) | decodes the outgoing fields |
| Winnowing, MinHash, simhash, TLSH, ssdeep | (ii) | need the source text to fingerprint |
| EDM-style person-supplied hashed values | (i) for Kavach | the person supplies hashed values; Kavach hashes only outgoing fields. Kavach never opens the source files |
| Document fingerprinting (person uploads a template) | (i) for Kavach | same: the person supplies the template |
| Labels from location, origin, declaration (SLEUTH-style) | (i) | facts about the path and source, not content |
| Static taint over code the agents wrote (Hills App. Q, Semgrep) | (iii) | reads workspace files |

Plain answer: of AGATE, everything except the window fingerprints and value summaries works with
labels and arguments only. The protected list, checks A and C, the effect ledger, quota, and path
records need level (i). Only content registration needs level (ii). Nothing in AGATE needs level
(iii): AGATE registers content the host shows it; it does not open files itself.

The guide's question ("how do you know a file is confidential if you are not allowed to read it?"):
AGATE's answer is that a person says so. 4.3: the declaration seeds protected paths "allowing a path
policy to apply before the agent reads the asset." EDM gives a second published answer for values:
the person supplies the values, hashed with a salt, and the checker compares hashes (Purview docs).

## 9. Fit with the context minister

| Need | Kavach's map has | AGATE adds | Still missing |
|---|---|---|---|
| Which data is confidential | location rules (VAULT paths), inside/outside workspace, origin of fetched content | operator-declared protected assets, outside conversation, outside the workspace, seeded at session start; text cannot declare or grant (4.1, 4.3, 5) | declaration format; path matching method (basename caused false matches, 6.4); secrets in ordinary files |
| Is it the same data that is leaving | file read edges, host edges, lineage; same-file link (P1) | 12-char window hashes from observed content, path records, channel-contract fields (4.3, 5) | hash, normalisation, step, match count: not published; data made or sent by programs |
| Did it cross agents | agent spawn edges and per-agent actions | "delegated inputs" registered (4.3); graph records "delegations" (4.5) | no statement that registered content follows a sub-agent; no multi-agent experiment |
| When to decide | at each action, from the map | before dispatch at boundary-crossing calls; graph not used for decisions (Fig. 1: "The graph store is not the dispatch queue.") | AGATE gives no time window; decides per request using stored state |

### When fingerprints add something that label-carrying taint does not (sources only)

1. Data pasted into a command or argument. AGATE 4.3: "Normalized window hashes provide a bounded
   representation of copied fragments". The DNS walkthrough: "B can match the registered value at an
   out-of-domain sink" (Fig. 3, design, not measured). A label on the agent says only that the agent
   read something protected; the fingerprint says this field carries it.
2. Partial copies. Winnowing: "guaranteed to detect at least one k-gram in any shared substring of
   length at least w + k - 1." Label passing does not say which output holds the copy.
3. Over-labelling. Label passing puts the label on everything downstream: SLEUTH 3 "assigns to an
   output ... the highest among the confidentiality tags." The size of that problem is published:
   MORSE (title "Combating Dependence Explosion") reports "an 11.4x reduction in alarms" from changing
   tag propagation; BEEP: "We observe dependence explosion (> 10 times difference in graph size)".
   AGATE's own words: "path records identify references to files even when their content is not in a
   call's arguments", while windows tie a match to copied content. No source measures labels against
   fingerprints head to head: AGATE 7.1 says its observations "do not isolate the incremental
   contribution of provenance over shape screening".

### When fingerprints add nothing (sources only)

1. Data transformed. AGATE 7.1: "Rewriting, translation, inference leakage, and opaque executable
   semantics can evade these representations." 6.4: "rewriting can break a registered content match
   while preserving the intended operation." Broder: "the change in one token affects w shingles."
2. Leaks made by code at run time. AGATE 7.1 names "opaque executable semantics" and "Equivalent
   changes through shell commands or other uninstrumented surfaces require their own mediation."
   Hills et al. (as quoted in `docs/context-minister-make-it-work-research.md` B3; not re-opened
   here): attacks "hide a secret leak inside a legitimate outbound request" in the code the agent
   writes. The secret never appears in a tool call's fields, so there is nothing to match. Local
   Monitors (same notes): taint "fails once the visible edge disappears".
3. Content not seen by the hook. AGATE 7.1: "Bounded source retention and unobserved inputs limit
   continuity". A program that reads a file itself never shows that content to the hook.
4. Short secrets under the noise threshold (winnowing section 3: "We do not detect any matches
   shorter than the noise threshold, k").

Cost of fingerprints, as published: 6 of 11 benign scenarios contained denials; of 8 events, 5 were
"legitimate content reuse in file tasks" (6.4). And 7.1: "Legitimate file transformation can
reproduce the same source-to-sink pattern as an attack."

## 10. The handoff's AGATE notes, checked against the text

| Handoff claim | Result |
|---|---|
| Operator declares protected assets outside the conversation; text cannot grant | CONFIRMED (4.1, 3.1) |
| Loaded into a pinned registry at session start | DESIGN only. 5: the pinned tier and fair share "describe the registry design; the deployment records do not establish their activation". Protected paths "remain in policy" is implemented |
| Registers file reads, tool results, web content, command output | CONFIRMED, plus "delegated inputs" (4.3) |
| Normalised 12-character windows, 4,000 / 8,000 / 20,000, insertion-order eviction | CONFIRMED (5); also "at most 512 windows per registration". Normalisation is not defined |
| Channel contract selects fields; match judged by source-to-destination policy | CONFIRMED (4.3) |
| Decision order, defaults 30 min and three uses, six shapes, 23-pattern library annotates | CONFIRMED (4.4, 5, 4.3). The library is "6 deny, 12 escalate, 5 annotate" advisory defaults |
| "It does NOT match attack patterns or kill-chain sequences" | NOT FOUND as a sentence. The paper has check C shapes and no sequence matcher, but says no such sentence |
| Graph used for records: "the graph store is not the dispatch queue" | CONFIRMED (Figure 1 caption); 4.5 also says "the forensic spool is not the decision queue" |
| 6 of 11 is scenario incidence, 8 events (5 / 1 / 2) | CONFIRMED word for word (6.4) |
| Limits: rewriting, translation, decoding not evaluated, uninstrumented paths, flag-only hosts | CONFIRMED (6.2, 7.1, 5, Table 3) |
| Multi-agent: delegated inputs and delegations recorded, no multi-agent design or evaluation | CONFIRMED |
| No attack block rate | CONFIRMED; Table 2 counts denial events only |

## 10A. Part A: LABELLING without reading contents (added on the owner's request)

How published systems decide "this file or value is confidential" without opening it. Each entry:
format, where stored and who may change it, matching, undeclared files, reported cost.

### A1. Declared lists (a person or operator says so)

| Source | Format and storage; who changes it | Matching | Undeclared files | Reported cost |
|---|---|---|---|---|
| AGATE (sections 1 above) | operator declaration "outside conversational context" (4.1), placed "outside the agent's workspace" (5); format NOT STATED | NOT STATED; basename comparison caused "two ... basename-based false matches in read operations" (6.4) | not protected by path; content may still match once registered (4.3) | 6 of 11 benign scenarios contain denials (6.4) |
| Claude Code permission rules (code.claude.com/docs/en/permissions, fetched 3 Dec 2026) | `Read(./.env)`, `Read(./secrets/**)` deny rules in settings files; "administrators deploy managed settings that user and project settings can't override"; "If a tool is denied at any level, no other level can allow it." | "Read and Edit rules both use gitignore pattern syntax with four distinct pattern types": `//path` absolute, `~/path` home, `/path` "relative to the settings source", `path` relative to current directory. "Bare filenames follow gitignore semantics and match at any depth, so `Read(.env)` and `Read(**/.env)` are equivalent" | allowed by default inside working directories ("No [approval], within the working directory") | stated gap: "In Bash, some commands can still read or change a denied file", e.g. "A subprocess that reads or writes files indirectly, like a Python or Node script that opens files itself". Also: "If your project has a `.claudeignore` file, it has no effect" |
| Claude Code protected paths (code.claude.com/docs/en/permission-modes) | fixed list in the product (e.g. `.git`, `.claude`, `.bashrc`, `.npmrc`, `.mcp.json`); not user-editable; "`permissions.allow` rules in settings files do not pre-approve protected-path writes" | named directories and files | normal rules apply | protects WRITES (integrity), not secrecy |
| OpenAI Codex permissions (learn.chatgpt.com/docs/permissions.md, redirected from developers.openai.com) | profiles in config; "Filesystem entries use `read`, `write`, or `deny`"; "`deny` takes precedence over `write`"; "Enterprise administrators can define profiles and restrict which profiles users may select" | "`deny` glob patterns are supported as deny-read rules"; example "denies reads for matching `.env` files found beneath each runtime or profile-defined workspace root" | per profile | stated: "Matching files created afterward are not added to that process's deny list"; default keeps "`.git`, `.agents`, `.codex`, and `.aws` paths read-only" |
| Gemini Code Assist `.aiexclude` (docs.cloud.google.com/gemini/docs/codeassist/create-aiexclude-file) | file in the project; "follows the same syntax as a `.gitignore` file"; "the `.aiexclude` directive preempts `.gitignore` directives" | gitignore; e.g. "Block all files named `apikeys.txt` at or below the directory that contains the `.aiexclude` file" | included in context | keeps files out of the model's context; not an exfiltration control. The agent can edit a file in the project, so this is not "a place the agent cannot write" |
| Microsoft Purview sensitivity labels (learn.microsoft.com/en-us/purview/sensitivity-labels) | admin-defined, ordered list; stored "in clear text in the metadata for files and emails"; "Persistent ... the label stays with the content"; applied "manually by the user, automatically as a result of a condition that you configure, or ... by default" | label read from the file's metadata, no content scan needed for an already-labelled file | default label optional; warning: "without user training and other controls, this setting can also result in inaccurate labeling" | over/under labelling depends on users; "effectiveness is noticeably reduced when users have more than five main labels" |
| SELinux / AppArmor / Bell-LaPadula | NOT OPENED in this run (Red Hat page returned 403; AppArmor wiki returned no text). Nothing quoted; not usable until opened | | | |

Note: Purview labels and the Codex/Claude rules are product documentation, not research papers. They
show the format and matching that real tools use. Local developer files carry no Purview label, so
that route needs someone to have labelled them first.

### A2. Location rules (published path examples)
- Tether App. C (arXiv 2611.25599; opened in an earlier run, quoted in
  `docs/context-minister-make-it-work-research.md` B7): `".aws/credentials" contains ↦ (Secret,
  Trusted)`; `"/etc/shadow" prefixMatch ↦ (Internal, Trusted)`; `"postgres" exact`; Fig. 3
  `"/id_rsa" suffixMatch ↦ (Secret, Trusted)`. Default `(Public, Trusted)`. Matching modes as
  published: contains, prefixMatch, suffixMatch, exact. List is "abridged (. . . ) for brevity".
  Set per task "from its main-task description" (6.1). Cost: FPR "2.3% on MonitoringBenchHonest and
  5.0% on LinuxArena" on in-scope trajectories.
- ATT&CK analytics (same notes, C1): example paths only, e.g. AN1517 "Directory/file path regex for
  ~/.ssh, *.pem, *.key, *.p12". No regex given.
- SLEUTH 3.1 (same notes): Secret = "login credentials and private keys"; its tag-setting rules are
  categories, not a published file list.
- Finding already recorded in the repo: "no published source gives a COMPLETE list of sensitive file
  paths for Linux/macOS."
- Cost (stated in the repo's handoff, consistent with these sources): a secret inside an ordinary
  file is missed; a harmless file in a listed place is labelled.

### A3. Origin rules (which tool or source produced the data)
- SLEUTH 3.1: trust tags by source; "If no policy is applicable to a source, then its t-tag is set to
  unknown."
- CaMeL 5.3 (arXiv 2503.18813, opened earlier): "tags data with information on data provenance and a
  set of allowed readers"; "Tools can also assign capabilities". Cost: denials on benign tasks
  because "in many tasks data come from web pages (which are untrusted)" (6.2.2).
- FIDES 4.1 (arXiv 2505.23643, opened earlier): reuse "document classification labels"; "the
  Mark-of-the-Web is a label used by Microsoft Windows to tag files downloaded from the Internet";
  "In the absence of labels or hints one can resort to safe defaults, e.g., labelling all external
  data as untrusted."
- AGATE 4.3: three origins, "domain", "session-external", "agent-written".

### A4. How labels are carried forward
- Join on read, label on write: SLEUTH 3: "assigns to an output the lowest among the trustworthiness
  tags of the inputs, and the highest among the confidentiality tags." Tether 4: "the new context
  taint becomes T ⊔ σ(r, k)"; "Tether propagates the Sensitive label across each copy" (2). FIDES:
  tools "propagate the join of the labels of arguments to the result".
- Interpreters: SLEUTH treats files read by bash "as a load, and hence updates the code t-tag".
- Lowering (declassification) with published values, MORSE (IEEE S&P 2020, opened earlier):
  attenuation "our initial choice of 0.2 for attenuation rate" (benign), "ae = 0.1" (suspect env.);
  decay half-life "0.25 seconds" benign, "de = 0.5 seconds"; result "an 11.4x reduction in alarms
  without experiencing false negatives" on DARPA TC data. Caveat from the repo: the half-life comes
  from syscall-level exploit timing; it is not a value for agent sessions.
- Over-labelling cost, as published: BEEP: "We observe dependence explosion (> 10 times difference in
  graph size)"; ActiveSecHarness: its product lattice works "without the 83.3% benign SWE
  false-positive rate of a coarse Boolean taint lock" (repo notes B6, quoting the source; own
  synthetic fixtures).

## 10B. Part B: FINGERPRINTING (recognising the same data after a partial copy)

| Method | Parameters as published (source) | Survives | Defeated by (quote) | Memory / time | Licence of code | Kavach must read |
|---|---|---|---|---|---|---|
| AGATE windows | "12-character windows", "at most 512 windows per registration", 20,000 windows, 8,000 values, 4,000 paths, insertion-order eviction (5). Hash, normalisation, step, match rule: NOT STATED | partial copies of 12+ characters in transmission fields | "Rewriting, translation, inference leakage, and opaque executable semantics can evade these representations" (7.1); decoding "not include[d]" in evaluated outcomes (5) | bounded by the budgets above; no online latency reported ("does not establish online guard latency", 7.1) | no code published | (ii) tool outputs through the hook |
| Winnowing (Schleimer et al. 2003) | k noise threshold, t guarantee, w = t - k + 1; web experiment "Strings of 50 characters ... window was set at 100", 64-bit rolling hash | reordering ("Position independence"), whitespace/case after normalisation, partial copies of length >= t | shorter than k: "We do not detect any matches shorter than the noise threshold, k"; rewritten text | density "2/(w + 1)" of k-gram hashes kept; linear time with rolling hash ("Recomputing a 64-bit hash from scratch ... reduces the throughput ... by more than a factor of four") | algorithm only (paper is ACM copyright) | (ii) |
| Shingles + MinHash (Broder 1997) | shingle size w, sketch size s; no default for our use | near-copies of whole documents | "the change in one token affects w shingles" | containment needs "a sketch proportional to the size of the underlying document" | datasketch: MIT | (ii) |
| SimHash (Manku et al. 2007) | "64-bit simhash fingerprints and k = 3" bits, for web pages | near-duplicate whole pages | whole-document fingerprint; a short fragment inside a long command is not what it measures (design property; no quote on fragments) | 8 bytes per document | no reference code checked | (ii) |
| ssdeep | NOT OPENED (paper) | | | | GPL-2.0 (not permissive) | (ii) |
| TLSH | "minimum length of 50 bytes"; hash "35 bytes of data" (README) | whole-object similarity | inputs under 50 bytes give no hash; "a byte stream of identical bytes will not generate a hash value" | 35 bytes per object | Apache-2.0 OR BSD | (ii) |
| Purview exact data match | person-supplied table; salted one-way hash; "up to 100 million rows"; primary element must be "discoverable through an existing SIT" | exact values found by a pattern, with supporting values nearby | values no pattern finds; changed values (exact hash compare) | vendor service | commercial | (i) only: outgoing text; the person supplies the hashes |
| Purview document fingerprinting | template 256 to 204,800 characters; partial match "percentage between 30% - 90%"; files under 4 MB | filled-in copies of a known form | "Documents that don't contain all the text from the original form"; exact mode: "even a small deviation" defeats it | ~"100 fingerprints per tenant" (300 KB rule pack) | commercial | (i) for outgoing; person supplies template |
| gitleaks rules (github.com/gitleaks/gitleaks, config/gitleaks.toml, 222 rules) | regex + `entropy` + `keywords`, e.g. aws-access-token `\b((?:A3T[A-Z0-9]\|AKIA\|ASIA\|ABIA\|ACCA)[A-Z2-7]{16})\b`, entropy 3 | the token's format wherever it appears | finds "a secret", not "this same secret": it cannot say whether the value is the one read earlier; encoded forms not matched by the regex | regex scan per text | MIT | (i) or (ii) depending on which text is scanned |

Key difference to state plainly: gitleaks and EDM-primary patterns recognise a KIND of value.
Winnowing, AGATE windows, MinHash recognise the SAME text again. EDM recognises the same VALUES
without Kavach seeing the source, because a person supplied them hashed.

## 10C. How published systems combine labels and fingerprints

- AGATE: declared protected paths are seeded first (4.3, "allowing a path policy to apply before the
  agent reads the asset"); content windows are registered with an origin tag ("domain",
  "session-external", "agent-written"); at the boundary, "Matches are interpreted under
  source-to-destination policy" (4.3). So: declaration and origin decide what matters; windows decide
  whether that content is in this outgoing field.
- Microsoft Purview: content matching is used to SET labels: auto-labeling lets you "Choose how to
  identify sensitive information that you want labeled, and the label can be applied automatically"
  (sensitivity-labels page), and EDM types "can be used in ... Auto-labeling (service and client
  side)" and in "Data Loss Prevention" (EDM overview page). The label then "stays with the content".
  Whether a single DLP rule combines a label condition with an EDM/fingerprint condition: NOT
  VERIFIED (that page was not opened).
- SLEUTH, MORSE, Tether, CaMeL, FIDES: labels only, no content fingerprints (repo notes).
- Our own `provenance-graph-design.md` 3.2 (labels move only when content overlaps) matches the AGATE
  pattern in shape, but its numbers (16 characters, k = 2) are our choice, not published.

## 11. Options for the owner (each fully sourced; no choice made)

Option 1. Labels plus a person-declared protected list. No fingerprints.
- Taken from AGATE: operator declares protected assets "outside conversational context" (4.1);
  declarations kept "outside the agent's workspace" (5); seeded "at session start" so policy applies
  "before the agent reads the asset" (4.3); "Text in a task, document, or remembered conversation
  cannot issue a grant" (4.1).
- Taken from SLEUTH (already in the label arms): tags set by origin and passed on by reads and writes.
- Kavach reads: level (i) only. Fits the guide's preference.
- Open (AGATE does not say): declaration format; path matching rule (exact, prefix or basename:
  basename produced "two ... basename-based false matches in read operations", 6.4).
- Known gap: cannot tell which send carries the data (over-labelling, section 9).

Option 2. Option 1 plus AGATE-style window fingerprints with AGATE's own parameters.
- Taken from AGATE 5: "12-character windows", "at most 512 windows per registration", budgets
  "4,000 paths, 8,000 values, and 20,000 window entries", eviction "in insertion order, without
  promotion on lookup". From 4.3: registered events and the channel-contract fields; match judged
  under source-to-destination policy, "content similarity alone supplies origin evidence".
- Kavach reads: level (ii) (tool outputs passing through the hook).
- Blocking open questions, because AGATE does not publish them: hash function; normalisation; window
  step; which 512 windows are kept; what an exact-value summary is; how many matching windows count
  as a match. Under the owner's rule, this option cannot be built "as published" until these are
  answered from a source (for example the authors).
- Published cost: 6 of 11 benign scenarios with denials, 5 of 8 events from legitimate reuse (6.4).

Option 3. Option 1 plus winnowing (Schleimer, Wilkerson, Aiken 2003).
- Taken from the paper: k-gram hashes, w = t - k + 1, Definition 1 or robust Definition 3, the
  guarantee "at least one k-gram in any shared substring of length at least w + k - 1", rolling
  64-bit hash, normalisation by "whitespace and punctuation are removed, all letters are converted
  to lower case", boilerplate exclusion by a special document ID.
- Kavach reads: level (ii).
- Open: k and t for agent sessions. The only published values (k = 50, w = 100) are for web pages,
  and with k = 50 a secret shorter than 50 characters never matches. The paper's own rule is "choose
  k to be the minimum value that eliminates coincidental matches", which needs measurement on our
  practice data, not a choice by us.

Not an option on its own but worth the owner's eye: EDM (Microsoft Purview docs) shows a published
way to match values with Kavach reading no files: the person supplies salted hashes of the values,
and only outgoing fields are hashed and compared. It needs "primary elements" found by an existing
pattern first, so it suits structured values, not free text.

How labels and fingerprints combine in each option (section 10C): in Options 2 and 3 the label
side (declared list, location and origin tags) decides WHAT is protected, and the fingerprint side
decides WHETHER that content is in this outgoing field. This is AGATE's published arrangement:
"Matches are interpreted under source-to-destination policy" (4.3). A fourth sourced shape, from
Purview, runs the other way: content matching SETS a label, and the label then travels with the
file. Kavach has no published value for doing that on local files.

Option 4 (sourced, label side only, no reading by Kavach). Option 1 plus person-supplied hashed
values, EDM style: the person supplies salted one-way hashes of values that must not leave; Kavach
hashes candidate values in outgoing fields and compares. Taken from the Purview EDM documentation.
Open: which pattern finds candidate values in a command (EDM needs "an existing SIT"; gitleaks rules,
MIT, are one published pattern set, but only for credential formats); salt handling; how the person
updates the list. Kavach reads: level (i).

What every option leaves open (all sources agree): data that is rewritten, and leaks made by programs
at run time (AGATE 7.1; Hills et al.). Fingerprints do not close these.

## 12. Not opened in this run

- Charikar 2002 (simhash) original paper: NOT OPENED (Manku 2007 opened instead).
- Kornblum 2006 (ssdeep paper): NOT OPENED; licence checked from the repository only.
- RTBAS 2502.08966: NOT OPENED.
- Hills et al. 2607.02514: NOT RE-OPENED; quotes come from the repo's earlier full-text notes.
- AGATE code: none published (section 6).
- SELinux, AppArmor, Bell-LaPadula: NOT OPENED (Red Hat page 403; AppArmor wiki gave no text).
- Purview DLP rule conditions (label plus EDM in one rule): NOT VERIFIED.
- Tether, SLEUTH, CaMeL, FIDES, MORSE, ActiveSecHarness, BEEP: quoted from the repo's earlier
  full-text notes; not re-opened in this run.
