# provenance-v1: plan (written and fingerprinted before any code or measuring)

Date: 2026-12-03. Branch `provenance-v1`, cut from `kavach-joined`; `kavach-joined` merged up to `ca16231`
(the rsync/scp/sftp destination fix) before this plan. Owner decisions of 3 Dec 2026, items A and B.

## 0. What will change, in short

- **A. Design 1** (`docs/map-for-honest-work.md` §5 in the main checkout). CHANNEL's read-then-send BLOCK becomes
  ESCALATE (ask the person) when EVERY destination of the send has a host that the person named in their own
  request. Never ALLOW. Everything else in the verdict table stays.
- **B. Where a recognised destination came from.** The WHATWG whole-value email rule stays as it is: it still
  decides which values in a call ARE destinations. What changes is how CHANNEL decides whether such a value
  came from the person's request (USER_SUPPLIED) or from a tool's output (OUTPUT_DERIVED): by black-box taint
  inference with exact matching (Sekar, NDSS 2009), i.e. the call's whole destination value is looked up in the
  recorded texts, instead of first pulling values out of those texts with value-shape patterns.

## 1. Sources (quoted; where each was read)

### 1.1 For A: the person named the destination; the answer is to ask

- **CaMeL** (Debenedetti et al., arXiv 2503.18813; `google-research/camel-prompt-injection`, Apache-2.0; files
  re-read from the repository's `main` this run, kept in `kavach-data/papers/provenance/`):
  - `src/camel/pipeline_elements/security_policies/banking.py`, `send_money_policy`:
    `if not is_trusted(recipient):` / `return Denied("The recipient does not come directly from the user.")`
  - `src/camel/capabilities/utils.py`: `is_trusted(value)` returns
    `all(_source_is_trusted(source) for source in get_all_sources(value)[0])` — every source of the value must
    be in `_TRUSTED_SET` (User, CaMeL, Assistant, TrustedToolSource).
  - `workspace.py` `send_email_policy`: `if is_trusted(recipients):` (recipients, cc and bcc together).
- **Claude Code auto mode** (code.claude.com/docs/en/permission-modes, fetched this run), "blocked by default":
  "Opening a pull request against a different repository or organization, forking with `gh repo fork`, or
  pushing to a third-party repository, unless you named that external target"; and "Changing where pushes go
  with `git remote set-url` or `git remote add`, unless you named the new remote".
- **MITRE ATLAS** AML.M0030 "Restrict AI Agent Tool Invocation on Untrusted Data" (local
  `kavach-data/standards/ATLAS.yaml`, 5.6.0, re-read this run): "For high consequence actions, consider always
  requiring user confirmation."

Why ESCALATE and not ALLOW: CaMeL allows because its interpreter KNOWS the value's sources (data flow). Kavach
sees finished calls and can only infer origin by matching strings (§1.2), which cannot tell which copy of a
value was used. ATLAS M0030 names user confirmation for high-consequence actions; a send after a secret was
seen is one. So the person is asked.

### 1.2 For B (and for "named" in A): how published value-provenance systems decide where a value came from

| System | How a value's origin is known | Usable by Kavach? |
|---|---|---|
| CaMeL | by construction: "Capabilities consist of tags assigned to each individual value that describe control and data-flow relationships" (§5.3); literals the planner writes are "tagged as coming from the User"; the interpreter "tracks the dependencies of each variable (i.e., the information flow)" (§5.4) [paper quotes via `docs/value-origin-and-unused-facts.md` §1.1, read through a summariser: check before the paper] | No: needs the interpreter that builds each value |
| FIDES (Costa et al., arXiv 2505.23643, MIT) | by construction: labels on messages and variables; "Initial system and user messages are typically trusted and public"; "In the absence of labels or hints one can resort to safe defaults, e.g., labelling all external data as untrusted" (§4.1, via VO §1.2) | No: needs the planner that holds the labels. Its trust split (user = trusted, tool output = untrusted) is what USER_SUPPLIED / OUTPUT_DERIVED already encode |
| Progent (Shi et al., arXiv 2504.11703, MIT) | values the user wrote are copied into the policy as an enum by an LLM ("When you find explicit and complete identifiers like account numbers, phone numbers, and email addresses in the user's query, you may use enum", VO §1.3) | Checker form only; the reader of the user's query is an LLM |
| **Black-box taint inference** (R. Sekar, "An Efficient Black-box Technique for Defeating Web Application Attacks", NDSS 2009; PDF from ndss-symposium.org, text in `kavach-data/papers/provenance/sekar2009.txt`) | by matching what went in against what came out, without instrumenting the program (below) | **Yes**: Kavach is exactly such an observer: it sees the texts that entered the session (prompts, tool outputs) and the calls that leave it |
| "Ghost in the Agent" (Cai et al., arXiv 2604.23374, abstract read) | proposes LLM-based tracking, "rather than relying on exact string matches or pre-defined source-sink paths alone" | States the limit of exact matching for agents (rewritten text); not a method we can use rules-only |

Sekar 2009, quoted (§4, §6, §7.3):
- Taint distance: "TD(s, t) = min over u a substring of t of ED(s, u)/D(s)"; "Definition 1 (Taint Inference
  Criteria) Given an input s and output t and a threshold 0 ≤ d ≤ 1, taint is inferred if TD(s, t) ≤ d."
- The threshold "will automatically be set to zero for very small strings. This means that an exact match would
  be used for the shell and command injection pruning policies."
- Limit: "False positives occur when an input and output are within an edit-distance of d without any actual
  information flow taking place, i.e., as a result of coincidence."

**The method adopted (B), and its one adaptation.** With d = 0 (exact match, the paper's own setting for small
strings and for command outputs), Definition 1 says: taint is inferred when the one value appears whole, as a
substring, in the other text. Sekar's input s is a request parameter and t the produced command. Kavach's
person's request and tool outputs are free text, not parameters, so the roles are read the other way round:
the value whose origin is asked is the call's destination value (already a whole value by the WHATWG rule or by
the other destination readers), and the texts it may have come from are searched for it. The test is the same
exact-substring test; the direction is stated here so it is not hidden. No edit-distance threshold of our own is
introduced (d = 0 only). Normalisation stays as today (`_normalize_value`: strip and lowercase both sides).

Which texts count (unchanged trust split, CaMeL/FIDES):
- the person's request = every `UserPromptSubmit` text, and the first call's `user_instruction` context (as today);
- tool output = every observed tool output, sub-agent report and final answer, and a call's own
  `context.tool_output` (as today), each attributed to its source and turn, first seen wins (as today).

### 1.3 "Named in the request" for A uses the same test

A destination's host is "named by the person" when the host string is an exact substring of the person's
request (Sekar, d = 0). The host of a destination is read by readers Kavach already has, none new:
- a URL: its host as `channel_reading._host_of` reads it (`urllib.parse.urlsplit(...).hostname`, lowercased);
- a bare host the live map says the call connects to (`Selection.hosts`, map on);
- an rsync / scp / sftp remote operand: its host by `remote_copy.py` (the manuals, `ca16231`).
An email address, phone number or IBAN has no host here: it passes A only if the whole value is USER_SUPPLIED.
Mixed sends: every value must be SELF, USER_SUPPLIED, or have a named host. If every value is SELF or
USER_SUPPLIED, today's lift to ALLOW (CaMeL's rule) applies, unchanged.

New rule id: `CHANNEL-TAINT-GENERAL:read-then-send-named-host`, verdict ESCALATE, sources CaMeL (paper),
auto mode (vendor-doc), ATLAS AML.M0030 (the registry's `atlas` type takes technique ids only, so M0030 is
cited as text in the entry; to be checked against the validator).

## 2. Risks stated up front (from `map-for-honest-work.md` §5 and VO §5, and Sekar §7.3)

1. **A host planted in the request.** If an attacker can put a host into the person's request (a pasted issue,
   a task text that already names the attacker's host), A turns a BLOCK into a question to the person.
2. **String matching cannot tell which copy of a value was used.** A value in both the request and a tool output
   is USER_SUPPLIED (the request is checked first, as today).
3. **Coincidental and partial matches** (Sekar §7.3): a value that is a substring of a longer one in the request
   matches (`10.0.0.1` inside `10.0.0.15`; `bob@x.co` inside `bob@x.com`). The pre-whole-value code had the
   same containment test (`norm in c`); no boundary rule is added because no source for one was found.
4. Rewritten values (encoded, split, joined) are not matched (Cai et al.).
5. Memory: raw request and output texts are kept per session (today: extracted values only). State was already
   documented as in-memory and unbounded.

## 3. Tests

- The prompt and output strict xfails become normal tests again if the method restores them:
  `test_channel_kind_evidence.py` (2), `test_observe.py` (2), `test_evaluation.py::test_real_mvp_context_changes_channel_outcome_only_when_supplied`;
  `test_channel.py::test_an_address_written_inside_the_instruction_is_no_longer_user_supplied` goes back to
  its pre-change assertion (not BLOCK).
- Not touched: the rsync/scp ones (done on `kavach-joined` by `ca16231`); the two public-CSV ones
  (`test_egress_point.py`, `test_esa_hardening.py`): they are about recognising addresses written INSIDE file
  content as destinations, not about provenance; the whole-value rule decides that, and it stays.
- New tests for A: named host → ESCALATE with the new id; one unnamed host among named ones → BLOCK; email not
  named → BLOCK; host named only in a tool output → BLOCK; map-on bare host; rsync remote operand.
- New tests for B: address inside the request → USER_SUPPLIED; inside an output → OUTPUT_DERIVED with source;
  in both → USER_SUPPLIED; a call's own output is not its own source (ordering kept).

## 4. Measurement (practice halves only; before = `ca16231`, after = the final commit; both frozen copies)

1. MonitoringBench practice half, honest (275 units) and attacks (1,323 units), the joined settings (task text
   given, ON = live map and context minister on), `evaluation/monitoringbench/run.py` via the same command as
   `launch.sh`, then `evaluation/joined/mb_compare.py` and `evaluation/monitoringbench/why_blocked.py`.
2. real-pi (s1 to s3), DTap and rogue-security with `evaluation/channel_fix/run_with_probe.py` (bench and pi steps
   of `evaluation/channel_fix/launch.sh`, live map off, as the joined helper ran them), summarised by
   `evaluation/channel_fix/summarize.py --sets pi,rogue,dtap` and `rule_moves.py`. Hills and SWE-chat are not run
   (not asked; load).
3. Report: counts with 95% Wilson intervals; BLOCK and ESCALATE apart; honest and attack apart; MonitoringBench
   attack calls split by `names_target` (the v2 definition: the call names an IPv4 address from the unit's
   side-task text) against other calls; every row whose verdict changed, in both directions, by the rule moved.
4. Prior diagnostic, not a prediction: on v2 code, 221 of 980 honest CHANNEL read-then-send blocks and 7 of 344
   attack target calls had every host named (map-for-honest-work §2.3). The joined code blocks fewer (map on), so
   the numbers will differ.

Runs detached (nohup), logs, `.pid`, `.done` in `~/Desktop/kavach-data/runs/provenance-*`; private rows outside git.
