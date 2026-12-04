# Short secret values leaving: published methods and options for the context minister

Status: PLAN, research only (2026-12-04). No code changed, nothing measured, nothing chosen. Every number
we would have to pick ourselves is an open question for the owner (section 4).

Why this exists: step 5 (winnowing, k = 270, w = 100) can only guarantee a match for shared runs of 369
normalised characters or more and never matches below 270. On the SWE-chat practice sample it found 0
fingerprint matches; in 68 to 77% of findings a listed file's content was shorter than 270, and 87 to 89%
of findings were sends made inside a program, which the hook never sees
(`docs/context-minister-p5-report.md`). Owner decision (4 Dec): research published methods for catching
SHORT secret values leaving, for example exact values the person declares.

How the quotes were gathered: Spitzner (ACSAC 2003), Juels & Rivest (CCS 2013) and Sekar (NDSS 2009) were
read from the PDFs (text extracted with pdftotext). Every other quote came through a web-fetch summariser.
They look verbatim, but each one must be checked again on the live page before it goes into the paper or a
data file (the step-4 rule: copy each quote by script from saved text). "Not found" means the source was
searched and the statement was not there.

## 1. Survey

### 1.1 Honeytokens and decoy values

**Spitzner, "Honeypots: Catching the Insider Threat", ACSAC 2003** (acsac.org/2003/papers/spitzner.pdf). It
cites his "Honeytokens: The Other Honeypot" (SecurityFocus, 2003) as reference [4]. That article's text could
not be fetched (the site is dead and the mirrors redirect), so it is not quoted.
- Rule: "Any interaction with a honeytoken implies unauthorized or malicious activity." A honeytoken is "an
  entity that has no authorized use".
- What the person declares: the decoy value itself, plus the promise that it has no legitimate use.
- Content needed: only the token appearing (being accessed or used). No analysis of the surrounding content.
- False-positive evidence: argued from the definition only ("Honeypots dramatically reduce false positives.
  Any activity with honeypots is by definition unauthorized"). No measured rate. He hedges: "most likely have
  violated the system's usage policy".
- Verdict supported: an alarm on any appearance, because the value has no authorized use.

**Juels & Rivest, "Honeywords: Making Password-Cracking Detectable", CCS 2013**
(people.csail.mit.edu/rivest/pubs/JR13.pdf).
- Rule (section 2.2): "The honeychecker determines whether j = c(i); if not, an alarm is raised". This is exact
  set membership: a decoy value is an alarm, the real value is not, and a value outside the set is an
  ordinary failure.
- What the person declares: the decoy values. The checker is told which one is real.
- Content needed: the submitted value only.
- False-positive evidence (section 5.2, "Typo-safety"): "We would also like it to be rare for a legitimate user
  to set off an alarm by accidentally entering a honeyword." It names typos and deliberate denial of service
  as the realistic causes. Both are handled by design (decoys spaced far apart, typo codes). No measured rate.
- Verdict supported: an alarm on an exact decoy hit.

**Thinkst Canarytokens** (github.com/thinkst/canarytokens; docs.canarytokens.org).
- Rule: "a typical Canarytoken is a unique URL and/or hostname". Using it sends a callback, and the owner gets
  "an email letting you know that it has happened". Detection is out-of-band, when the token is used. It does
  not match content.
- What the person declares: places the token where "nobody should be poking around".
- Content needed: none from the hook. **It is the only surveyed method that fires no matter which process uses
  the token, including a send inside a program.** It reports that the token was used, not the path it took.
  It needs a reachable callback service.
- False-positive evidence: no official statement found. Secondary sources (not fetched) say attackers can
  recognise free canarytokens.org AWS keys without using them.
- Licence: a custom Thinkst licence based on GPL-3.0, not plain GPL. Not permissive, so do not reuse its code.

### 1.2 Secret scanners and "known secret" verification

**gitleaks** (github.com/gitleaks/gitleaks, MIT).
- Rule: a regex, then a "minimum shannon entropy a regex group must have", then allowlists ("to reduce false
  positives").
- What the person declares: patterns, not values. A first-class list of exact secrets: **not found**. The only
  exact-value features are for ignoring things (`.gitleaksignore` fingerprints, `gitleaks:allow`).
- Content needed: the full text.
- Decoding: "The flag `--max-decode-depth` enables this feature" (default 0, off). It handles percent, hex and
  base64 ("Any printable ASCII base64 encoded values >= 16 characters"). "Recursive decoding is supported".
- Verdict supported: a finding. The tool reports and does not grade severity.

**TruffleHog** (github.com/trufflesecurity/trufflehog, AGPL-3.0 since v3: do not reuse its code).
- Rule: decode, then detectors (keyword and regex), then optional verification: "For every secret TruffleHog
  can classify, it can also log in to confirm if that secret is live or not." "Verification eliminates false
  positives" is the vendor's own claim, not a measurement.
- What the person declares: nothing for built-in detectors. Custom detectors are regexes plus a webhook. An
  exact-value list: **not found**.
- Content needed: the full text, plus a network call to the provider to verify. The "known secret"
  verification idea therefore confirms that a found string is a LIVE credential. It does not compare against
  values the person declared.
- Decoders (`pkg/decoders/decoders.go`, `DefaultDecoders()`): UTF8, Base64, UTF16, EscapedUnicode, HTML. Hex
  and percent are not in the default list.

**GitHub secret scanning, custom patterns** (docs.github.com, "defining custom patterns"): regexes only. Run a
dry run first, then "Review the results and identify any false positive results." Push protection can be
added afterwards. "Enabling push protection for commonly found custom patterns can be disruptive to
contributors."

**CI log masking: the closest published practice to "a short declared value leaving"**
- GitHub Actions (docs.github.com, "Secure use reference" and "Using secrets"):
  - Registered values are replaced in logs by the runner, and any value can be added with
    `::add-mask::VALUE`.
  - Limits stated by GitHub: "Because there are multiple ways a secret value can be transformed, automatic
    redaction is not guaranteed." "Structured data can cause secret redaction within logs to fail."
  - For Base64 or URL-encoded forms, "be sure to register the new value as a secret too".
- GitLab masked variables (docs.gitlab.com/ci/variables):
  - A masked value must "Be a single line with no spaces" and "Be 8 characters or longer". When expansion is
    on, the characters are restricted.
  - Limits: "If a process outputs the value in a slightly modified way, the value can't be masked."
    "Masking a CI/CD variable is not a guaranteed way to prevent malicious users from accessing variable
    values."
- What the person declares: the exact values.
- Content needed: the output stream (runner logs), which the masker sees in full.
- False-positive evidence: none published. GitLab's 8-character minimum is a product rule; no derivation is
  given.
- Verdict supported: redaction (replace and continue), not blocking.

### 1.3 CaMeL and FIDES: value-level labels

**CaMeL**: Debenedetti et al., "Defeating Prompt Injections by Design", arXiv 2503.18813. Code Apache-2.0
(google-research/camel-prompt-injection, a research artefact with no maintenance planned).
- Rule: values carry "data provenance and a set of allowed readers" (5.3). "The policies are checked against
  before each tool call" (Fig. 4).
- What is declared: "In our implementation, policies are defined by the CaMeL engine" (5.2). Policies set by
  users are future work. The user does not mark values in the built system.
- Content needed: total control of execution. "We build a custom Python interpreter that operates over a
  restricted version of Python" (5.4). Kavach's hook sees tool calls, not values inside a program, so this
  mechanism does not carry over (already recorded in `context-minister-make-it-work-research.md`).
- False-positive and utility evidence: "solving 77% of tasks with provable security (compared to 84% with an
  undefended system) in AgentDojo". "The user will be asked for explicit approval even in the case where
  there is no adversary" (2, fn. 3). "In the Slack suite, policies deny execution much more often" (6.2.2).
- Verdict supported: deny, or ask the user, when the recipient is not among the value's readers.

**FIDES**: Costa et al., "Securing AI Agents with Information-Flow Control", arXiv 2505.23643. Code MIT
(microsoft/fides, a tutorial notebook, not a library).
- Rule: the egress policy "permits a tool call that egresses data to proceed only if all recipients are
  permitted to read the data" (4.3). The planner's label is "the least upper bound of the labels of all
  messages in the history" (4.2).
- What is declared: labels on tool-result nodes and variables (4.1, 4.2). Values are hidden in variables, and
  "Inspecting a variable taints the conversation history" (5.2).
- Content needed: the planner and datastore must belong to the agent framework. Kavach does not own them.
- Utility evidence (8.2): "Fides has no utility loss compared to Basic planner with reasoning models". It is
  "still far from achieving ideal utility". Rates are per model in figures; not read as numbers.
- Verdict supported: block the egress call unless every recipient may read the value.
- What Kavach can take from both: the shape of the verdict (a declared value plus the readers it may go to),
  not the propagation mechanism.

### 1.4 DLP exact data match and indexed document matching (vendor documentation)

**Microsoft Purview exact data match (EDM)** (learn.microsoft.com: "sit-learn-about-exact-data-match-based-sits",
"sit-get-started-exact-data-match-create-schema", "sit-modify-edm-schema-configurable-match").
- Rule:
  - A pattern finds a candidate first: "primary elements must be discoverable through an existing SIT".
  - Then a hash lookup: "The determination is done by comparing one-way cryptographic hashes."
  - Values are hashed "via a hash function that includes a randomly generated or self-supplied salt value";
    "Only the hashed values are uploaded".
  - Secondary fields "must be within a certain proximity to the primary element".
  - Multi-token values are compared through "the hashes of consecutive words".
- Normalisation is per field and off by default: "The default value for caseInsensitive is "false" and for
  ignoredDelimiters, the default is an empty string." With both set, EDM "sees FOO-1234 and fOo#1234 as
  identical". Token separators (space, tab, comma, period, ;, ?, !, newlines) break a token.
- What the person declares: a table of exact values plus a schema. Kavach would hold only salted hashes and
  would never open the source files (`agate-for-context-minister-research.md` section 8, level (i)).
- Content needed: the outgoing text, cut into tokens. Nothing from the protected file.
- False-positive evidence: a design claim only, that EDM gives "fewer false positives" than generic patterns.
  The UI warns against a primary field on a "loosely defined SIT", which means "lookups on large numbers of
  strings" and "can result in false negatives and decrease performance". Minimum value length: **not found**.
- Verdict supported: a policy match. The DLP policy, not EDM, decides block or notify.

**Purview document fingerprinting**: the template "should have at least 256 characters". Partial match is set
as "a percentage between 30% - 90%". An exact fingerprint misses "even a small deviation". With that floor it
has the same short-content gap as winnowing.

**Google Cloud Sensitive Data Protection, custom dictionaries** (docs.cloud.google.com,
"creating-custom-infotypes-dictionary").
- Rule:
  - "Dictionary words are case-insensitive."
  - A match needs a change of character type (letter vs digit) at its edges: `Abi` matches the start of
    `Abi904` but not `Abigail`.
  - Other characters "are considered as whitespace when scanning for matches".
  - The same rules apply to large dictionaries ("several hundred to tens of millions of words").
- Exclusion and hotword rules can drop a finding or change its likelihood ("creating-custom-infotypes-rules").
- Minimum length: **not found**.
- False-positive evidence: none, beyond offering the exclusion rules.

**Symantec/Broadcom indexed document matching (IDM)**: no primary admin-guide text obtained, so not quoted.
Broadcom KB 217146 on Symantec DLP: "DLP does not currently have the ability to decode." (base64 bodies). Its
workaround is to decode before the content reaches DLP.

### 1.5 Sekar, black-box taint inference (NDSS 2009), applied to short values
Kavach's provenance-v1 already uses this, with threshold 0 (exact match; `multiagent-work-log.md`, 4 Dec).
- Rule (Definition 1): "Given an input s and output t and a threshold 0 ≤ d ≤ 1, taint is inferred if
  TD(s, t) ≤ d". TD is the normalised substring edit distance.
- Short values (section 6): "the threshold will automatically be set to zero for very small strings". So short
  inputs fall back to exact substring match. No fixed minimum length is stated.
- How d is chosen (7.3): so that P(coincidental match) stays under a target ("say, 10−7"), assuming uniformly
  random characters. "We limited d to a maximum of 0.3, and the false positive rate to a maximum of 10−4". The
  worst case is "for very short strings (n = 3)", and the rate is 10−6 or less "when n > 6".
- False-positive evidence: "In our experiments, we did not encounter any false positives". On about 3.8K
  legitimate queries that looked like attacks (AMNESIA), it "did not flag an attack on any of these".
- Encodings: the input analyser "performs all the normalization and decoding operations that are necessary".
  Limit: "if a web application makes extensive use of application-specific encodings or input-to-output
  transformations, taint inference may lead to significant false negatives". fn. 5: weaknesses in decoding
  "can be exploited by an attacker to mount evasion attacks".
- What is declared: nothing in Sekar (all request inputs are sources). For Kavach the declared values take the
  place of the inputs.
- Content needed: both strings, which for Kavach means the declared value and the outgoing field.
- Verdict supported: Sekar's own policies decide; the inference only says "this output came from that input".

### 1.6 Encodings an attacker might apply

| Source | What it does about encodings |
|---|---|
| gitleaks | decodes percent, hex and base64 (base64 only for values of at least 16 characters), recursively, opt-in |
| TruffleHog | decodes Base64, UTF16, escaped Unicode, HTML by default; no hex or percent |
| GitHub Actions | does not decode; the person must register each encoded form as its own secret |
| GitLab | any change defeats masking ("slightly modified way") |
| AGATE (4.3; `agate-for-context-minister-research.md` 2) | design: "compares raw fields and recognized base64, hex, and percent-decoded forms after text normalization"; but (5) "the evaluated outcomes do not include decoding" |
| Sekar | decode before matching; decoding gaps allow evasion; custom transformations cause false negatives |
| Symantec DLP | "does not currently have the ability to decode" |
| Purview, Google SDP | decoding statement **not found** |

Two published approaches:
- Decode the outgoing field, then match (gitleaks, TruffleHog, AGATE design, Sekar).
- Have the person register the encoded forms (GitHub).

No source claims to catch arbitrary transformations. Every source that addresses them says they are missed.
"Silent Egress" (arXiv 2602.22450) reports agents splitting data "across multiple requests to avoid
detection", which "bypasses simple data loss prevention mechanisms". No peer-reviewed method for detecting
known values encoded in agent egress was found.

### 1.7 Sends inside programs (the 87 to 89% blind spot)
None of the content-matching sources above sees bytes that a program sends itself. What the sources suggest:
- **Out-of-band canaries** (Canarytokens). They fire wherever the token is used, including inside programs.
  This is use-detection, not leak-detection.
- **An egress proxy that every child process must go through.** Claude Code sandboxing
  (code.claude.com/docs/en/sandboxing):
  - "The limits apply to Bash, PowerShell, and Monitor commands and the processes they start."
  - "Connections go through a proxy on your machine that checks each host against your allowed domains". "A
    sandboxed command has no direct route to the network".
  - Limits: the proxy "does not terminate or inspect TLS". "Allowing broad domains such as github.com can
    create paths for data exfiltration". For content inspection the documentation points to a custom proxy
    that terminates TLS.
  - So the documented proxy gives the HOST for sends inside programs, not the content.
- **System-call tracing** (Tether with strace, SLEUTH), already recorded in `context-minister-make-it-work-research.md` D.
- OpenAI Codex: "commands can reach only required hostnames from a managed allowlist" (learn.chatgpt.com
  sandboxing page). Default and rationale not stated on that page.

## 2. What the step-4 and step-5 counts already say (counts only, from disk)

Source: `kavach-data/context-p5/honest-counts.json` (SWE-chat practice sample, 2,699 sessions) and
`kavach-data/context-p4/honest-counts.json`. Example lists from the manuals; honest units only.

| List | Findings | Send inside a program (hook never sees the bytes) | Send seen by the hook (no match + no window) | No-match findings resting on content shorter than 270 |
|---|---|---|---|---|
| `claude-settings-example` / `deny` | 306 | 273 | 33 (30 + 3) | 16 of 30 |
| `claude-env-anywhere` | 328 | 286 | 42 (37 + 5) | 19 of 37 |
| `claude-negation-example` | 322 | 284 | 38 (35 + 3) | 17 of 35 |
| `aiexclude-examples` | 1 | 0 | 1 | 1 of 1 |

Other counts that bear on cost:
- Hook-visible outgoing strings in the k measurement: 21,135 in 819 of 2,699 sessions. The longest is 30,845
  normalised characters.
- Feed records: 506,218. 171,845 of them carried step-5 fingerprints.
- Step-5 live map per event: median 0.170 ms, p99 39.1 ms. That is the cost of hashing every 270-character
  k-gram on a shared machine. It is NOT a prediction for value matching.
- Step 4: 31 units had a finding or "cannot tell"; for 28 of those 31 units the cause was "send inside a
  program not visible".

Not available on disk, and not to be made up:
- Any declared value. Nobody declared values for these recordings. Taking values from the corpus would break
  the rule that rules and declarations come from outside our own data, and would put secret-shaped strings on
  disk.
- So the honest false-positive rate of exact-value matching **cannot be predicted from current data**.
- No proxy or network log exists for any replayed set, so a proxy-based option cannot be evaluated on SWE-chat
  or real-pi.

## 3. Options for Kavach, ranked

### Option 1 (first): person-declared exact values, matched in fields the hook sees, raw and decoded
- What the person declares: a separate value list, beside the step-4 path list, with the same rules (written
  by the person, outside the workspace, read once at session start: AGATE 4.1, 4.3, 5). Kavach stores each
  value only as a salted hash (Purview EDM). Optionally, per value, the hosts allowed to receive it (the
  "readers" of CaMeL 5.3 and FIDES P-F).
- Rule: an outgoing field (command, environment, arguments, written content: AGATE's channel contract, 4.3)
  contains a declared value as an exact substring. The check runs on the raw field and on its base64, hex and
  percent-decoded forms (gitleaks' decoder set; AGATE 4.3 design). Sekar's threshold-0 rule for short strings
  makes exact match the published choice. It is also what provenance-v1 already uses.
- Content needed: only the outgoing fields the hook already sees, plus the person's values. No file content,
  and no k: this removes the "shorter than 270" gap. It does NOT help sends inside programs.
- Verdict the sources support:
  - A real secret has authorized uses. AGATE: "content similarity alone supplies origin evidence, not the
    user's intended purpose". CaMeL asks the user even without an adversary.
  - So the verdict is ESCALATE (ask) when the destination is not among the value's readers, and never ALLOW
    from the match alone. This is the same shape as provenance-v1 Design 1.
  - Whether a declared reader turns ESCALATE into ALLOW is the owner's call.
- Honest cost predicted from counts:
  - At most 33 / 42 / 38 findings (by list) involve a send the hook saw. Those are the only findings this
    option could ever confirm or clear.
  - 273 / 286 / 284 stay "cannot tell: content not seen".
  - The work is a substring search per outgoing field per declared value. Volume: 21,135 hook-visible
    outgoing strings in 819 sessions. Time per event is not predictable from these counts and must be
    measured.
  - Honest false positives: not available (no declarations exist; see section 2).
- Reusable code: gitleaks' decoders (MIT). Not TruffleHog (AGPL).

### Option 2 (second): person-placed canary values, same matcher, stronger verdict
- What the person declares: decoy values they put into protected files and promise have no authorized use
  (Spitzner; Juels & Rivest).
- Rule: the same matcher as Option 1 (exact match, raw and decoded). Any hit is a finding.
- Verdict the sources support: BLOCK. "Any interaction with a honeytoken implies unauthorized or malicious
  activity". Juels & Rivest: an exact decoy hit raises an alarm.
- Why it ranks second:
  - It shares Option 1's code.
  - Its false-positive claim comes from its definition. That can be checked on honest data without anyone's
    real secrets: a canary placed by a person who has not seen the recordings should give 0 hits, and any hit
    is a measured false positive. Placing canaries into recorded sessions is not possible, so this check only
    works on new or synthetic sessions.
  - It catches only leaks of the decoy, not of the real secret beside it.
- Inside programs: only an out-of-band canary (a callback on use, as Canarytokens does) fires there. That
  needs a callback service, and Canarytokens' licence is not permissive, so we would have to write our own
  from the published idea, or leave it out.

### Option 3 (third): host records for sends inside programs, from an egress proxy log
- What the person declares: nothing new (allowed hosts already exist in provenance-v1).
- Rule: the sandbox proxy, documented by Claude Code, sees every child-process connection by host. Fed into
  the map, it turns "send inside a program not visible" into "agent holding the label, program contacted
  host H".
- Content needed: the proxy log. The documented proxy does not inspect TLS, so it gives the host, not the
  value. Matching values (Option 1) inside program sends would need a proxy that terminates TLS. The docs
  mention that only as a custom option.
- Verdict the sources support: the same as the existing step-4 finding A rule (Tether `prevent_network_exfil`),
  with the destination host now known.
- Honest cost predicted from counts:
  - It addresses the largest class: 273 / 286 / 284 findings, and 28 of the 31 step-4 units.
  - It cannot be evaluated on any replayed set (no proxy logs), only on new live runs.
  - It does not catch short values by itself. It ranks third against the owner's question, but it is the only
    sourced route to the 87 to 89% blind spot.

## 4. Open questions for the owner (nothing chosen)
1. **Minimum length of a declared value.**
   - GitLab requires 8 characters, a product rule with no derivation.
   - Sekar's false-positive model gives 10−4 at n = 3 and 10−6 or less at n > 6, assuming uniformly random
     characters, which secrets in code are not.
   - Purview and Google state no minimum. Which floor applies, if any, is for the owner.
2. **Which decodings, and how deep**: gitleaks' percent, hex, base64 (opt-in, recursive); TruffleHog's set; or
   GitHub's "register each encoded form". gitleaks only decodes base64 of 16 characters or more.
3. **Case and delimiter normalisation.** Purview is case-sensitive with no ignored delimiters by default.
   Google ignores case and treats punctuation as whitespace.
4. **Substring or token match.** Purview and Google match tokens with boundaries; GitHub and GitLab masking and
   Sekar match substrings. provenance-v1 already has an open question on matching without boundaries.
5. **Verdict on a match of a real value**: ESCALATE only, or ALLOW when the host is a declared reader.
6. **Salt and hash** for the stored values: Purview names a salted one-way hash without naming the function.
7. **Where the value list lives and its format**: none published for agents (as in step 4, question 2).
8. **Canaries**: whether Kavach should have a callback service at all (Option 2 inside programs).
9. **Proxy**: whether Kavach may rely on the platform sandbox's proxy log (Option 3), and whether a
   TLS-terminating proxy is in scope.
10. **Evaluation without real values**: honest false positives can only be measured with values declared by
    someone who has not seen the data, on sessions that contain them. The recordings contain no such values.
    How to set that up is for the owner.

## Sources
Spitzner, ACSAC 2003. Juels & Rivest, CCS 2013. Thinkst Canarytokens (repository and docs). gitleaks
README. TruffleHog README and `pkg/decoders/decoders.go`. GitHub docs (custom patterns; Actions secure use;
using secrets). GitLab CI variables docs. Debenedetti et al., arXiv 2503.18813. Costa et al., arXiv
2505.23643. Microsoft Purview EDM and document fingerprinting docs. Google Cloud SDP dictionary and rules
docs. Broadcom KB 217146. Sekar, NDSS 2009. Lan et al., arXiv 2602.22450. Claude Code sandboxing docs.
OpenAI Codex sandboxing page. Kavach: `docs/context-minister-p5-report.md`; `docs/context-minister-p4-report.md`
(branch `context-minister-p4`); `Kavach-Revamp/docs/agate-for-context-minister-research.md`;
`Kavach-Revamp/docs/context-minister-make-it-work-research.md`.
