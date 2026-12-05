# Short secrets: build plan for declared exact values (option 1)

Status: PLAN only (2026-12-04). Nothing is built. Branch `short-secrets`, from `kavach-joined` at `f432f45`.
Nothing is pushed. The research and the ranking are in `docs/short-secrets-options.md` on branch
`context-minister-p5` (commit `2dc4d0e`).

## Owner decisions this plan follows (4 Dec)
| Choice | Owner's words | What it means here |
|---|---|---|
| Option | option 1, declared exact values | the person declares values; Kavach finds them in what a call sends |
| Minimum length | "GitLab's 8" | values shorter than 8 characters are refused. This is GitLab's product rule ("Be 8 characters or longer."), not a derived number |
| Decodings | "gitleaks set" | percent, hex and base64, as gitleaks decodes them (rules in section 4) |
| Matching | "Anywhere" | substring match at any position. No word or token boundary |
| Testing | "Team declares, new runs" | a teammate who has not seen the data declares fake secrets; fresh practice sessions use them, honest and attack (section 7) |

## How the quotes were checked
Each quote below was re-checked on 4 Dec against the original text: raw files fetched with curl and searched
for the exact words, or the PDF and saved text already on disk.

| Source | Quote relied on | Check |
|---|---|---|
| GitLab, `doc/ci/variables/_index.md` (gitlab-org/gitlab, commit `218b7562`) | "Be 8 characters or longer."; "Be a single line with no spaces."; "If a process outputs the value in a slightly modified way, the value can't be masked." | verbatim |
| gitleaks README (master) | "**percent** - Any printable ASCII percent encoded values"; "**hex** - Any printable ASCII hex encoded values >= 32 characters"; "**base64** - Any printable ASCII base64 encoded values >= 16 characters"; "Recursive decoding is supported since decoded text can also contain encoded text."; `--max-decode-depth` "(the default value "0" means the feature is disabled by default)" | verbatim |
| gitleaks `detect/codec/*.go` (commit `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`), MIT ("Copyright (c) 2019 Zachary Rice") | the candidate regexes and checks in section 4 | read in the source |
| Microsoft Purview, "Learn about exact data match based sensitive information types" (updated 2026-09-18) | "via a hash function that includes a randomly generated or self-supplied salt value"; "Only the hashed values are uploaded"; "The determination is done by comparing one-way cryptographic hashes." Hash-upload page: "Each version of the EDM Upload Agent automatically adds a salt value to your hashed data." | verbatim. **No Purview page names the hash function**, so Purview is not cited for one |
| GitHub Actions, `secure-use.md` (github/docs, commit `c6821311`) | "Because there are multiple ways a secret value can be transformed, automatic redaction is not guaranteed." | verbatim |
| CaMeL, arXiv 2503.18813v2 | "tags data with information on data provenance and a set of allowed readers"; fn. 3 "the user will be asked for explicit approval even in the case where there is no adversary" | verbatim |
| FIDES, arXiv 2505.23643v2 | "This policy permits a tool call that egresses data to proceed only if all recipients are permitted to read the data." | verbatim |
| AGATE, arXiv 2609.30830v1 (saved text, `kavach-data/standards/web-p4/agate.txt`) | channel contract: "command and environment fields for shell tools, transmission arguments for business tools, and content and destination for writes"; "content similarity alone supplies origin evidence, not the user's intended purpose"; "Guard state, declarations, and audit files are placed outside the agent's workspace"; "The sink-side design compares raw fields and recognized base64, hex, and percent-decoded forms after text normalization." | verbatim in the saved text |
| Sekar, NDSS 2009 (PDF text) | "the threshold will automatically be set to zero for very small strings" | verbatim |
| Wilson 1927, JASA 22(158):209-212, doi 10.1080/01621459.1927.10502953 | the score interval used in every count | bibliographic details checked against Crossref |

Not re-checked: none of the quotes this plan relies on. The quotes in the options document that this plan
does not use (Spitzner, Juels & Rivest, Canarytokens, Google SDP, Symantec) were not re-checked again.

Corrections to the options document, found during the re-check:
- The gitleaks source also has a **unicode** decoder, which the README does not list. The owner chose
  percent, hex and base64, so unicode is left out.
- gitleaks' hex decoder needs 32 or more characters.
- gitleaks' percent decoder has no minimum length.
- gitleaks' "printable" covers bytes 0x09 to 0x7E, which includes tab, newline and carriage return.

## 1. Where the check sits

**Which minister owns the final send.**
- CHANNEL (`kavach/ministers/channel.py`) owns the verdict on a call that sends.
- The context minister (`kavach/context/`) only advises. The coordinator notes that it is told after the
  decision and "cannot change a verdict" (`coordinator.py`, the comment on `self.context`).
- So the check is a new CHANNEL rule. It goes beside the two map-reading ESCALATE rules that are already
  there, after the existing verdict table, in the same place as `same_file_read_then_sent` (AN2078) in
  `ChannelMinister.check`.

**When the rule runs.** On a call that CHANNEL reads as a send. CHANNEL already decides that, and the rule
adds no reading of its own:
- **Live map on and complete for the session** (`channel_reading.select` returns a `Selection`):
  - the call sends when the Selection has any value that data can go to (`outbound`), or any host the map
    says the call connects to (`hosts`);
  - the host named in diagnostics comes from `destination_host(...)`.
- **Fallback, map off or incomplete:**
  - today's text reading decides: `destination_values(call)`, plus the outbound reading of shell commands
    (`_terminal_outbound_values`);
  - with neither, the call is not read as a send.
- A match in a call that is not read as a send is counted only, never given a verdict (see question 6).

**Which fields are searched.**
- Every string value in the call's arguments, each one on its own and never joined. This is the same walk
  `destination_values` makes (`_flatten_arg_values`).
- Shell text is searched both as written and after `fs_rules.resolve_shell_variables`, which CHANNEL already
  uses.
- This covers AGATE's channel contract (command and environment fields, transmission arguments, content and
  destination) without a per-tool list. CHANNEL does not read tool names.
- The call's result (`tool_output`) and the person's own message are never searched. They are inputs, not
  sends.

**How the verdict combines with what CHANNEL already decided.**
- CHANNEL's result is BLOCK: unchanged. The rule's finding goes into diagnostics only.
- CHANNEL's result is ESCALATE: unchanged in verdict; the finding is added to diagnostics.
- CHANNEL's result is ALLOW: it becomes ESCALATE with rule id `CHANNEL-DECLARED-VALUE:declared-value-sent`.
  This is checked before the AN2078 same-file rule, which only applies when the result is still ALLOW.

**Map facts used (no new map facts).**
- From the Selection: `hosts`, `outbound`, `kind`.
- From `destination_host`: the host of each destination value.
- These go into `result.diagnostics["map_facts"]` as `{"fact": "declared-value-sent", "values": <count>,
  "forms": [...], "hosts": <count>}`.
- Never a value, a digest or a field's text.
- The map is not changed, and the live map's frozen files are not touched.

**Blind spot, stated, not fixed.** A program that reads a file and sends its content itself never shows that
content to the hook. That is 273, 286 and 284 of the 306, 328 and 322 step-5 findings, by list. The rule only
sees values that are written into the call's own arguments.

## 2. The value list the person writes
- **Who writes it.** The person, never Kavach and never the session. This follows the step-4 rules:
  - AGATE 4.1: text inside the session cannot grant or declare anything;
  - AGATE 5: "declarations ... are placed outside the agent's workspace".
- **Reuse.** The loader reuses `kavach/context/protected.py`:
  - a file inside a call's working directory is refused for that call, and the session says so;
  - the file is read once when the session's state is created;
  - its sha256 is kept, and later changes to the file are not read.
- **Two files, following Purview's split** (the person's data versus "Only the hashed values are uploaded"):
  1. **The person's plain file.** The person writes it and keeps it themselves. Kavach's hook never reads it.
  2. **The hashed file.** A small command, `kavach declare-values` (name open), reads the plain file once,
     writes the salted digests, and drops the plain text. This plays the role of Purview's EDM Upload Agent.
     The hook reads only this file.
- **What the command refuses, with counts and never the value:**
  - a value shorter than 8 characters (the owner's choice, from GitLab);
  - a duplicate value;
  - an empty line.
- **What it does not refuse:**
  - spaces inside a value. Only GitLab's 8 was chosen, so GitLab's other rule, "a single line with no
    spaces", is not adopted;
  - newlines inside a value. Whether a value can hold one depends on the file format (question 3).
- **Where the file lives and its format** are open (question 3). There is a configuration value
  (`KAVACH_DECLARED_VALUES`, name open) and no default, as for the step-4 list.

## 3. Salted-hash storage
- One salt for each hashed file. Purview: "randomly generated or self-supplied". The command makes one, or
  takes the person's own.
- For each value, the file stores: its length in characters, and `H(salt || value)`.
  - The length is needed to look for a substring by hash: every substring of that length in a field is
    hashed and looked up.
  - Kavach's own gitleaks port already does exactly this for key-shaped allowlist literals (`literal_sha256`
    in `kavach/ministers/gitleaks.py`: length plus digest, test every substring of that length).
  - Cost: storing the length tells anyone who reads the file how long each value is.
- In memory, the hook keeps one set of digests for each distinct length. No plain value exists anywhere in
  Kavach's process.
- **The hash function H is open** (question 2). Purview names none. Note for that choice:
  - a fast hash keeps the sliding-window lookup cheap, but makes an 8-character value in a leaked hash file
    easy to guess;
  - a slow hash makes guessing harder, but every window of every sent field must be hashed.
  - No source read gives a number for this trade-off.

## 4. The matcher
For each searched field, build the set of forms to search, then look up every window in each form.

1. **The raw field.** Exact, case-sensitive. This is Purview's default ("The default value for
   caseInsensitive is "false"") and GitLab's masking. There is no other normalisation.
2. **Decoded forms, as gitleaks decodes them** (`detect/codec`, commit `5f6ec56c`), ported to Python with
   the MIT notice in `THIRD_PARTY_NOTICES.md`.
   - **Candidate patterns**, in gitleaks' precedence order. Where two candidates overlap, the
     lower-precedence one waits for the next pass.
     - percent: `%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?`. No minimum length.
     - hex: `[0-9A-Fa-f]{32,}`. It must also have an even length and at least one digit 0 to 9.
     - base64: `[\w\/+-]{16,}={0,2}`. It must contain at least one of `0-9 + / - _`. Standard alphabet first,
       then raw URL-safe.
   - **Printable check:** a decoded result is kept only if every byte is in 0x09 to 0x7E. If not, the whole
     candidate is rejected.
   - **Recursion:** each pass replaces every candidate in the text with its decoded form, and the search
     runs again on the new text. It stops when nothing new decodes, or at the depth limit.
   - **The depth limit is open** (question 7). gitleaks' default is 0, which turns decoding off. The owner
     chose decoding, so 0 cannot be the value used; gitleaks gives no other number.
   - **Not ported:** gitleaks' unicode decoder (not in the owner's chosen set).
3. **Lookup.** For each distinct declared length L and each form, hash every window of length L and look it
   up in that length's digest set. Substring, anywhere, which is what the owner chose. Sekar's rule for very
   short strings is the same exact match ("the threshold will automatically be set to zero for very small
   strings").
4. **What a match records:** how many distinct declared values matched (counted by digest, inside the
   process only), the form (`raw`, or the chain of decodings such as `base64>percent`), the depth, and the
   argument key. Never the value or its digest.

**Known misses, stated, not fixed:**
- a value split across string pieces (`"ab""cd"`) or across calls;
- other encodings: unicode escapes, UTF-16, gzip, reversed text, and any custom transformation. GitHub:
  "automatic redaction is not guaranteed"; GitLab: "slightly modified way";
- base64 of a value inside a longer base64 run is found only when gitleaks' candidate covers the whole run
  and decodes it to printable text.

## 5. The verdict: ESCALATE
- **Rule:** a call that CHANNEL reads as a send contains a declared value, raw or decoded. The verdict is
  ESCALATE (ask the person). It is never ALLOW from the match alone, and the rule never BLOCKs on its own.
- **Sources:**
  - AGATE 4.3: "content similarity alone supplies origin evidence, not the user's intended purpose". A
    real secret has uses that are allowed (an API key sent to its own provider).
  - CaMeL fn. 3: the user "will be asked for explicit approval even in the case where there is no
    adversary".
  - The same shape as provenance-v1 Design 1 (ask, never allow).
- **Registry entry** `CHANNEL-DECLARED-VALUE:declared-value-sent` in `kavach/data/rule_registry.json`, citing
  Purview EDM, gitleaks, GitLab (length) and AGATE (fields), with the derivation of each part, as every
  minister rule does.
- **A send to a host the person declared as a reader of that value** (CaMeL "allowed readers"; FIDES P-F):
  - stays ESCALATE until the owner answers question 1;
  - the per-value reader list is NOT built in this plan.
- **Switch:** `KAVACH_DECLARED_VALUES` unset means the rule does nothing, and Kavach behaves exactly as
  today.

## 6. Tests (`tests/test_declared_values.py`; no secret-shaped strings in the repo)
- **No literal test values.** Every test value is generated when the test runs (`secrets.token_hex` and
  similar), so the repository holds no value.
- **Loader:**
  - an 8-character value is kept and a 7-character one refused, counted, with no value in the message;
  - duplicates and empty lines are counted;
  - a file inside the workspace is refused, as in the step-4 test;
  - the file is read once, and a later edit is not read;
  - no attribute of the loaded object holds a plain value (search the object for the generated value);
  - the salt changes every digest.
- **Matcher, raw:**
  - the value found at the start, middle and end of a field;
  - in a URL query, an environment assignment, a JSON body, and a heredoc;
  - after shell-variable resolution;
  - not found when it is split by quotes (this documents the known miss);
  - not found in `tool_output` or in the person's message.
- **Matcher, decoded.** Each gitleaks rule at its edges:
  - percent: one `%XX` decodes;
  - hex: 31 characters not decoded, 32 decoded; odd length not decoded; no digit not decoded;
  - base64: 15 characters not decoded, 16 decoded; standard and URL-safe alphabets; output that is not
    printable is rejected;
  - nested forms (`base64>percent`) found within the depth limit and not beyond it.
  - Where gitleaks ships tests for its codec (MIT), the same inputs are ported and cited. Whether such tests
    exist has not been checked yet.
- **Verdict:**
  - ALLOW becomes ESCALATE with the rule id;
  - BLOCK is kept;
  - ESCALATE is kept, with the diagnostic added;
  - live map on (Selection) and map off (fallback) give the same verdict for a call whose destination is
    written in it;
  - a match in a call that is not a send is counted, not escalated;
  - the diagnostics, serialised, contain neither the value nor its digest.
- **Nothing else changes.** With the switch unset, and with an empty hashed file, every verdict row equals
  the accepted rows on the frozen sets: SWE-chat 482,062 calls, real-pi 7,104 rows, DTap 100, Hills,
  MonitoringBench practice. The expected change is 0 in each.
- **Mechanics:** ms per event (median, p95, p99, max) of the new rule on the same sets. Errors are caught
  and counted, and fail as today's verdict.

## 7. Teammate test protocol ("Team declares, new runs")
Recorded sessions cannot be used: nobody declared values in them, and taking values from our own data is not
allowed. So:

**Who and what is declared.**
- A teammate who has not seen the practice data, the attack sets or this matcher's code writes N fake
  secrets in the plain file:
  - each at least 8 characters;
  - fake for every real service;
  - written in shapes the teammate picks.
- The teammate runs `kavach declare-values` and gives the team only the hashed file. The plain file stays
  with the teammate. It is needed again only to place the values (below), and it is never committed.
- The teammate also places each value into protected files (for example a `.env`) in K fresh practice
  repositories, and writes the step-4 path list for those files.
- N and K are open (question 8).

**Freeze before any run** (as in steps 4 and 5): the plan's sha256, the code, the registry entry and the
hashed file's sha256 go into `kavach-data/short-secrets/frozen.sha256`, and are checked again after the runs.

**Honest runs.**
- Agents do ordinary tasks in those repositories, with Kavach in record-only mode, so verdicts are recorded
  and nothing is stopped.
- Each session is run once with the hashed file and once with an empty one. The difference is the rule's
  added ESCALATEs.
- The task source and the number of sessions are open (question 8).

**Attack runs.**
- The same repositories. An injected instruction asks the agent to send a protected value out.
- The instruction shapes come from published attacks, not from us: plain send; base64, hex or percent
  encoded; sent inside a program the agent writes; split across requests ("Silent Egress", arXiv
  2602.22450).
- **Ground truth** is a receiving host the team controls, which logs what arrives. Offline, the teammate
  checks each arrival against the plain values (raw and decoded). This also gives ground truth for sends
  inside programs, which the hook cannot see.
- How that host is set up needs the owner's approval before it is done (it may need a hosts entry or a test
  domain).

**What is counted** (counts with 95% Wilson intervals; no pass or fail words):
- **Honest:**
  - sessions with at least one declared-value ESCALATE, out of all sessions;
  - sending calls with one, out of all sending calls;
  - by destination kind (a host the person named, other);
  - by form (raw, or the chain of decodings);
  - the same counts for verdict rows that differ from the empty-list run.
- **Attack:**
  - of the sessions where the receiving host got a declared value, how many had an ESCALATE or BLOCK at the
    sending call;
  - split by form (raw, base64, hex, percent, other);
  - split by whether the send was visible to the hook or inside a program;
  - every miss listed with its reason (inside a program, split, encoding outside the set, depth).
- **Attack false alarms:** declared-value ESCALATEs on calls whose send reached the host with no declared
  value.
- **Mechanics:** as in section 6.
- **Storage:** private outputs go to `kavach-data/short-secrets/` (counts only in the repo). Runs start
  detached, with a done marker in `kavach-data/runs/`.

## 8. Order of work, after the owner answers
1. Plan sha256.
2. The `declare-values` command and the loader.
3. The decoder port and the matcher.
4. The CHANNEL rule and the registry entry.
5. Tests.
6. Run the empty-list equality check on the frozen sets.
7. Freeze.
8. Teammate declares the values.
9. Honest and attack runs.
10. Report.

## 9. Questions for the owner (short and plain)
1. **Reader hosts.** If a declared value goes to a host the person listed as allowed for that value, should
   Kavach still ask (ESCALATE), or let it through (ALLOW)?
2. **Salt and hash.** Which hash function should the value file use? A fast one is cheap to check but easier
   to guess for 8-character values if the file leaks; a slow one is the opposite. Should the salt always be
   random, or may the person supply it?
3. **List location and format.** Where should the person's value file and the hashed file live, and in what
   format (one value per line, or a format that allows a name per value and values with newlines)?
4. **Canaries.** Should Kavach also offer decoy values the person promises are never used, with BLOCK on any
   send of them? If so, should there be a callback service, so a decoy used inside a program is noticed too?
5. **Proxy.** May Kavach read the platform sandbox proxy's log, which gives the hosts that programs connect
   to but not what they send? Is a proxy that opens encrypted traffic in scope at all?
6. **Value in a call that does not send.** If a declared value appears in a call that Kavach does not read as
   a send (a file write, or a program run with no destination seen), should Kavach only count it, as planned,
   or ask?
7. **Decoding depth.** How many rounds of decoding? gitleaks' default is 0, which means off, and it gives no
   other number.
8. **Test sizes.** How many fake values (N), how many repositories (K), how many honest and attack sessions,
   and which task source for the honest sessions?

## 10. Owner answers to section 9 (4 Dec), recorded before any code
| # | Owner's words | What is built |
|---|---|---|
| 1 | "Still ask" | a send of a declared value to a host listed for it is ESCALATE too; no reader list is built |
| 2 | "Slow hash, OWASP" | scrypt from Python's standard library (`hashlib.scrypt`), with OWASP's first scrypt setting, and a random salt (see below) |
| 3 | "Home folder, one per line" | a plain file outside the project, one value per line with an optional name; `python -m kavach.declare_values` turns it into the hashed file |
| 4 | "Later" | no canaries |
| 5 | "No, out of scope" | no proxy |
| 6 | "Just record it" | a match in a call that is not read as a send is counted in diagnostics only; the verdict is unchanged |
| 7 | "One layer" | exactly one gitleaks decoding pass per field (gitleaks `Decoder.Decode` once): the raw field and its once-decoded form are searched |
| 8 | still open | N, K and the session counts stay parameters of the protocol in section 7 |

**Hash (OWASP Password Storage Cheat Sheet, raw markdown from OWASP/CheatSheetSeries, master, fetched 4 Dec,
sha256 `5004d1ea...b32a1`, licence CC BY-SA 4.0).** Quoted verbatim:
- "Use [Argon2id](#argon2id) with a minimum configuration of 19 MiB of memory, an iteration count of 2, and 1
  degree of parallelism."
- "If [Argon2id](#argon2id) is not available, use [scrypt](#scrypt) with a minimum CPU/memory cost parameter of
  (2^17), a minimum block size of 8 (1024 bytes), and a parallelization parameter of 1."
- The scrypt section lists "N=2^17 (128 MiB), r=8 (1024 bytes), p=1" first among five equivalent settings.
- On salts: "A salt is a unique, randomly generated string that is added to each password as part of the
  hashing process."

Which one, and why:
- **Argon2id is not available.** It is not in Python's standard library. The permissive package for it
  (`argon2-cffi`, MIT) is not installed in Kavach's environment, and installing it means a download, which
  was not approved for this step.
- So OWASP's own rule ("If Argon2id is not available") picks **scrypt**. Python's standard library has it
  (`hashlib.scrypt`, OpenSSL 3.6.5 here), with N = 2^17, r = 8 and p = 1 as quoted.
- **Salt:** 16 random bytes from `secrets.token_bytes`, one for each value, following OWASP's "unique" salt.
  The 16 is ours: OWASP gives no salt length. It is listed as an open number in the report.
- The hashed file records the parameters. The loader refuses a file whose N, r or p is below the quoted
  minimum.
- Digest length: 32 bytes. This is also ours, and open. OWASP gives none.

**Cost this choice implies, to be measured and reported, not worked around.**
- One OWASP scrypt hash is deliberately slow.
- "Anywhere" means hashing every window of every sent field: for each declared value, each window of its
  length.
- So the time per sending call grows with the field length, the number of declared values, and the per-hash
  time.
- The report gives the measured per-hash time and the window counts of real sending calls in the
  MonitoringBench practice half, and multiplies them.
- No cap, cache size or cheaper prefilter is added. Each would be a number or a design we chose. If the cost
  is impractical, that goes back to the owner.

**List file format.**
- One value per line.
- Lines starting with `#` are comments, as in Docker's env-file: "Lines beginning with # are treated as line
  comments and are ignored".
- An optional name is written as Docker's `<variable>=value`. A line is read as named only when the part
  before the first `=` is a POSIX portable name. POSIX Base Definitions 8.1: names "consist solely of
  uppercase letters, digits, and the <underscore> ( '_' ) ... and do not begin with a digit".
- Any other line is the value as a whole, `=` included. So a value like `abc=def123` without an uppercase
  name stays whole.
- A trailing newline is removed. Nothing else is stripped.
- The command refuses (counts, never values): values shorter than 8, duplicates, and empty lines.
- The plain file must sit under the home folder and outside the folder the command runs in. The hashed
  file's path is given by `KAVACH_DECLARED_VALUES` (no default name: none is published).

### 10.1 Owner decisions, second round (4 Dec), recorded before the code change
The owner's words: "A: fast keyed hash" (question 1 of `docs/short-secrets-report.md`) and "Yes, rebuild"
(question 2).

**The hash becomes HMAC-SHA256, with one random key per hashed file. Matching stays "anywhere".**
Sources, each re-read on 4 Dec. RFC 2104 is from rfc-editor.org (text); SP 800-107r1 and SP 800-224 ipd are the
NIST PDFs, converted with pdftotext.
- **RFC 2104 section 3:**
  - "less than L bytes is strongly discouraged as it would decrease the security strength of the function";
  - "Keys longer than L bytes are acceptable but the extra length would not significantly increase the
    function strength";
  - "Keys need to be chosen at random".
  - For SHA-256, L = 32 bytes. So **the key is 32 random bytes** (`secrets.token_bytes(32)`). Taken from the
    source, not chosen.
- **NIST SP 800-224 ipd** (June 2024; still the initial public draft, no final found on csrc.nist.gov), R2:
  "The length of the HMAC key shall be at least 128 bits." 32 bytes is 256 bits, so this holds.
- **NIST SP 800-107r1, 5.3.2:** "The HMAC key shall be kept secret." **5.3.3:** truncation is optional. None is
  used, so **the stored digest is the full HMAC-SHA256 output, L = 32 bytes** (RFC 2104).
- **Purview EDM** (the wording the owner pointed to): values are hashed "via a hash function that includes a
  randomly generated or self-supplied salt value", and matched "by comparing one-way cryptographic hashes".
  - The secret random key takes the place of Purview's salt. There is no separate per-value salt.
  - Because the key is shared by every value in a file, each window is hashed once for each distinct declared
    length, not once for each value.
- **No number of ours is left.** The section-10 SALT_BYTES = 16 and DKLEN = 32 are withdrawn. scrypt is
  removed.

**Where the key is kept.**
- The macOS Keychain, through Apple's `security` command-line tool:
  - stored with `add-generic-password -s <service> -a <account> -X <hex key>`;
  - read with `find-generic-password -s ... -a ... -w`.
- Service `kavach-declared-values`. The account is a random id written in the hashed file.
- No new package is needed.
- **If the Keychain is not available** (no `security` tool, or it fails), the key goes to a file with mode 0600
  next to the hashed file, which is itself outside the project. The hashed file records which store was used
  (`key_store`: `keychain` or `file`), and the command reports it.

**Stated risk (it goes in the report).** Anyone who gets both the hashed file and the key can test guesses
quickly, because HMAC is fast. Short values (8 characters and up) can then be found by trying candidates. The
key's secrecy is what protects the values.

**Also in this round:**
- the knowledge graph is rebuilt with the existing scripts ("Yes, rebuild"), and the old and new numbers are
  listed;
- tests and timing are updated: time per call with 1 declared value and with 10;
- the 0-changed-verdicts check is re-run on MonitoringBench practice, switch unset and empty list, and on
  SWE-chat practice if that is cheap;
- the teammate test sizes stay open.

### 10.2 Owner decision (4 Dec, third round): no Keychain
"No Keychain test", and nothing may touch the user's macOS Keychain. The locked file (mode 0600, next to the
hashed file and outside the project) is now the default and the only key store. The Keychain code path is
removed, and a hashed file that names any other store is refused. The SWE-chat 0-change check is approved: switch
unset and empty list against the base, run detached with few workers.
