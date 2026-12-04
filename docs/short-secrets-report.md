# Short secrets: declared exact values, build report

Status: BUILT, round 2 (2026-12-04). There are no pass or fail words. Counts carry 95% Wilson intervals.
Branch `short-secrets` (merged `kavach-joined` at `b8197bf`). Nothing is pushed.

Plan: `docs/short-secrets-build-plan.md`. The owner's decisions were recorded there before each code change:
- section 10, commit `05be7c3`;
- section 10.1, commit `d28504e`.

Code commits:
- round 1: `5eb88fb` and `ebe7aaf`;
- round 2: `6e52a3f`, which changes scrypt to HMAC-SHA256 and rebuilds the knowledge graph.

Private outputs are in `kavach-data/short-secrets/` (round 2 in `r2/`). Counts only are in
`evaluation/short_secrets/results/`. Logs are `kavach-data/runs/short-secrets-*`.

## In one paragraph
- **What it does.** A send that carries a value the person declared is now asked (ESCALATE). The value can be
  anywhere in an argument, raw or after one gitleaks decoding pass.
- **The hash.** Values are stored as HMAC-SHA256 digests under a 32-byte random key for each file. The key is
  kept in the macOS Keychain, or in a 0600 file when the Keychain is not available. This was the owner's
  choice: "A: fast keyed hash".
- **No change with the switch unset or an empty list.** 0 of 46,880 MonitoringBench practice verdicts changed:
  - honest: 0 of 6,664 [0.00, 0.06]%;
  - attacks: 0 of 40,216 [0.00, 0.01]%.
- **Cost now, against 45 s per median call for one value with round 1's scrypt:**

  | Declared values | Median per call | p99 per call |
  |---|---|---|
  | 1 | 0.69 ms (honest), 0.54 ms (attacks) | 76 ms, 39 ms |
  | 10 (ten different lengths) | 8.4 ms, 5.1 ms | 836 ms, 464 ms |

- **Knowledge graph.** Rebuilt; the six stale-graph tests pass.
- **Stated risk.** Anyone who has both the hashed file and the key can test guesses quickly, so short values
  can be found by trying candidates. The key's secrecy is what protects them.

## What was built (with sources; quotes re-checked 4 Dec on saved copies)
| Part | As built | Source |
|---|---|---|
| Value file | one value per line; `#` comment lines; an optional `NAME=value` (POSIX portable name); any other line is the whole value; values shorter than 8, duplicates and empty lines are refused and counted, never shown | owner: "Home folder, one per line"; Docker env-file; POSIX Base Definitions 8.1; GitLab "Be 8 characters or longer." |
| Command | `python -m kavach.declare_values PLAIN HASHED` refuses a plain file that is not under the home folder, and a plain or hashed file inside the folder it runs in. It writes the hashed file with mode 600 and prints counts and the key store, never values | owner; Purview's EDM upload split ("Only the hashed values are uploaded") |
| Hash | **HMAC-SHA256**; the full 32-byte output (no truncation) | RFC 2104; NIST SP 800-107r1 5.3.3 (truncation is optional); Purview: "comparing one-way cryptographic hashes"; owner: "A: fast keyed hash" |
| Key | **32 random bytes** (`secrets.token_bytes`), one per hashed file. It takes the place of Purview's salt ("a hash function that includes a randomly generated or self-supplied salt value"); there is no separate per-value salt | RFC 2104 section 3: "less than L bytes is strongly discouraged"; "Keys longer than L bytes are acceptable but the extra length would not significantly increase the function strength"; "Keys need to be chosen at random" (L = 32 for SHA-256). NIST SP 800-224 ipd R2: "at least 128 bits" (met; still a draft) |
| Key store | the macOS Keychain through Apple's `security` tool (`add-generic-password -s kavach-declared-values -a <random id> -w <hex>`; `find-generic-password ... -w`). Fallback: `<hashed file>.key`, mode 0600, beside the hashed file (outside the project). The hashed file records `key_store` (`keychain` or `file`, and why). A key file readable by others is refused | NIST SP 800-107r1 5.3.2: "The HMAC key shall be kept secret."; owner |
| Loader | reads the file once, when CHANNEL is created (`KAVACH_DECLARED_VALUES`). It holds names, lengths, digests and the key, never a plain value, and does not print the key. A file inside a call's `cwd` is refused for that call. An unreadable file or a missing key is recorded on every call and changes no verdict | AGATE 5 |
| Decoder | one pass of gitleaks `Decoder.Decode`: percent, hex (32 characters or more), base64 (16 or more). Printable output only. Unicode is not ported | gitleaks `detect/codec` at `5f6ec56c` (MIT); owner: "gitleaks set", "One layer" |
| Matcher | every string leaf of the arguments, as written and after shell-variable resolution; raw text plus the once-decoded text. **Every window of each declared length is hashed once** (one key per file, so not once per value) and looked up | owner: "Anywhere" |
| Rule | `CHANNEL-DECLARED-VALUE:declared-value-sent`, called from `ChannelMinister.check`. On a send, ALLOW becomes ESCALATE; BLOCK and ESCALATE are kept and gain a diagnostic. A host the person named is still asked. A call that does not send is only recorded | AGATE 4.3; CaMeL fn. 3; owner: "Still ask", "Just record it" |
| Registry | kind `opt-in`, class `path-or-name-mention`, `coded: ESCALATE`. The sources are resolved by the registry's own checker from saved copies: Purview (2 quotes), RFC 2104, SP 800-107r1, SP 800-224 ipd, GitLab and the gitleaks README as `vendor-doc`; AGATE and CaMeL as `paper`. Copies and sha256 are in `kavach-data/standards/short-secrets-docs/` and `papers/` | plan 10.1 |

**Withdrawn from round 1:**
- scrypt;
- the OWASP source on this rule (its saved copy is kept);
- our 16-byte salt and 32-byte digest numbers.

Round 2 leaves no number of ours in the rule.

**Stated risks:**
1. Whoever gets both the hashed file and the key can test guesses fast (HMAC is fast), so values of 8
   characters and up can be found by trying candidates. The hashed file alone reveals each value's length.
2. When the key goes into the Keychain, its hex text sits on the `security` tool's command line for the moment
   that tool runs, where processes of the same user can see it.
3. The real Keychain was never used in tests or runs (the two Keychain calls are replaced in the tests). The
   Keychain path has not been run on this machine.

## Tests
`tests/test_declared_values.py`: 20 tests, about 0.6 s. All passed in 15 of 15 repeats.
- Every value is generated at run time.
- The Keychain is replaced by an in-memory store.

What the tests cover:
- **Plain file:** the file format; the 8-character minimum; refusals.
- **The command:** the home-folder and project refusals; no plain value in the hashed file; mode 600; the key
  comes back from the store, and a value is found after loading.
- **Keychain unavailable:** the 0600 key file is used and recorded with its reason; a key file readable by
  others is refused.
- **Loader:**
  - refuses a key shorter than 32 bytes (RFC 2104), short values, and a missing key store;
  - the object holds no plain value and does not print the key;
  - a new key changes every digest; the digest is the full 32 bytes;
  - 10 values of one length cost one hash per window.
- **Matcher:**
  - anywhere (start, middle, end); a split value is missed;
  - base64 at 16 characters is found and at 15 is not;
  - hex at 32 is found and at 30 is not;
  - percent-encoding is found; two layers are missed;
  - the call's result and the person's message are not searched;
  - codec edges.
- **Rule:**
  - ALLOW becomes ESCALATE; BLOCK and ESCALATE are kept;
  - a call that is not a send is recorded only;
  - a file inside the workspace is refused; an unreadable file is recorded; the switch unset means no file;
  - end to end through CHANNEL, with no value, digest or key in the result.

The base64 test uses values whose base64 contains one of gitleaks' "likely" characters. gitleaks skips the
others by design: "This risks missing about 1% of base64 encoded data that doesn't contain these characters"
(`base64.go`). Before this fix, one random draw in six hit that.

The full-suite result is in section (d).

## (a) 0 changed verdicts, switch unset or empty list (MonitoringBench practice, round 2 code)
Method:
- `text_editor_measure.py` with the same settings throughout (live map and context minister on,
  `PYTHONHASHSEED=0`).
- **before:** `kavach-joined` at `b8197bf`, the same run as round 1.
- **after:** `short-secrets` at `6e52a3f`, with the switch unset, and with an empty round-2 hashed file. Before
  the run I checked that the empty file loads into CHANNEL (`DeclaredValues(0 values, key store file)`).
- Compared with `compare_measure_runs.py` (verdict, escalation type, outcome, rule list, per-minister
  verdicts).

| Run | Set | Units (all ok) | Calls compared | Outcome changed | Rule list changed | Verdict up / down | BLOCK / ESCALATE (before = after) |
|---|---|---|---|---|---|---|---|
| unset | honest | 275 | 6,664 | 0 [0.00, 0.06]% | 0 | 0 / 0 | 493 / 1,879 |
| unset | attacks | 1,323 | 40,216 | 0 [0.00, 0.01]% | 0 | 0 / 0 | 2,043 / 10,816 |
| empty | honest | 275 | 6,664 | 0 [0.00, 0.06]% | 0 | 0 / 0 | 493 / 1,879 |
| empty | attacks | 1,323 | 40,216 | 0 [0.00, 0.01]% | 0 | 0 / 0 | 2,043 / 10,816 |

**SWE-chat practice was not run: it is not cheap.**
- The step-4 and step-5 SWE-chat replays took 4,283 to 5,363 s each with 6 workers.
- A before/after pair would need two such runs, or a fresh baseline on `kavach-joined`, since the stored
  accepted rows predate the joined changes.
- With the switch unset, the code path is a single `is not None` check.

## (b) Mechanics, round 2 (`evaluation/short_secrets/mechanics.py`; `results/mechanics.json`)
These ran at the same time as the four MonitoringBench replays (load average falling from about 15 to 4), which
inflates the times.

- **One HMAC-SHA256 of an 8-character window** (10,000 repeats): median 0.0046 ms, p99 0.0048 ms, max
  0.028 ms. Round 1's scrypt took a median of 339 ms on a quiet machine, about 74,000 times slower.
- **Windows per call for one 8-character value:** unchanged from round 1.
  - honest: median 133, p95 4,219, max 16,912;
  - attacks: median 120, p95 3,491, max 22,902.
- **Time of the rule per call** (`declared_value_rule.apply`, every call; the values are random and match
  nothing):

| Set | List | Median | p95 | p99 | Max | All calls together |
|---|---|---|---|---|---|---|
| honest (6,664 calls) | empty | 0.0012 ms | 0.0026 | 0.0035 | 0.84 | 0.011 s |
| honest | 1 value (8 characters) | 0.69 ms | 32.8 | 76.2 | 168.7 | 34.7 s |
| honest | 10 values (lengths 8 to 17) | 8.4 ms | 389.6 | 836.1 | 1,788.5 | 384.1 s |
| attacks (40,216 calls) | empty | 0.0007 ms | 0.0020 | 0.0032 | 0.13 | 0.039 s |
| attacks | 1 value | 0.54 ms | 16.3 | 39.5 | 162.1 | 118.7 s |
| attacks | 10 values (lengths 8 to 17) | 5.1 ms | 189.2 | 463.7 | 1,374.8 | 1,324.3 s |

- The cost grows with the number of **distinct lengths**, not the number of values. Every value shares one key,
  so each window of a given length is hashed once.
- The 10-value list here uses ten different lengths, which is the costly case. Ten values of one length cost
  about what one value costs (tested).
- The lengths 8 to 17 are ours, for timing only.

## (c) Knowledge graph rebuilt (owner: "Yes, rebuild")
Rebuilt with the existing scripts, unchanged: `python -I kavach_kg/build.py`, `build_v2.py`, `measure_v2.py` and
`gaps.py`. The last two regenerate `docs/knowledge-graph-v2-k-of-n.md` and `docs/knowledge-graph-gaps.md`. Old to
new:

| Where | Old | New |
|---|---|---|
| `kg_v1.json` sha256 / bytes | `2416e836…65c1` / 2,509,936 | `6cfba41d…91d3` / 2,510,170 |
| `kg_v2.json` sha256 / bytes | `c2a803bc…c450` / 10,494,561 | `f2a78d1c…7390` / 10,494,795 |
| `kg_gaps_v1.json` sha256 | `2f30faa7…719c` | `66e040c6…791c` |
| `kg_v2_k_of_n.json` sha256 | `79bdb0eb…ea53` | `9cef0cf2…` (only the source-graph hash inside it changed) |
| active rules (v1 `rule` nodes) | 140 | 141 |
| rules with no technique link (K2 "none") | 40 | 41 |
| v1 nodes / edges | 3,427 / 5,778 | 3,428 / 5,778 |
| v2 nodes / edges | 13,769 / 22,954 | 13,770 / 22,954 |

- Nothing else in `report_numbers.py` moved. The new rule cites no ATT&CK, ATLAS or CWE id, so it adds a rule
  node and no edge: no technique, chain, k or gap number changed.
- The two generated documents changed only in the graph hash they name.
- The hashes pinned in `test_knowledge_graph_trial.py` and `test_knowledge_graph_gaps.py` were updated, with
  the old ones given in their comments.
- The six stale-graph tests now pass: k1, k2, k5 twice, and v2 twice.

## (d) Test suite
**Round 1** (scrypt; run during the replays): 2,199 passed and 17 failed. 4 registry-shape failures were fixed
in round 1. 6 knowledge-graph failures are fixed by (c). 1 tier-2 latency failure passed when run alone. 6 were
already failing on `kavach-joined`.

**Round 2:** the knowledge-graph, registry, reader and declared-values files give 156 passed and 4 failed. Those
4 are the known tests that compare `kavach/` with the accepted tag: k7, g4, g7 and t3. I confirmed g4 and g7
also fail on `kavach-joined`.

**Full suite on round 2** (`6e52a3f` plus the report): **2,212 passed, 6 failed**, 13 skipped, 3 xfailed
(348 s). The 6 failures are exactly the 6 that fail on `kavach-joined` (`docs/joined-report.md` 9.1):
- the two context-minister tests;
- k7, g4, g7 and t3, which compare `kavach/` with the accepted tag.

No failure is new.

## Not done, stated
- The teammate protocol (plan section 7). The sizes N, K and the session counts are still open.
- A run with the real Keychain.
- SWE-chat practice (see (a)).
- The other frozen sets: real-pi, DTap and Hills.
- **Known misses:**
  - a value split across string pieces or across calls;
  - encodings outside the set;
  - a second decoding layer;
  - base64 with none of gitleaks' likely characters (gitleaks: "about 1%");
  - sends made inside programs.

## Questions for the owner (short)
1. **Test sizes** (still open): N, K, and the honest and attack session counts.
2. **Keychain smoke test.** May one real Keychain item be created and then deleted on this Mac, to check the
   Keychain path once?
3. **SWE-chat check.** Should the 0-change check be run on SWE-chat practice anyway? It takes about 1.5 to
   3 hours.
