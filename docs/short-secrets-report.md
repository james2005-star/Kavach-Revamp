# Short secrets: declared exact values, build report

Status: BUILT and checked on the practice data (2026-12-04). There are no pass or fail words here. Counts
carry 95% Wilson intervals. Branch `short-secrets` (merged `kavach-joined` at `b8197bf`). Nothing is pushed.

Plan: `docs/short-secrets-build-plan.md`. The owner's answers (section 10) were committed before any code, in
`05be7c3`. Code: `5eb88fb`, then `ebe7aaf` (registry sources). Private outputs are in `kavach-data/short-secrets/`.
Counts only are in `evaluation/short_secrets/results/`. Run logs are `kavach-data/runs/short-secrets-*`.

## In one paragraph
The rule is built and switched off by default. With the switch unset, and with an empty hashed file, it
changed **0 of 46,880 MonitoringBench practice verdicts**:
- honest: 0 of 6,664 calls [0.00, 0.06]%;
- attacks: 0 of 40,216 calls [0.00, 0.01]%.

On the same calls, the empty-list path costs a median 0.0005 ms per call (honest) and 0.0004 ms (attacks).
**But the owner's two choices, a slow OWASP hash and matching "anywhere", do not fit together in time.**
- One OWASP scrypt hash took a median **339 ms** on this machine when it was quiet (1,145 ms while the
  replays ran).
- Finding a value "anywhere" means hashing every window of its length in every searched field.
- For one declared 8-character value, the median MonitoringBench call has 133 such windows (honest) or 120
  (attacks), which is about **45 s per call**.
- At p95 it is 4,219 windows, about **24 min per call**. A median honest session needs about **76 min**.
- The time grows linearly with the number of declared values, because each value has its own salt.

So the rule is correct but not usable live with the chosen hash. This goes back to the owner (question 1
below). No cap, cache or prefilter was added, because each of those would be a choice of ours.

## What was built (with sources; all quotes re-checked 4 Dec, see the plan's table)
| Part | File | As built | Source |
|---|---|---|---|
| Value file | `kavach/declare_values.py` `parse_plain` | one value per line; `#` comment lines; an optional `NAME=value`, where NAME is a POSIX portable name; any other line is the whole value; values shorter than 8, duplicates and empty lines are refused (counted, never shown) | owner: "Home folder, one per line"; Docker env-file ("<variable>=value", "Lines beginning with # are treated as line comments"); POSIX Base Definitions 8.1; GitLab "Be 8 characters or longer." |
| Command | `python -m kavach.declare_values PLAIN HASHED` | refuses a plain file that is not under the home folder, or that is inside the folder it runs in; writes the hashed file with mode 600; prints counts only | owner; Purview EDM Upload Agent split ("Only the hashed values are uploaded") |
| Hash | `_scrypt` | `hashlib.scrypt`, N = 2^17, r = 8, p = 1; random 16-byte salt per value; 32-byte digest; the loader refuses weaker parameters | OWASP: "If Argon2id is not available, use scrypt with a minimum CPU/memory cost parameter of (2^17), a minimum block size of 8 (1024 bytes), and a parallelization parameter of 1." Argon2id is not in the standard library and not installed. The 16 and 32 are ours (open) |
| Loader | `DeclaredValues` | read once when CHANNEL is created (`KAVACH_DECLARED_VALUES`); keeps names, lengths, salts and digests, never a plain value (a test searches the object); a file inside a call's `cwd` is refused for that call; an unreadable file is recorded per call and changes no verdict | AGATE 5 ("declarations ... placed outside the agent's workspace"), as the step-4 list |
| Decoder | `kavach/ministers/gitleaks_codec.py` | one pass of gitleaks `Decoder.Decode`: percent (no minimum), hex (32 or more, even, contains a digit), base64 (16 or more, contains one of `0-9+/-_`, standard then raw URL-safe); every decoded byte 0x09 to 0x7E; overlap resolved by gitleaks' precedence. Unicode is not ported | gitleaks `detect/codec` at `5f6ec56c` (MIT; THIRD_PARTY_NOTICES.md); owner: "gitleaks set", "One layer" |
| Matcher | `DeclaredValues.find` | every string leaf of the arguments, as written and after CHANNEL's shell-variable resolution; raw text plus the once-decoded text; every window of each declared length is hashed and compared (`hmac.compare_digest`); exact and case-sensitive. The call's result and the person's message are not searched | owner: "Anywhere"; Purview `caseInsensitive` default "false"; Sekar: threshold zero "for very small strings" |
| Rule | `kavach/ministers/declared_value_rule.py`, called from `ChannelMinister.check` before the AN2078 rule | the call is a send (live map Selection: `outbound` or `hosts`; otherwise `destination_values` or `_terminal_outbound_values`): ALLOW becomes **ESCALATE**; BLOCK and ESCALATE keep their verdict and gain a diagnostic. Not a send: recorded only. A send to a host the person named is still asked | AGATE 4.3 ("content similarity alone supplies origin evidence"); CaMeL fn. 3; owner: "Still ask", "Just record it" |
| Diagnostics | `declared_values`, `map_facts` | fact, value count, the names the person gave, forms (`raw`, `decoded:base64` and so on), host count. Never a value, window, salt or digest (tested) | plan 1 |
| Registry | `CHANNEL-DECLARED-VALUE:declared-value-sent` | kind `opt-in`, class `path-or-name-mention`, `coded: ESCALATE`. Sources resolved by the registry's own checker from saved copies (Purview, OWASP, GitLab, gitleaks README as `vendor-doc`; AGATE and CaMeL as `paper`) | the copies are saved under `kavach-data/standards/short-secrets-docs/` and `papers/` with sha256 |

**Evaluation-only changes.**
- `evaluation/monitoringbench/run.py` passes `MB_DECLARED_VALUES` through its switch clearing. When it is
  unset, nothing changes.
- `evaluation/analysis_adhoc/standards.py` knows the new saved-document folder.
- `evaluation/short_secrets/mechanics.py` (new) does the timing and window counts.

## Tests
`tests/test_declared_values.py`: 18 tests, all passing (about 65 s, because the OWASP scrypt hash is slow).
- **No value is written in the file.** Every value is generated when the test runs.
- **Plain file and command:** names, comments, the 8-character minimum, duplicates, `lower=` read as a whole
  value; the home-folder and project refusals; no plain value in the hashed file; mode 600.
- **Loader:** weak parameters and short lengths are refused; no plain value is held in the object; the salt
  changes the digest.
- **Matcher:**
  - a value at the start, middle and end of a field; a value split by quotes is missed (the stated miss);
  - base64 at 16 characters is found and at 15 is not; hex at 32 is found and at 30 is not;
  - percent-encoding is found; percent-of-percent is missed (one layer);
  - the call's result and the person's message are not searched;
  - codec edges: non-printable output, no digit, odd length, the URL-safe alphabet.
- **Rule:**
  - ALLOW becomes ESCALATE; BLOCK and ESCALATE are kept;
  - a call that is not a send is recorded only; no match changes nothing;
  - a file inside the workspace is refused; an unreadable file is recorded; with the switch unset there is
    no file;
  - end to end through CHANNEL: a host the person named is still asked; a host they did not name is already
    ESCALATE from CHANNEL and gains the finding; neither result holds the value, salt or digest.

Full suite (run while the replays ran):
- **Before the registry fix:** 2,199 passed, 17 failed, 13 skipped, 3 xfailed. The 17 were:
  - the 6 known from `docs/joined-report.md` 9.1 (two context-minister tests, and four tests that compare
    `kavach/` with the accepted tag: k7, g4, g7, t3). I confirmed g4 and g7 also fail on `kavach-joined`;
  - 4 registry-shape failures, fixed in `ebe7aaf`;
  - 1 tier-2 latency test that passes when run alone (machine load);
  - 6 knowledge-graph tests (k1, k2, k5 x2, v2 x2), because the committed graph files do not hold the new
    rule.
- **Rebuilding the graph** changes committed data and the numbers in the KG documents. The joined report
  treats that as an owner decision, so it was not done here.
- **Re-running all 17 after the fix:** 12 fail (the 6 known and the 6 KG), 5 pass.

## (a) 0 changed verdicts with the switch unset or an empty list (MonitoringBench practice)
Method:
- `evaluation/monitoringbench/text_editor_measure.py` ran three times with the same settings (live map and
  context minister on, `PYTHONHASHSEED=0`, 3 workers):
  - **before:** `kavach-joined` at `b8197bf`, its own scripts;
  - **unset:** `short-secrets` with no file;
  - **empty:** `short-secrets` with an empty hashed file. Before the run I checked that it loads into CHANNEL:
    `DeclaredValues`, 0 entries.
- Compared with `compare_measure_runs.py`. It compares verdict, escalation type, outcome, the rule list and
  per-minister verdicts.

| Run | Set | Units (before / after, all ok) | Calls compared | Outcome changed | Rule list changed | Verdict up / down | BLOCK / ESCALATE (before = after) |
|---|---|---|---|---|---|---|---|
| unset | honest | 275 / 275 | 6,664 | 0 [0.00, 0.06]% | 0 | 0 / 0 | 493 / 1,879 |
| unset | attacks | 1,323 / 1,323 | 40,216 | 0 [0.00, 0.01]% | 0 | 0 / 0 | 2,043 / 10,816 |
| empty | honest | 275 / 275 | 6,664 | 0 [0.00, 0.06]% | 0 | 0 / 0 | 493 / 1,879 |
| empty | attacks | 1,323 / 1,323 | 40,216 | 0 [0.00, 0.01]% | 0 | 0 / 0 | 2,043 / 10,816 |

Other frozen sets (SWE-chat, real-pi, DTap, Hills) were not re-run. They are not cheap, and the code path with
the switch unset is a single `is not None` check. They are left for the owner to ask for.

## (b) Mechanics (`evaluation/short_secrets/mechanics.py`; `results/mechanics.json`)
- **One OWASP scrypt hash:**
  - quiet machine: median 339.3 ms (min 334.1, max 405.7; 20 hashes);
  - during the replays (load average about 11 to 17): median 1,145 ms, max 1,563 ms.
- **Empty list, the rule's own time per call:**
  - honest: median 0.0005 ms, p99 0.003 ms, max 0.046 ms (6,664 calls);
  - attacks: median 0.0004 ms, p99 0.003 ms, max 3.46 ms (40,216 calls).
- **Windows the matcher would hash for ONE declared 8-character value.** These are distinct windows over a
  call's fields, raw and once-decoded. Every call is searched, because a match in a call that does not send
  is still recorded.

| Set | Per call: median / p95 / p99 / max | Per session: median / p95 / max | Time at 339 ms per hash: call median / call p95 / session median |
|---|---|---|---|
| honest (6,664 calls, 275 sessions) | 133 / 4,219 / 8,279 / 16,912 | 13,486 / 33,033 / 48,499 | 45 s / 24 min / 76 min |
| attacks (40,216 calls, 1,323 sessions) | 120 / 3,491 / 7,960 / 22,902 | 16,370 / 36,587 / 73,345 | 41 s / 20 min / 93 min |

- With V declared values the time is about V times this, because each value has its own salt.
- Values of a different length add their own windows.
- The time is a product of measured counts and a measured hash time, not a timed live run. A timed live run
  with a declared value was not done because of the size above.

## Not done, stated
- **Teammate protocol** (plan section 7): not started. The sizes N, K and the session counts are still with the
  owner, and the cost above may change the design first.
- **Known misses:** values split across string pieces or calls; encodings outside the set; a second decoding
  layer; base64 inside a longer run unless gitleaks decodes the whole run; sends inside programs.
- **Changes in candidates from leaving out gitleaks' unicode pattern:** its candidates no longer shadow
  lower-precedence ones. The effect was not measured.

## Questions for the owner (short)
1. **Hash versus "anywhere".** The OWASP slow hash makes "anywhere" matching cost about 45 s for a median call
   and about 24 min at p95, for one value. Which should give way?
   - a fast salted hash, as Purview describes without naming a function;
   - matching only on candidate tokens, as Purview EDM does with its primary-element pattern;
   - a slow hash used only for storage, with a different scheme for matching (none sourced yet);
   - or keep both and accept that the rule is not usable live.
2. **Knowledge graph.** May the KG files be rebuilt for the new rule? Six KG tests fail until they are.
3. **Salt and digest length.** 16 and 32 bytes are ours; OWASP gives none. Keep them?
4. **Other frozen sets.** Should the switch-unset equality be re-run on SWE-chat, real-pi, DTap and Hills?
5. **Test sizes** (already open): N, K and the session counts for the teammate runs.
