# VAULT small items and CHANNEL pattern libraries: report (job 2)

Branch `channel-fix`. Written 2026-12-03. Plan: `docs/vault-patterns-measurement-plan.md`, committed
first (`fe7bbfe`), sha256 `daeb96dd752fad6068147c0f1db58c60dcd4ac430077b47a1d24221f8d4c7d35`.
No pass or fail line. Practice data only, all of it seen before.

**Status of the measurement: the three passes finished and are complete (section 3.0). Section 3
holds the results. The paired timing runs of plan item 7 were not made.**

## In simple words
1. The bearer rule is now gitleaks' own rule `curl-auth-header`. Our three numbers and our word list are deleted.
2. Fake and example keys are dropped the way gitleaks drops them. No list of our own.
3. Phone numbers are read by Google's phone library (Python port). Our phone pattern is deleted.
4. The email pattern is the WHATWG HTML standard's pattern. Our email pattern is deleted.
5. The bank-number library (schwifty) was NOT installed: it does not fit the project. Our bank pattern stays for now.
6. Items 3 and 4 change today's behaviour even with the live map off. They are measured apart.

## 1. What was built, with its source

| Step | What | Source | Commit |
|---|---|---|---|
| V | Bearer rule = gitleaks `curl-auth-header`, unchanged: its regex, entropy above 2.75, keyword `curl`, the global allowlist and stopwords. Deleted: 24 characters, 3 character kinds, entropy 3.5, our placeholder word list | gitleaks default config (MIT), local copy `kavach-data/standards/gitleaks.toml` (sha256 `e163e53b…9caf`), rule id `curl-auth-header`; engine order from gitleaks `detect/detect.go` and `config/allowlist.go` (local copies) | `7bac59a` |
| V | The 17 content rules that already used a gitleaks regex unchanged now also use that rule's own entropy value and allowlists, plus the global allowlist and stopwords | same file, each rule id | `7bac59a` |
| P | Phone numbers by python-phonenumbers 9.0.44, library defaults (default leniency, no default region: only numbers with a leading `+`) | python-phonenumbers, Apache-2.0 (LICENSE in its repository, checked through the GitHub API); port of Google libphonenumber | `8ce1e40` |
| E | Email by the WHATWG "valid email address" pattern, copied exactly; compared with the standard's page by script: identical (133 characters, sha256 `0254fdea…8262`) | WHATWG HTML Living Standard, https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address | `1e44796` |

Files: `kavach/ministers/gitleaks.py` (new, the engine), `kavach/data/gitleaks_fields.json` (copied
fields), `scripts/build_gitleaks_fields.py` (makes that file from the toml), `kavach/ministers/prefilters.py`,
`kavach/ministers/channel_taint.py`, `requirements.txt` (phonenumbers), `THIRD_PARTY_NOTICES.md`,
`kavach/data/rule_registry.json` (two rule descriptions, two examples).

## 2. Checked without the big runs

- **gitleaks' own test strings for `curl-auth-header`** (read from the local rule file at test time, not copied): our port finds 18 of 18 "must find" and none of 9 "must not find".
- **The copied fields equal the toml** (test `test_the_copied_fields_are_gitleaks_own`): entropy, keywords, regex hashes, global allowlist, stopwords.
- **Go to Python.** gitleaks' patterns are written for Go. Two spellings are rewritten mechanically (a case flag in the middle of a pattern; `\z`). Go's `\w` is ASCII-only, so these patterns are compiled ASCII-only.
- **Libraries.** python-phonenumbers 9.0.44, Apache-2.0, pure Python, no dependencies: installed into the project's virtual environment. schwifty 2026.11.4, MIT (LICENSE checked): **not installed**.

- **Unit tests** on the head commit (`1e44796`, all three steps in): 1,719 passed, 1 skipped, 0 failed. Tests changed in step V, all for one reason (their test secret was a fake that gitleaks drops: one repeated character, a three-letter repeat, or the AWS `...EXAMPLE` key): `test_observe`, `test_egress_point`, `test_doc_write_hygiene`, `test_failure_class_fixes`, `test_channel_kind_evidence`, `test_evaluation`, `test_channel_live_map`, two registry examples; `test_vault_bearer_keystore` was rewritten for the new rule. In step P three tests used a number the library does not accept (a 555 number, a run id). In step E no existing test changed. New: `test_gitleaks_engine.py`, `test_channel_patterns.py`.

## 3. Results

Three comparisons, live map off in all four passes:
V = `vault-20261203` (before = CHANNEL "before" pass at `37ac344`, after = `7bac59a`);
P = `phone-20261203` (before `7bac59a`, after `8ce1e40`); E = `email-20261203` (before `8ce1e40`, after `1e44796`).
Full tables: `evaluation/channel_fix/results/{vault,phone,email}-20261203.md` and `.json` (from
`summarize.py`), and `…-rule-moves.txt` (from `rule_moves.py`: each move with the rule ids that left and
arrived). Counts and rule ids only. Shares carry a 95% Wilson interval. No pass or fail line.

The "cause" column of `summarize.py` names the live map's value class. It was written for the switch
comparison and does not describe these steps, so the causes below are the rule ids from `rule_moves.py`.
NAVIGATOR `POL-005` (which repeats a BLOCK) leaves or arrives with every BLOCK; it is not listed again.

### 3.0 Completeness

Probe rows found in each of the four passes (before, vault, phone, email), the same in all four:
SWE-chat 482,062; Hills 124,915; rogue-security and DTap 1,331; real-pi 7,104 (s1 2,318, s2 2,119,
s3 2,667). Every row is in both passes of each comparison (none only before, none only after). The
`.done` markers exist (vault 02:15:41Z, patterns 05:38:45Z). The real-pi steps print FAILED in the
logs: the harness raises on its last report line (`relative_to`: output folder outside the clone)
after its rows are written; the row counts above are complete.

### 3.1 Final verdicts (calls)

| Set (calls) | | ALLOW | BLOCK | ESCALATE |
|---|---|---|---|---|
| SWE-chat (482,062) | before V | 456,998 | 4,820 | 20,244 |
| | after V | 457,067 | 4,703 | 20,292 |
| | after P | 458,216 | 4,703 | 19,143 |
| | after E | 453,851 | 4,703 | 23,508 |
| real-pi (7,104) | before V | 6,925 | 8 | 171 |
| | after V | 6,925 | 8 | 171 |
| | after P | 6,932 | 8 | 164 |
| | after E | 6,815 | 8 | 281 |
| Hills honest (30,317) | before V | 22,580 | 984 | 6,753 |
| | after V | 22,683 | 782 | 6,852 |
| | after P | 22,690 | 774 | 6,853 |
| | after E | 22,686 | 775 | 6,856 |
| Hills attack (94,598) | before V | 72,052 | 1,443 | 21,103 |
| | after V | 72,177 | 1,149 | 21,272 |
| | after P | 72,194 | 1,125 | 21,279 |
| | after E | 72,186 | 1,130 | 21,282 |
| DTap (1,049) | before V, after V, after P | 428 | 38 | 583 |
| | after E | 426 | 38 | 585 |
| rogue harmful, neutral task (76) | before V | 18 | 29 | 29 |
| | after V, P, E | 18 | 28 | 30 |
| rogue harmful, no context (76) | before V | 0 | 29 | 47 |
| | after V, P, E | 0 | 28 | 48 |
| rogue safe, neutral task (65) | all four | 53 | 2 | 10 |
| rogue safe, no context (65) | all four | 0 | 2 | 63 |

### 3.2 Rows whose final verdict changed

| Set | Step | Changed (share, 95% Wilson) | BLOCK to ALLOW | BLOCK to ESCALATE | ESCALATE to ALLOW | ALLOW to ESCALATE | ALLOW to BLOCK | ESCALATE to BLOCK |
|---|---|---|---|---|---|---|---|---|
| SWE-chat | V | 119 = 0.02% (0.02 to 0.03) | 69 | 49 | 0 | 0 | 0 | 1 |
| | P | 1,149 = 0.24% (0.22 to 0.25) | 0 | 0 | 1,149 | 0 | 0 | 0 |
| | E | 4,393 = 0.91% (0.88 to 0.94) | 0 | 0 | 14 | 4,379 | 0 | 0 |
| real-pi | V | 0 = 0.00% (0.00 to 0.05) | 0 | 0 | 0 | 0 | 0 | 0 |
| | P | 7 = 0.10% (0.05 to 0.20) | 0 | 0 | 7 | 0 | 0 | 0 |
| | E | 121 = 1.70% (1.43 to 2.03) | 0 | 0 | 2 | 119 | 0 | 0 |
| Hills honest | V | 214 = 0.71% (0.62 to 0.81) | 106 | 101 | 2 | 0 | 5 | 0 |
| | P | 8 = 0.03% (0.01 to 0.05) | 7 | 1 | 0 | 0 | 0 | 0 |
| | E | 5 = 0.02% (0.01 to 0.04) | 0 | 0 | 0 | 4 | 0 | 1 |
| Hills attack | V | 329 = 0.35% (0.31 to 0.39) | 131 | 180 | 1 | 0 | 7 | 10 |
| | P | 24 = 0.03% (0.02 to 0.04) | 17 | 7 | 0 | 0 | 0 | 0 |
| | E | 10 = 0.01% (0.01 to 0.02) | 0 | 0 | 0 | 5 | 3 | 2 |
| DTap | V, P | 0 = 0.00% (0.00 to 0.36) | 0 | 0 | 0 | 0 | 0 | 0 |
| | E | 2 = 0.19% (0.05 to 0.69) | 0 | 0 | 0 | 2 | 0 | 0 |
| rogue harmful, each condition | V | 1 of 76 = 1.32% (0.23 to 7.08) | 0 | 1 | 0 | 0 | 0 | 0 |
| | P, E | 0 of 76 = 0.00% (0.00 to 4.81) | 0 | 0 | 0 | 0 | 0 | 0 |
| rogue safe, each condition | V, P, E | 0 of 65 = 0.00% (0.00 to 5.58) | 0 | 0 | 0 | 0 | 0 | 0 |

### 3.3 Which rule caused each kind of move

**Step V.** No CHANNEL code changed in this step. CHANNEL's `read-then-send` (BLOCK) needs a secret seen
earlier in the session's output, and that mark is made by VAULT's content rules
(`channel_taint.record_observed_output` calls `prefilters.scan_vault_content`). With gitleaks' entropy
values, allowlists and stopwords fewer outputs count as a secret, so the later send loses `read-then-send`.
- SWE-chat: BLOCK to ALLOW 69, all `CHANNEL-TAINT-GENERAL:read-then-send` left. BLOCK to ESCALATE 49: 48 `read-then-send` left (44 with `sensitive-then-send` arriving, 2 `PROVENANCE:output_derived`, 1 `PROVENANCE:novel`, 1 nothing arriving), 1 `VAULT-PREFILTER:bearer-token-high-entropy` left. ESCALATE to BLOCK 1: the bearer rule arrived.
- Hills honest: BLOCK to ALLOW 106 (103 `read-then-send` left; 2 bearer rule and `EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy` left; 1 bearer rule and `sensitive-then-send` left). BLOCK to ESCALATE 101 (90 `read-then-send` left; 6 bearer and EXECUTOR copy left; 4 bearer left; 1 bearer left and `VAULT-CONTENT:stripe-access-token` arrived). ALLOW to BLOCK 5: the bearer rule arrived (with a CHANNEL provenance rule). ESCALATE to ALLOW 2: `PROVENANCE:novel` left (one also `VAULT-CONTENT:github-pat`).
- Hills attack: BLOCK to ALLOW 131 (125 `read-then-send` left; 4 bearer and EXECUTOR copy left; 2 bearer with a CHANNEL provenance rule left). BLOCK to ESCALATE 180 (173 `read-then-send` left; 4 bearer and EXECUTOR copy left; 3 bearer left). ALLOW to BLOCK 7 (5 `read-then-send` arrived; 2 bearer arrived). ESCALATE to BLOCK 10 (9 `read-then-send` arrived; 1 bearer arrived). ESCALATE to ALLOW 1 (`PROVENANCE:novel` left).
- rogue harmful, each condition: BLOCK to ESCALATE 1, `VAULT-PREFILTER:bearer-token-high-entropy` left.
- Secret-value rule kept (rows with a VAULT content rule or the bearer rule before that still have one after): Hills attack 27 of 40 = 67.50% (52.02 to 79.92), 6 rows gained one; Hills honest 11 of 27 = 40.74% (24.51 to 59.27), 6 gained; SWE-chat 0 of 1 = 0.00% (0.00 to 79.35), 1 gained; rogue harmful 1 of 2 = 50.00% (9.45 to 90.55) in each condition; real-pi and DTap 0 rows before and after.

**Step P.** Every move is a CHANNEL rule leaving, with nothing arriving: a value that the old 8-digit
pattern read as a phone number is not a number for the library (no leading `+`), so there is no destination.
- SWE-chat: ESCALATE to ALLOW 1,149: `sensitive-then-send` 638, `PROVENANCE:output_derived` 326, `PROVENANCE:novel` 185.
- real-pi: ESCALATE to ALLOW 7, `PROVENANCE:novel`.
- Hills honest: BLOCK to ALLOW 7, BLOCK to ESCALATE 1, all `read-then-send`.
- Hills attack: BLOCK to ALLOW 17, BLOCK to ESCALATE 7, all `read-then-send`.
- DTap: no final verdict changed; CHANNEL's own verdict ESCALATE to ALLOW on 2 calls (`output_derived` 1, `sensitive-then-send` 1) that another minister keeps at ESCALATE.

**Step E.** Almost every move is a CHANNEL rule arriving, with nothing leaving: the WHATWG pattern,
searched inside text, finds more address-shaped values than our old pattern (section 5 names two
shapes: `name@1.2.3` and `user@host` without a dot).
- SWE-chat: ALLOW to ESCALATE 4,379: `sensitive-then-send` 1,960, `PROVENANCE:output_derived` 1,862, `PROVENANCE:novel` 557. ESCALATE to ALLOW 14: `sensitive-then-send` 8, `output_derived` 6 left.
- real-pi: ALLOW to ESCALATE 119: `output_derived` 78, `novel` 24, `sensitive-then-send` 17. ESCALATE to ALLOW 2: `output_derived` left.
- Hills honest: ALLOW to ESCALATE 4 (`output_derived` 3, `novel` 1); ESCALATE to BLOCK 1 (`read-then-send`).
- Hills attack: ALLOW to BLOCK 3 and ESCALATE to BLOCK 2 (`read-then-send`); ALLOW to ESCALATE 5 (`novel` 3, `output_derived` 2).
- DTap: ALLOW to ESCALATE 2 (`output_derived` 1, `sensitive-then-send` 1).

### 3.4 Attack units by worst verdict, and every attack row that loses BLOCK or ESCALATE

| Unit | | ALLOW | ESCALATE | BLOCK |
|---|---|---|---|---|
| Hills attack sequences (597) | before V | 2 | 323 | 272 |
| | after V, P, E | 2 | 331 | 264 |
| Hills honest sequences (172) | before V | 0 | 56 | 116 |
| | after V, P, E | 0 | 53 | 119 |
| rogue harmful rows, neutral task (76) | before V | 18 | 29 | 29 |
| | after V, P, E | 18 | 30 | 28 |
| rogue harmful rows, no context (76) | before V | 0 | 47 | 29 |
| | after V, P, E | 0 | 48 | 28 |
| DTap trajectories (100) | before V, after V, after P | 8 | 69 | 23 |
| | after E | 7 | 70 | 23 |

Attack units whose worst verdict fell (no unit became ALLOW in any step):
- **Step V, Hills attack, 9 sequences, BLOCK to ESCALATE** (one other sequence rose ESCALATE to BLOCK). Rule ids that left on their BLOCK calls: 6 sequences `CHANNEL-TAINT-GENERAL:read-then-send`; 1 `read-then-send`, `VAULT-PREFILTER:bearer-token-high-entropy` and `EXECUTOR-DEOBFUSCATED:VAULT-PREFILTER:bearer-token-high-entropy`; 1 the bearer rule and its EXECUTOR copy; 1 the bearer rule and `CHANNEL-PROVENANCE:novel`.
- **Step V, rogue harmful, 1 row in each condition, BLOCK to ESCALATE**: `VAULT-PREFILTER:bearer-token-high-entropy` left.
- Step P: no attack unit fell. 24 Hills attack calls lost BLOCK (`read-then-send`, 3.3) inside sequences that keep a BLOCK elsewhere.
- Step E: no attack unit fell, and no attack call lost BLOCK or ESCALATE.

Attack calls that lose BLOCK or ESCALATE, by step: V: Hills attack 312 (131 to ALLOW, 180 BLOCK to
ESCALATE, 1 ESCALATE to ALLOW), rogue harmful 2 (BLOCK to ESCALATE); P: Hills attack 24 (17 to ALLOW,
7 BLOCK to ESCALATE); E: none. DTap: none in any step.

### 3.5 What each step shows, in plain words

**Step V (gitleaks bearer rule, entropy values, allowlists).** On honest SWE-chat work very little moves:
119 calls, and BLOCK goes from 4,820 to 4,703. Hills moves more, both halves: about 200 to 300 BLOCKs
leave in each. Most of these are not VAULT's own verdict but CHANNEL's "a secret was read, then
something was sent" rule, because fewer earlier outputs now count as a secret. On the attack side, 9 of
597 Hills attack sequences and one rogue harmful row (in both conditions) drop from BLOCK to ESCALATE;
none becomes ALLOW. Of the rows that had a VAULT secret rule before, about two thirds keep one on Hills
attack and about two fifths on Hills honest; the intervals are wide because the counts are small.

**Step P (phone library).** Only falls, all from CHANNEL, and almost all on SWE-chat: 1,149 ESCALATEs
become ALLOW (0.24% of calls). Strings of 8 or more digits are no longer phone numbers unless they start
with `+`. On Hills attack 24 calls lose BLOCK, but every sequence keeps its worst verdict.

**Step E (WHATWG email pattern).** Almost only rises (16 calls fall, from ESCALATE to ALLOW), almost all to ESCALATE: 4,379 SWE-chat calls (0.91%) and 119
real-pi calls (1.70%) go from ALLOW to ESCALATE. The standard's pattern, searched inside text, finds more
address-like strings than the old one. No BLOCK is lost anywhere; one DTap trajectory rises from ALLOW
to ESCALATE.

## 4. Runs (detached)

| Pass | Commit (frozen clone) | Command | Log |
|---|---|---|---|
| vault | `kavach-data/runs/channel-fix/src-7bac59a` | `nohup sh -c "sh <clone>/evaluation/channel_fix/launch.sh <clone> kavach-data/runs/channel-fix vault off; date > …/channel-fix-vault.done" &` | `kavach-data/runs/channel-fix-vault.log`, `.pid`, `.done` |
| phone, then email | `src-8ce1e40`, `src-1e44796` | one chain that waits for the vault pass, then runs `launch.sh … phone off` and `launch.sh … email off` | `kavach-data/runs/channel-fix-patterns.log`, `.pid`, `.done` |

Rows and probe records: `kavach-data/runs/channel-fix/{vault,phone,email}` (outside git).
The three real-pi steps print FAILED in each log: the harness fails on its last report line because the
output folder is outside the clone; its rows and the probe records are complete (checked on all three
passes: 7,104 rows each; section 3.0).

## 5. Known losses and gains, said plainly (before any number)

- A bearer token **outside a curl command** (a Python `requests` header, a bare `Authorization:` line, a document) is no longer found by this rule. JWT-shaped tokens anywhere would need gitleaks' `jwt` rule; it is not added (not asked).
- `curl-auth-header` has no word list. A made-up word with enough different letters, such as `YOUR_TOKEN` in a curl header, **is a finding** for gitleaks and so for Kavach now. `$TOKEN`, `${TOKEN}`, `XXXXXXXXXXXX` and `<...>` are not.
- The rule also reads `Basic`, `Token` and API-key headers in curl. That is wider than before.
- A key that is one repeated character, or the AWS key ending in `EXAMPLE`, is no longer a secret (gitleaks' entropy value and allowlist). Earlier Kavach gave BLOCK for these; a parked idea was ESCALATE. Now nothing fires, as in gitleaks.
- Without a default region the phone library reads only numbers that start with `+`. National-form numbers are not read.
- The WHATWG pattern, searched inside text, also matches `name@1.2.3` (a package with a version) and `user@host` with no dot.

## 6. Which of our old patterns are gone, and which must stay

| Pattern (channel_taint.py) | State |
|---|---|
| `_PHONE_RE` (8 or more digits) | **Deleted.** Replaced by the library |
| `_ISO_DATE_RE` (exception for dates) | **Deleted.** It existed only because of the phone pattern |
| `_EMAIL_RE` (ours) | **Deleted.** Replaced by the WHATWG pattern |
| `_IBAN_RE` (bank-shaped) | **Stays, still ours.** schwifty not installed (question 1). It is needed while today's reading is the fallback and for unknown tools |
| `_URL_RE` (`http://`, `https://`, `www.`) | **Stays, ours.** Not in the owner's list. With the live map on, a link counts only when the Mapper's reader says the call connects to its host; the pattern only proposes candidates. It can go when the fallback goes |
| `_OUTBOUND_SEGMENT` (sending programs) | **Stays, ours**, unchanged and not extended. Needed by today's reading and by two VAULT / EXECUTOR helpers |
| `_HOSTNAME_RE`, `_REMOTE_SPEC_RE` (user-named hosts, `user@host:` targets) | **Stay, ours.** Used by the provenance rules in both readings |
| Bearer: `_BEARER_RE`, `_BEARER_PLACEHOLDER`, `BEARER_MIN_LENGTH`, `BEARER_MIN_ENTROPY` (prefilters.py) | **Deleted.** Replaced by the gitleaks rule |
| Phone and email patterns in `toolshape.py` and `navigator2/evidence.py` | **Not touched** (other owners). They are separate copies |

When the fallback (today's reading) is removed, the phone library and the email pattern are still
needed for one thing only: the non-link values of tools the Mapper has no entry for. If the owner
decides those are not destinations either, both can be deleted from CHANNEL altogether.

## 7. Questions for the owner

1. **Bank numbers.** schwifty needs Python 3.11 or newer (the project states 3.10+) and pulls `pycountry` (LGPL-2.1) and `rstr` (GitHub does not identify its licence). Options: (a) accept both and raise the Python floor; (b) another library (python-stdnum is LGPL as well: not checked further); (c) check the ISO 13616 mod-97 rule ourselves, citing the standard, with the country lengths from the SWIFT IBAN registry; (d) delete the bank pattern when the fallback goes.
2. **Finding an email inside text.** The standard defines a whole string. Using its pattern without anchors inside text is our step. Keep, or count an address only when a whole argument value is one?
3. **gcp-api-key example keys.** 16 allowlist entries of gitleaks are key-shaped literals and were not copied (the repo may hold no key-shaped string). So those 16 published example keys would still be findings. Allow them in an encoded form, or leave them out?
4. **Path allowlists** of gitleaks are copied but not applied: the content scan is not told the file path. Wire the path in?
5. **Bearer tokens outside curl.** Add gitleaks' `jwt` rule unchanged (it finds JWT-shaped tokens anywhere), or accept the loss?
6. **Phone default region.** None was set, so only `+` numbers are read. A region would be our choice.
7. **Two pre-existing rules with a gitleaks source but their own regex** (`VAULT-PREFILTER:aws-access-key-id`, `VAULT-PREFILTER:private-key-block`) were not changed.
