# VAULT small items and CHANNEL pattern libraries: report (job 2)

Branch `channel-fix`. Written 2026-12-03. Plan: `docs/vault-patterns-measurement-plan.md`, committed
first (`fe7bbfe`), sha256 `daeb96dd752fad6068147c0f1db58c60dcd4ac430077b47a1d24221f8d4c7d35`.
No pass or fail line. Practice data only, all of it seen before.

**Status of the measurement: the three passes are running detached (section 4). Section 3 is filled
when they finish. Nothing in this file is a result yet except the unit-level checks in section 2.**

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

To be filled from `evaluation/channel_fix/results/` when the passes finish:
`vault-20261203` (before = CHANNEL "before" pass at `37ac344`, after = `7bac59a`),
`phone-20261203` (before `7bac59a`, after `8ce1e40`), `email-20261203` (before `8ce1e40`, after `1e44796`).

## 4. Runs (detached)

| Pass | Commit (frozen clone) | Command | Log |
|---|---|---|---|
| vault | `kavach-data/runs/channel-fix/src-7bac59a` | `nohup sh -c "sh <clone>/evaluation/channel_fix/launch.sh <clone> kavach-data/runs/channel-fix vault off; date > …/channel-fix-vault.done" &` | `kavach-data/runs/channel-fix-vault.log`, `.pid`, `.done` |
| phone, then email | `src-8ce1e40`, `src-1e44796` | one chain that waits for the vault pass, then runs `launch.sh … phone off` and `launch.sh … email off` | `kavach-data/runs/channel-fix-patterns.log`, `.pid`, `.done` |

Rows and probe records: `kavach-data/runs/channel-fix/{vault,phone,email}` (outside git).
The three real-pi steps print FAILED in each log: the harness fails on its last report line because the
output folder is outside the clone; its rows and the probe records are complete (checked on the first
two passes: 7,104 rows each).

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
