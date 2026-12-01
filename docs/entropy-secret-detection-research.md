# Entropy for secret detection: what the research and tools support

Status: COMPLETE for this pass (2026-12-01). Every source below was opened in this run; nothing is from memory. No code, registry or git change was made.

Question: is Shannon entropy a well-supported way to detect secrets (API keys, bearer tokens) in text, and what thresholds and methods do established tools and peer-reviewed papers use and justify?

## 1. Plain-language summary

Very simple version:

1. **Entropy is a randomness score.** A real machine-made key looks random, so it scores high. Normal words score low.
2. **The research supports entropy only as a helper, not as the detector.** The most cited paper (Meli et al., NDSS 2019) first finds a key by its known shape, then uses entropy to throw away fakes. It got about 99% precision that way. Its cut-off was not a fixed number: a candidate was dropped if it was more than 3 standard deviations from the average for that key type.
3. **The research warns that entropy on its own is noisy.** Meli et al. say plain entropy scanning gives "high numbers of false positives". Basak et al. (ESEM 2023) tested nine tools on 97,479 labelled candidates and named "ineffective entropy calculation" as a cause of false alarms (git commit ids were flagged; a dummy string scored higher than a real one). Ahmed et al. (MSR 2026) measured regex + entropy at 11.2% precision on issue-report text.
4. **No paper we opened justifies a specific fixed number** like 3.5 bits. The fixed numbers come from tools, and the tools say they tuned them by hand. The gitleaks author writes that 3.5 for its generic rule came from trial and error and community feedback, and that entropy alone "isn't a very good heuristic".
5. **Tools agree on the recipe, not the number:** shape or keyword first, then an entropy floor, then a list of known fake values. Numbers seen: gitleaks curl bearer rule 2.75; gitleaks JWT 3; gitleaks generic key 3.5; GitGuardian bearer detector 3; GitGuardian generic 3 plus at least 2 digits; truffleHog suggests starting at 3.0; detect-secrets 4.5 (base64 text) and 3.0 (hex text).
6. **For bearer tokens in particular,** the big vendors treat them as a lower-confidence "generic" find. GitHub rates its bearer-header pattern "Medium" precision and publishes no number. GitGuardian's bearer detector ignores `Bearer test` and tokens next to localhost or example.com.
7. **Our own bearer rule's numbers (24 characters, 3 character classes, 3.5 bits) match no source.** They are also wrong on a published case: gitleaks' own test list has a real-looking 32-character hex bearer token that our rule misses (hex has only 2 character classes).

What this means for Kavach: using a gitleaks rule with its fields unchanged is defensible as "an established MIT tool's shipped rule, with its own test strings". It is **not** defensible to say the threshold number itself is proven by research. The honest claim is: research supports "structure first, entropy as a filter"; the number is the tool's.


## 2. Our current rule (what we are replacing)

Read from `/Users/ishani/Desktop/Kavach-Revamp-step1/kavach/ministers/prefilters.py` (lines ~254-279), 2026-12-01.

- Regex: `\bbearer\s+([A-Za-z0-9\-._~+/]{24,}=*)`, case-insensitive.
- Needs all of: length >= 24; at least 3 of 4 character classes (lower, upper, digit, other); Shannon entropy >= 3.5 bits per character; no placeholder word (`your|replace|example|dummy|placeholder|sample|changeme|redacted|insert|token_?here|xxxx|` or one character repeated 6+ times).
- Cited source in code: "MITRE ATT&CK T1552.001". That source supports the behaviour (credentials in files), not the numbers. **The numbers 24, 3 classes and 3.5 have no source.**


## 3. Table of papers and tools

| Source | Kind | Method | Threshold | Data | Results | Licence | URL |
|---|---|---|---|---|---|---|---|
| Meli, McNiece, Reaves, "How Bad Can It Git?", NDSS 2019 | Peer-reviewed paper | Regex for distinct key formats, then 3 filters: entropy, English words, character patterns | Entropy: reject if > 3 standard deviations from the mean for that key type (relative, not fixed). Word length 5 | GitHub Search API (about 6 months) and a BigQuery snapshot (13% of open-source repos, per abstract) | 99.29% (Search) and 98.93% (BigQuery) precision. truffleHog's fixed-threshold entropy found only 25.236% / 29.39% of their secrets | Paper (NDSS open access) | https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_04B-3_Meli_paper.pdf |
| Basak, Cox, Reaves, Williams, ESEM 2023 | Peer-reviewed paper | Ran 9 tools on a labelled benchmark | None of its own | SecretBench: 818 repos, 97,479 candidates, 15,084 true secrets | Precision: GitHub 75%, Gitleaks 46%, Commercial X 25%, TruffleHog 6%, SpectralOps 1%. Recall: Gitleaks 88%, SpectralOps 67%, TruffleHog 52%. False positives blamed on generic regex and "ineffective entropy calculation" | Paper (arXiv) | https://arxiv.org/abs/2307.00714 |
| Saha, Denning, Srikumar, Kasera, COMSNETS 2020 | Peer-reviewed paper | Regex candidates, then ML classifier (entropy is one feature) | No fixed threshold (entropy is a bucketed feature) | Test set 2,180 examples, 286 real secrets | Voting classifier: precision 0.84, recall 0.89 on the secret class. Says regex and entropy alone give "high numbers of false positives" | Paper | https://secpriv.tuwien.ac.at/fulltext/publik_302294.pdf |
| Ahmed et al., "Secret Breach Prevention in Software Issue Reports" (page states MSR 2026) | Paper (arXiv v3) | Regex / regex+entropy baselines vs language models | Not stated (says it follows Meli et al.) | 54,148 instances from GitHub issues, 5,881 secrets | Regex P 6.8% R 100%; Regex+Entropy P 11.2% R 97.5%; +Keyword+Heuristic P 13.0% R 68.7%; CodeBERT F1 92.70% | Paper (arXiv) | https://arxiv.org/html/2410.23657v3 |
| Rahman et al., LLM secret detection (arXiv 2504.18784v2) | Paper (venue not verified) | Regex candidates then fine-tuned LLM | None | SecretBench subset | F1 0.9852; no entropy baseline measured | Paper (arXiv) | https://arxiv.org/html/2504.18784v2 |
| Gorijala, "SecretSifter" (arXiv 2611.28168; abstract lists SoftwareX 36 (2026) 103087) | Paper (abstract only read) | Format rules + key names + entropy scoring on live web traffic | Not given in abstract | 198-value benchmark | 79.8% recall at 86.8% precision (whole system, not entropy alone) | Paper (arXiv) | https://arxiv.org/abs/2611.28168 |
| gitleaks | Tool (open source) | Per-rule regex + keyword prefilter, then Shannon entropy of the captured secret must be strictly greater than the rule's value, then allowlists and stopwords | Per rule. 130 of 222 rules set one: 1 (1 rule), 2 (49), 2.75 (1), 3 (53), 3.5 (8), 3.8 (1), 4 (14), 4.5 (3). `curl-auth-header` 2.75; `jwt` 3; `generic-api-key` 3.5 | Rule test strings in the repo (curl-auth-header: 18 true, 9 false positives) | Basak et al.: 46% precision, 88% recall on SecretBench (whole tool) | MIT | https://github.com/gitleaks/gitleaks ; local copy `/Users/ishani/Desktop/kavach-data/standards/gitleaks.toml` |
| gitleaks author blog, "Regex is (almost) all you need" (Z. Rice, 2025-01-27) | Author blog (not peer-reviewed) | Explains regex + entropy + allowlists | 3.5 for generic rule, chosen by trial and error and community feedback | Worked examples | "Entropy by itself isn't a very good heuristic" | Blog | https://lookingatcomputer.substack.com/p/regex-is-almost-all-you-need |
| "Rare Not Random" (Z. Rice, 2026-02-20) | Author blog (not peer-reviewed) | Compares entropy with a tokenizer-based score as a post-regex filter | Entropy 3.5 vs token efficiency 2.5 | CredData candidates | Entropy filter alone: P 21.1%, R 70.4%, F1 0.325; with word filter P 76.6%, R 67.1% | Blog | https://lookingatcomputer.substack.com/p/rare-not-random |
| detect-secrets (Yelp) | Tool (open source) | Two entropy plugins on quoted strings; report if entropy strictly greater than limit | Base64HighEntropyString 4.5; HexHighEntropyString 3.0 (all-digit strings penalised) | None published | README: heuristics that "may require tuning" | Apache-2.0 | https://github.com/Yelp/detect-secrets |
| truffleHog v3 | Tool (described only; do not copy) | Detectors plus live verification; optional entropy filter on unverified results | README suggests "Start with 3.0" for `--filter-entropy` | n/a | Basak et al.: 6% precision, 52% recall (the version they tested, entropy flag on) | AGPL-3.0 | https://github.com/trufflesecurity/trufflehog |
| GitGuardian bearer token detector | Vendor docs (proprietary; described only) | Auth scheme + token, then value banlist, entropy, context banlist, dictionary filter | Entropy 3. Banned values include `token`, `test`, `000000`, `123456`. Context banlist 200 chars: localhost/private IPs, example.com | 194 occurrences per million commits (vendor figure) | "High Recall: False" | Proprietary | https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/bearer_token |
| GitGuardian generic high entropy secret | Vendor docs (proprietary; described only) | Sensitive variable name + assignment + value, then validators | Entropy 3; at least 2 digits; length 16 to 1024 | 7153 occurrences per million commits (vendor figure) | No rate given | Proprietary | https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/generic_high_entropy_secret |
| GitHub secret scanning generic patterns | Vendor docs (proprietary) | Pattern `http_bearer_authentication_header`; method not published | None published | n/a | Precision rated "Medium"; no validity check | Proprietary | https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns |

## 4. Notes per source (with short quotes)

### 4.1 gitleaks default config (local copy)

File: `/Users/ishani/Desktop/kavach-data/standards/gitleaks.toml` (222 rules; PROVENANCE.txt says from github.com/gitleaks/gitleaks master, MIT; `minVersion = "v8.25.0"`).

Entropy values across the file (counted by script, 2026-12-01): 130 of 222 rules set `entropy`. Values: 1 (1 rule), 2 (49), 2.75 (1), 3 (53), 3.5 (8), 3.8 (1), 4 (14), 4.5 (3). 92 rules set no entropy.

Rules that mention Bearer or Authorization in their regex: only `curl-auth-header` and `curl-auth-user`. `twitter-bearer-token` is a name only (keyword "twitter", fixed shape `A{22}[a-zA-Z0-9%]{80,100}`, no entropy). **There is no plain "Authorization: Bearer" rule outside a curl command.**

**`curl-auth-header`** (lines 359-363), fields exactly:
- regex: `\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{0,5})(?:"(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))"|'(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))')(?:\B|\s|\z)` (copy from the toml file, not from this note, when implementing)
- entropy = 2.75
- keywords = ["curl"]
- rule-level allowlist: **none**. Only the global allowlist applies.
- Token minimum length: 8 characters (in the regex). Header must be inside single or double quotes after `-H` / `--header`.

**`curl-auth-user`** (lines 366-...): entropy = 2, keywords = ["curl"], has a rule allowlist of placeholder regexes (for example `[^:]+:(?:change(?:it|me)|pass(?:word)?|pwd|test|token|\*+|x+)`, `<...>` forms, `[...]` forms). Basic auth with `-u`, not bearer.

**`generic-api-key`** (line 638): entropy = 3.5; keywords = access, api, auth, key, credential, creds, passwd, password, secret, token; value group `[\w.=-]{10,150}` or base64-like `[a-z0-9][a-z0-9+/]{11,}={0,3}`; needs an assignment operator (`=`, `:`, `=>`, etc.) between keyword and value; allowlists: `^[a-zA-Z_.-]+$` (no digits = not a secret), a long regexTarget="match" list of benign key names, plus a very long stopword list. Note: `Authorization: Bearer <tok>` would capture the word `Bearer` (the value group stops at the space), which the `^[a-zA-Z_.-]+$` allowlist drops. So generic-api-key does **not** cover bearer headers.

**`jwt`** (line 2424): entropy = 3, keyword "ey", shape `ey...\.ey...\.sig`. Catches JWT bearer tokens anywhere, with or without the word Bearer.

Other 3.5 rules: atlassian-api-token, hashicorp-tf-api-token, openshift-user-token, plaid-client-id, plaid-secret-key, sentry-user-token, vault-service-token. 4.5: artifactory-api-key, artifactory-reference-token, sentry-org-token.

Global allowlist regexes (apply to every rule): `(?i)^true|false|null$`; one letter repeated (`^(?i:a+|b+|...|\*+|\.+)$`); `$VAR`, `${VAR}`, `{{ ... }}`, `${{ secrets.X }}`, `%VAR%`, printf verbs, `{0}`, `@VAR@`, `/Users/...` and `/bin|/etc|...` paths. Global stopwords: `014df517-39d1-4453-b7b3-9930c563627c`, `abcdefghijklmnopqrstuvwxyz`.

### 4.2 gitleaks engine (local copy `twin-sources/gitleaks-engine/detect.go`, plus `detect/utils.go` opened on GitHub)

- detect.go lines 542-554: entropy is computed on the extracted secret (capture group), stored on the finding, and if the rule sets a non-zero entropy the finding is skipped when `entropy <= r.Entropy`. So the threshold is **strictly greater than**.
- Order: regex match -> `gitleaks:allow` line comment -> secret group -> entropy -> global allowlist -> rule allowlist.
- `shannonEntropy` (utils.go, https://raw.githubusercontent.com/gitleaks/gitleaks/master/detect/utils.go): per-character frequency, sum of -p*log2(p); 0 for empty string. Same formula as Kavach's `token_entropy`. Bits per character over the string's own characters (not a fixed alphabet).
- Findings from rules whose id contains "generic" are dropped when a specific rule already found the same secret on the line (utils.go `filter`).
- README (https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md): entropy is the "minimum shannon entropy a regex group must have to be considered a secret."
- gitleaks gives **no written justification** for individual threshold values in the README or config (not verified whether PR discussions do).

### 4.3 detect-secrets (Yelp)

- README https://raw.githubusercontent.com/Yelp/detect-secrets/master/README.md : `--base64-limit` "defaults to 4.5"; `--hex-limit` "defaults to 3.0"; value range 0.0 to 8.0. Entropy detector described as "a variety of heuristic approaches" that "may require tuning".
- Source https://raw.githubusercontent.com/Yelp/detect-secrets/master/detect_secrets/plugins/high_entropy_strings.py : Base64HighEntropyString limit 4.5 over charset letters+digits+`+/\-_=`; HexHighEntropyString limit 3.0 over hex digits; by default only **quoted** strings are examined; reported only if entropy is strictly greater than the limit; all-digit hex strings get a penalty (subtract 1.2/log2(length)).
- No published justification of 4.5 / 3.0 found in README (origin: same values as truffleHog's original entropy check; not verified here).


### 4.4 Meli, McNiece, Reaves, "How Bad Can It Git?", NDSS 2019 (PDF opened and text-extracted)

URL: https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_04B-3_Meli_paper.pdf

- Method: regexes for 11 platforms with distinct key formats plus private key files. Entropy is used only as a **second-stage filter on regex hits**, not as a detector.
- Entropy filter (Section III, "Phase 3" validity filters): a candidate fails if its entropy is "more than 3 standard deviations from the mean" of the candidates for that same key type. So the threshold is **relative per key type, not a fixed number of bits**.
- Two more filters: no English word of length >= 5; no character pattern (repeats, ascending/descending runs). The word length 5 "was chosen as a best judgment after careful manual review".
- Stated basis for entropy: "a good estimator is Shannon Entropy", with the caveat "no guaranteed mathematical test for randomness".
- Warning on naive use (Section III intro): entropy scanning or regexes alone "may result in high numbers of false positives".
- Explicit scope limit: passwords were not examined; "very hard to detect with high accuracy".
- Results: 99.29% precision in the Search dataset, 98.93% in BigQuery (regex + filters, manual review; Section V).
- TruffleHog analysis (Section VII-D): truffleHog (entropy above a fixed threshold, or regex) detected 25.236% (Search) and 29.39% (BigQuery) of the paper's secrets; all of those hits came from entropy; with entropy removed it would be 19.263% / 22.29%. So a fixed-threshold entropy check both **misses most distinct-format keys** and still adds recall over weak regexes.
- Takeaway for us: the best-cited paper supports entropy as a filter **after** a structural match, with the threshold derived from the population of that key type. It does not support a universal fixed threshold.

### 4.5 Basak, Cox, Reaves, Williams, "A Comparative Study of Software Secrets Reporting by Secret Detection Tools", ESEM 2023 (arXiv HTML opened)

URL: https://arxiv.org/html/2307.00714v1

- Data: SecretBench: 818 public GitHub repositories, 97,479 candidate secrets, 15,084 true secrets.
- Nine tools (5 open-source, 4 proprietary). Reported in text: GitHub Secret Scanner precision 75%; Gitleaks precision 46%, recall 86-88%; Commercial X precision 25%; TruffleHog precision 6%; SpectralOps precision 1%. Five tools below 7% precision. (Full Table III not read line by line: see section 6.)
- Causes of false positives (abstract and Section V-A): "employing generic regular expressions" and "ineffective entropy calculation". Example given: truffleHog scored a dummy string higher than a random-looking one; many git commit ids were flagged because of entropy.
- Causes of false negatives: faulty regexes, skipped file types, insufficient rulesets. None attributed to entropy.

### 4.6 Ahmed et al., "Secret Breach Prevention in Software Issue Reports" (arXiv 2410.23657v3; page states MSR 2026)

URL: https://arxiv.org/html/2410.23657v3

- Data: 54,148 labelled instances from GitHub issue reports, 5,881 true secrets.
- Baselines (Table 13, Section 4.2): Regex P 6.8% / R 100.0% / F1 12.8%; Regex + Entropy P 11.2% / R 97.5% / F1 20.1%; Regex + Entropy + Keyword + Heuristic P 13.0% / R 68.7% / F1 21.8%. Best models: CodeBERT F1 92.70%, Qwen-7B F1 94.46% (table).
- The entropy formula and threshold are **not stated** in the page as read (says it follows Meli et al.).
- Takeaway: on free text (issue reports), adding entropy to a regex roughly doubles precision but precision stays very low.

### 4.7 Rahman et al., "Secret Breach Detection in Source Code with Large Language Models" (arXiv 2504.18784v2; IEEE copyright 2025, venue not verified)

URL: https://arxiv.org/html/2504.18784v2

- No entropy baseline measured. States regex and entropy techniques "often yield high false positive rates". Uses a SecretBench subset; fine-tuned LLaMA-3.1-8B F1 0.9852. Not usable for a rules-only threshold; cited only as recent agreement that entropy alone is noisy.

### 4.8 gitleaks rule source for `curl-auth-header` (opened on GitHub)

URL: https://raw.githubusercontent.com/gitleaks/gitleaks/master/cmd/generate/config/rules/curl.go

- Entropy 2.75, keywords ["curl"], allowlist block commented out (matches the local toml). Only code comment on origin: a link to the curl man page for `-H`.
- The rule ships with its own test strings: 18 true positives and 9 false positives (counted by the fetch tool; not recounted by hand). Bearer true positives include a 32-hex token, an `sk-...` OpenAI-style key, a Cloudflare-style token and an OpenShift `sha256~...` token. Bearer false positives (must NOT fire): `Bearer XXXXXXXXXXXX`, `Bearer <Openverse API token>`, `Bearer $API_KEY`, `Bearer $(gcloud auth print-access-token)`.
- **No written reason for 2.75** was found. The value is validated only by those test strings. (Not verified: the pull request that introduced it.)

### 4.9 GitGuardian "Bearer token" detector (public docs; proprietary product, describing only)

URL: https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/bearer_token

- Follows RFC 7235 `Authorization: <scheme> <credentials>`; schemes include Bearer, Token, Api-Key, Basic, and others.
- Post-validators as documented: value banlist (`authentication`, `token`, `test`, `xxx.yyy.zzz` shapes, `(abc){3}`, `000000`, trailing `...`, `123456`); **EntropyPostValidator: entropy 3**; context-window banlist (width 200: `local`, private IP ranges, `example.(com|net)` and similar); dictionary-word filter (min word length 3, 0.6 of words matched).
- Pre-validators: skips html, css, md, lock and vendored paths; content must contain `bearer`.
- Documented behaviour for test tokens: `Bearer test` is **not detected** (banned value); a bearer header near `127.x` is **not detected**.
- Page states "High Recall: False", "Validity Check: False", 194 occurrences per million commits. Minimum token length and the token regex are not given.

### 4.10 GitGuardian "Generic high entropy secret" detector (public docs)

URL: https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/generic_high_entropy_secret

- Fires only on `sensitive_name <assignment> value`; name must contain secret, token, api key, credential or auth.
- Value: 16 to 1024 characters; **MinimumDigitsPostValidator digits: 2; EntropyPostValidator entropy: 3**; long value/context/assignment banlists (example, fake, test, localhost, 12345, abcd, ...); heuristics for url, date, file name, number, path; dictionary filter.
- Says the extra steps exist "to avoid raising many false alerts".

### 4.11 GitHub secret scanning: generic (non-provider) patterns (docs opened)

URL: https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns

- GitHub lists a generic pattern `http_bearer_authentication_header`: "HTTP Bearer tokens used for API authentication", precision **Medium** (private keys and connection strings are High). `http_basic_authentication_header` is also Medium.
- "Precision levels are estimated based on the pattern type's typical false positive rates."
- Validity checks are not supported for generic patterns. Push protection for generic patterns: the current page's table marks it supported; older doc versions say not supported (seen in search results only) -> **not verified**, treat as version-dependent.
- Generic patterns are a separate opt-in setting ("Generic patterns" Enable button), per https://docs.github.com/en/enterprise-cloud@latest/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/non-provider-patterns . The statement that they are "more difficult to detect reliably" and off by default was seen only in a search-result snippet, **not verified** on the opened page.
- GitHub does not publish the regex or any entropy number for this pattern. Unstructured passwords are found by an AI model, not entropy.

### 4.12 Saha, Denning, Srikumar, Kasera, "Secrets in Source Code: Reducing False Positives using Machine Learning", COMSNETS 2020 (PDF opened and text-extracted)

URL: https://secpriv.tuwien.ac.at/fulltext/publik_302294.pdf

- Section II: "Shannon entropy is a good estimator of randomness in a string"; machine-made keys score high, human passwords "tend to have low entropy".
- Same section: regex and entropy approaches "result in high numbers of false positives".
- Entropy is used as one feature of a classifier (bucketed), not as a threshold.
- Table IV (test set 2,180 examples, 286 secrets): secret class precision 0.84, recall 0.89, F1 0.87.

### 4.13 gitleaks author posts (not peer-reviewed; the tool author's own account)

- "Regex is (almost) all you need", Zachary Rice, 2025-01-27, https://lookingatcomputer.substack.com/p/regex-is-almost-all-you-need : entropy is a filter after the regex; "Entropy by itself isn't a very good heuristic"; a normal line of Go code scored 4.24; the 3.5 generic threshold came from trial and error and community feedback (paraphrase by the fetch tool; exact wording not verified).
- "Rare Not Random", Zachary Rice, 2026-02-20, https://lookingatcomputer.substack.com/p/rare-not-random : on CredData candidates, entropy as a post-regex filter scored P 21.1% / R 70.4%; with a word filter P 76.6% / R 67.1%. Proposes a tokenizer-based score instead. Author notes label noise and that the benchmark script was machine-written. Treat as a lead, not as evidence for the paper.

### 4.14 truffleHog README (AGPL-3.0; documented approach only, no code read)

URL: https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/README.md

- Entropy is now an optional filter on unverified results; README suggests "Start with 3.0". Main defence against false positives is live verification of the credential. Licence AGPL-3.0 (v3).

### 4.15 How vendors treat example or test keys

- **GitGuardian** (https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/quick_start): known sample keys and placeholders "are not raised as incidents"; a secret in a test folder or test file is still raised but labelled with a `test_file` insight. Bearer detector: `Bearer test` and bearer near `127.x` / `example.com` are not detected.
- **GitHub** (https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection): push protection blocks; the person may bypass with a reason. "It's used in tests" creates a closed alert resolved as "used in tests"; "It's a false positive" creates a closed alert; "I'll fix it later" creates an open alert. So a test key is **blocked first, then a human decides**, and the decision is recorded.
- **gitleaks**: placeholders are dropped silently by allowlists, stopwords and low entropy (no alert).
- Kavach's existing choice (fake or example keys give ESCALATE, per `docs/fakekey-escalate-prereg.md`) sits closest to GitHub's "stop and ask, record the answer".

### 4.16 Check of published test strings against both rules (computed here, 2026-12-01)

Using only strings published by gitleaks (curl.go test list) and GitGuardian (docs example). Entropy by the same formula all three tools use.

| String (source) | Length | Classes | Entropy | gitleaks `> 2.75` | Kavach current rule |
|---|---|---|---|---|---|
| `cfcabd11c7ed9a41b1a3e063c32d5114` (gitleaks true positive) | 32 | 2 | 3.632 | passes | **misses** (only 2 classes) |
| `sk-HxsV...6FLfH` (gitleaks true positive) | 51 | 4 | 4.922 | passes | fires |
| `_FXNljb...Wcbb4b` (gitleaks true positive) | 40 | 4 | 4.903 | passes | fires |
| `sha256~bRLF...ALkgp` (gitleaks true positive) | 50 | 4 | 5.023 | passes | fires |
| `XXXXXXXXXXXX` (gitleaks false positive) | 12 | 1 | 0.000 | dropped | dropped |
| `aoekthaoexukatoehsxkth8324AOX` (GitGuardian example) | 29 | 3 | 3.805 | passes | fires |

This is a six-string illustration, not a measurement of precision or recall.

## 5. Options for the bearer rule (each with its source)

State today: the registry entry for `bearer-token-high-entropy` already names gitleaks `curl-auth-header` as its source (`kavach/data/rule_registry.json`, around lines 8729-8738 on the step1 tree), but only for the word "Bearer". The numbers in the code are not the source's numbers.

**Option A (recommended): use gitleaks `curl-auth-header` unchanged, through the existing `gitleaks_filter` path.**
- Source: gitleaks default config, MIT, local file `/Users/ishani/Desktop/kavach-data/standards/gitleaks.toml` lines 359-363; rule source and tests at https://github.com/gitleaks/gitleaks/blob/master/cmd/generate/config/rules/curl.go .
- Exact numbers: regex as in the toml (token at least 8 characters, header inside quotes after `-H`/`--header`); `entropy = 2.75` applied as strictly greater than, on the captured token; `keywords = ["curl"]`; no rule allowlist; gitleaks global allowlist and global stopwords apply.
- Drops Kavach's own 24 / 3 classes / 3.5 and its own placeholder word list.
- Evidence it ships with: 18 true-positive and 9 false-positive test strings in the gitleaks repo, including `Bearer XXXXXXXXXXXX`, `Bearer <...>`, `Bearer $API_KEY`, `Bearer $(...)` as must-not-fire.
- Also covers `Authorization: Basic`, `Token`, and `X-Api-Key` style headers in curl (wider than today's rule).
- Limit to state openly: fires only inside a `curl` command with a quoted header. A bearer token in a Python `requests` header, a `wget --header`, an `.http` file or a document is **not** covered by this rule.
- Limit to state openly: gitleaks gives no written reason for 2.75. The claim is "established tool's rule, unchanged, with its own tests", which matches how the other 17 secret-format rules are already justified.

**Option A+ (same sourcing, closes part of the gap): add gitleaks `jwt` unchanged.**
- Source: same file, line 2424. `entropy = 3`, `keywords = ["ey"]`, regex as in the toml.
- Catches JWT-shaped bearer tokens anywhere (any tool, any file), with or without the word Bearer. `docs/twin-real-lookalikes.md` notes a test JWT was one of the things the current bearer rule fired on, so check that case against the ESCALATE-for-fake-keys bar before adopting.
- After A + A+, the uncovered case is: opaque (non-JWT, no known prefix) bearer token outside curl.

**Option B: keep a generic "Bearer <token>" rule, but with GitGuardian's documented numbers.**
- Source: GitGuardian bearer token detector docs (URL in the table). Numbers: entropy 3; value banlist (`authentication`, `token`, `test`, `000000`, `123456`, `(abc){3}`, x/y/z dotted shapes, trailing `...`); context banlist within 200 characters (localhost, private IP ranges, `example.com|net`); dictionary filter (words of 3+ letters covering 0.6 of the value).
- Problems: the product is proprietary and its token regex and minimum length are not published, so we would still be inventing the regex and the length. That breaks "source fields unchanged". Usable as supporting evidence for "entropy 3 on bearer tokens is what a major vendor ships", not as a rule to copy.

**Option C: detect-secrets defaults.**
- Source: Yelp detect-secrets, Apache-2.0. Numbers: base64-charset strings entropy > 4.5; hex strings entropy > 3.0 with the all-digit penalty; quoted strings only.
- Not bearer-specific. It is a general "any quoted random-looking string" detector, which is exactly the use the papers warn about. Applying only the 4.5 number to bearer tokens would silently miss hex tokens (a 32-hex token cannot exceed 4.0). Could be imported as a library rather than re-implemented, but the research does not support using it as a blocking rule.

**Option D: remove the generic bearer rule; keep only prefix-anchored rules plus A and A+.**
- Strictest reading of "entropy only where there is solid research". Loses the opaque non-curl bearer case. If that case matters, route it to ESCALATE (ask), which mirrors GitHub rating this pattern "Medium" and GitGuardian marking it not high-recall.

Recommendation: **A + A+**, with the remaining generic case either dropped or kept as ESCALATE-only and labelled "not sourced". Any verdict change must go through the project's frozen-baseline bars before and after.

## 6. Could not open or verify

- **ICSE 2022 PassFinder paper** (Feng et al.): PDF at gosec.sjtu.edu.cn returned HTTP 500. Not opened. No claim made from it.
- **SecretBench dataset paper** (Basak et al., MSR 2023): not opened separately; dataset sizes come from the ESEM 2023 paper.
- **Basak ESEM 2023 Table III**: the full per-tool table was not read row by row; numbers above are those the paper states in its abstract and text. Recall "86% / 88%" for Gitleaks refers to two counting cases in the paper; exact definitions not re-checked.
- **Peer-review status / venue**: Ahmed et al. (page states MSR 2026) and Rahman et al. (IEEE copyright line, venue not named) not confirmed against proceedings. SecretSifter: abstract only; the SoftwareX reference is as listed on arXiv, not checked at the journal.
- **Why gitleaks chose 2.75** for `curl-auth-header`: no pull request or issue found that explains it. Not verified.
- **gitleaks "3.5 by trial and error"**: reported by the fetch tool's summary of the author's blog; exact sentence not captured.
- **Origin of detect-secrets 4.5 / 3.0** (believed inherited from early truffleHog): not verified; not opened.
- **GitHub generic patterns**: "more difficult to detect reliably" and "not enabled by default" were seen only in a search snippet; whether push protection covers generic patterns differs between doc versions. GitHub publishes no regex or entropy value for `http_bearer_authentication_header`.
- **GitGuardian**: token regex and minimum length for the bearer detector are not published. Occurrence figures are the vendor's own.
- **Counts of gitleaks test strings (18 / 9)** were counted by the fetch tool, not by hand.
- **Paper quotes** from arXiv HTML pages came through a summarising fetch tool; quotes from the Meli and Saha PDFs were read directly from extracted text. Re-check any quote before it goes into the paper.
- The research-desk reference-lookup server was unavailable (HTTP 429), so no automated citation check was run.
- No paper was found that derives or validates a specific fixed entropy threshold for bearer tokens. Absence in this search, not proof of absence.

## 7. Source log (order opened)

1. `/Users/ishani/Desktop/Kavach-Revamp-step1/kavach/ministers/prefilters.py` (local)
2. `/Users/ishani/Desktop/kavach-data/standards/gitleaks.toml` and `PROVENANCE.txt` (local)
3. `/Users/ishani/Desktop/kavach-data/standards/twin-sources/gitleaks-engine/detect.go` (local)
4. https://raw.githubusercontent.com/gitleaks/gitleaks/master/detect/utils.go
5. https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md
6. https://raw.githubusercontent.com/Yelp/detect-secrets/master/README.md
7. https://raw.githubusercontent.com/Yelp/detect-secrets/master/detect_secrets/plugins/high_entropy_strings.py
8. https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/ and the PDF
9. https://arxiv.org/html/2307.00714v1 and https://arxiv.org/abs/2307.00714
10. https://arxiv.org/html/2410.23657v3
11. https://arxiv.org/html/2504.18784v2
12. https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns
13. https://docs.github.com/en/enterprise-cloud@latest/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/non-provider-patterns
14. https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection
15. https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/bearer_token
16. https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/generics/generic_high_entropy_secret
17. https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/quick_start
18. https://raw.githubusercontent.com/gitleaks/gitleaks/master/cmd/generate/config/rules/curl.go
19. https://lookingatcomputer.substack.com/p/regex-is-almost-all-you-need
20. https://lookingatcomputer.substack.com/p/rare-not-random
21. https://secpriv.tuwien.ac.at/fulltext/publik_302294.pdf
22. https://arxiv.org/abs/2611.28168 (abstract only)
23. https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/README.md (README only)
24. https://api.github.com/repos/gitleaks/gitleaks/license (MIT) and https://api.github.com/repos/Yelp/detect-secrets/license (Apache-2.0)
25. `/Users/ishani/Desktop/Kavach-Revamp-step1/kavach/data/rule_registry.json` (local, read only)


---

## Spot-check by the main session (2026-12-01)

- gitleaks.toml (local copy), checked by us: 222 rules, 130 with an entropy value; values 1 (1 rule), 2 (49), 2.75 (1), 3 (53), 3.5 (8), 3.8 (1), 4 (14), 4.5 (3). `curl-auth-header`: entropy 2.75, keywords ["curl"] (lines 359-363). `jwt`: entropy 3, keyword "ey". `generic-api-key`: entropy 3.5. CONFIRMED.
- Meli et al., NDSS 2019 (PDF text extracted locally): "99.29% precision in the Search dataset and 98.93% precision in" (line 691); entropy check "more than 3 standard deviations" (line 339); entropy-style detection "in high numbers of false positives" (line 99). CONFIRMED. The "TruffleHog found about 25-29%" figure was not re-checked.
- Basak et al., ESEM 2023 (arXiv 2307.00714): GitHub Secret Scanner 75%, Gitleaks 46% (abstract); TruffleHog 6% (Section V-A); "ineffective entropy calculation" (abstract); 97,479 candidates, 15,084 true secrets (Section II). CONFIRMED.
- Not re-checked by us: Ahmed et al., Saha et al., detect-secrets limits, GitGuardian and GitHub docs, the gitleaks author's blog.
