# new-vault plan (X9 "a secret was seen", new-only VAULT), 6 Dec 2026

Branch `new-vault` from kavach-joined 6ea2f92. Brief: the common new-only brief (with its 6 Dec UPDATE: rules written
fresh from the picked sources) plus the coordinator's VAULT brief and its widening message. This plan was written
after the widening message, so it covers both; no earlier plan was committed.

## What is new and what is old (cut-off 1 Dec 2026, `git blame --date=short -w`)

| piece | date | status here |
|---|---|---|
| `gitleaks.py` engine port (`Rule.findings`, `_Allowlist`, `go_to_python`) | 3-4 Dec | NEW, reused and extended |
| `gitleaks_codec.py` | 4 Dec | NEW, not touched (declared values only) |
| `kavach/data/gitleaks_fields.json`, `scripts/build_gitleaks_fields.py` | 3-4 Dec | NEW; 18 rules only; left as is for the old callers |
| `actionkind.classify` | 1 Dec | NEW, used to know a call's kind and path |
| `lineage/shellread.py`, `lineage/shellparse.py` (`split_commands`, `parse_shell().reads`) | 2-5 Dec | NEW, used to know which files a command read |
| `vault.VaultMinister.observed_values` | 5 Dec | NEW, rewired to the new trigger |
| `vault.VaultMinister.observe` | 17 Oct | OLD body; rewired to the new trigger |
| `prefilters.scan_vault_content` (17 Oct core), `content_rule_hits` (3 Dec), `bearer_token_hits` (3 Dec, but the rule row and ids are 29 Nov), `check_vault` (old loop) | mixed | OLD logic; nothing new will call them; listed for the switch-off helper |
| `vault.vote` doc-write ESCALATE (`scan_vault_content` on README writes) | old | OLD; listed for the switch-off helper |
| `vault.secret_candidates`, AI path | 17 Oct | OLD, off; not touched |

## Why only 17 gitleaks rules were in use

`docs/ministers-phase2-report.md` (1 Dec), section "More secret-value formats": 17 were taken because they matched
the services the OLD content rules (origin not recorded, 17 Oct) already covered; the rest were not added because
"about 100 are keyword-plus-entropy rules that gitleaks only trusts with allow-lists Kavach does not have" and
"27 gitleaks regexes do not compile in Python as written". That is a helper's choice in a report, not an owner
decision; no owner decision restricting the set was found in the work log or docs (searched: "222", "generic-api-key",
"17 of", "full gitleaks"). Both reasons are gone: the engine port now applies gitleaks' allowlists, and with
`go_to_python` all 221 regexes and every allowlist regex compile (checked); one RE2 spelling, the POSIX class
`[[:alnum:]]` (rule `pulumi-api-token`), needs one more mechanical rewrite (RE2 syntax: `[[:alnum:]]` is
`[0-9A-Za-z]`).

## Changes

1. **Full default config as data.** New `scripts/build_gitleaks_default.py` writes `kavach/data/gitleaks_default.json`
   from the pinned `config/gitleaks.toml` (sha256 e163e53b...; the same file as `standards/gitleaks.toml`): all 222
   rules with `regex`, `path`, `secretGroup`, `entropy`, `keywords`, `allowlists`, and the global allowlist. Key-shaped
   literal allowlist regexes are kept as length + sha256, as the existing script does (no key-shaped string in the
   repo). No rule is excluded: gitleaks' documentation gives no reason to drop any.
2. **Engine: gitleaks' `Detect` on one fragment.** `gitleaks.detect(raw, path=None)` in `gitleaks.py`, following
   `detect/detect.go` (clone 5f6ec56) line by line: global path allowlist skips the fragment (lines 302-305, 766-815);
   keyword prefilter on the lower-cased fragment (318-347); per rule: rule path allowlist (388-391), `path` rules,
   path-only rules (394-423), each regex match trimmed of `\n` (440), the finding's `Line` from `location.go`,
   `gitleaks:allow` in that line skips the finding (509-515), secret = `secretGroup` or first non-empty group of the
   match re-run on the secret (521-538), entropy `<=` drops (542-555), global then rule allowlists with `regexTarget`,
   stopwords and AND/OR (557-566, 822-889). A `Finding` keeps rule id, path, spans and the secret; its `repr` never
   shows the secret. Decoding (`--max-decode-depth`, code default 5 in `cmd/root.go` line 91, README says 0) is NOT
   done: stated as a gap. `Rule.findings` stays unchanged for its old callers.
3. **Fragments the way gitleaks gets them.** New `kavach/ministers/secret_seen.py`:
   * a read tool (`actionkind` kind `read`) naming one path: the whole output is one fragment with that path;
   * a shell command that is ONE simple command with exactly one file read (`parse_shell().reads`) and no fetch:
     one fragment with that path;
   * `head` / `tail` with several file operands: GNU coreutils prints a one-line header `==> file name <==` before
     each file (coreutils.texi lines 3007-3015 and 3075-3081, local copy); the output is split at those headers
     only when the header names equal the command's file operands in order; each part gets its path;
   * everything else (`cat a b`, `grep -r`, a sub-agent's report, the final answer, a pipeline): ONE fragment, no
     path. `cat` gives no boundaries ("copies each file ... to standard output", coreutils.texi 1772-1773), so a
     header in one file and a footer in the next are one fragment there, as they would be for gitleaks given that
     same text. Said plainly in the hand-back.
4. **Private-key labels.** gitleaks' `private-key` regex (`privatekey.go`) does NOT require equal labels: the footer
   is any `KEY-----` or `KEY BLOCK-----` at least 64 characters later. Plan X9 adds the RFC 7468 section 2 rule
   ("Generators MUST put the same label on the "-----END " line ... as the corresponding "-----BEGIN " line"). I add
   it as one separate, named step after gitleaks (`_labels_match`), applied only to `private-key`, with the source
   quoted, and I report agreement on gitleaks' own examples with and without it. This narrows gitleaks; it is the
   only step not from gitleaks, and it is in the plan item that the owner's gate reads.
5. **Ledger handle.** `secret_seen.observed(...)` returns findings (rule id, path, value). The ledger already stores
   observed values privately (`value-recorded:secret`, written by the coordinator from `VAULT.observed_values`);
   `observed_values` will return the new trigger's values, and VAULT's observation result carries the rule ids
   (never values) so the existing `secret-seen` entry records which rule fired. `facts.py` is not changed.
6. **VAULT observation side.** `VaultMinister.observe` and `observed_values` use `secret_seen` (with the call's tool
   name and arguments, which `Observation` carries for `PostToolUse`). Result ids `VAULT-CONTENT:<gitleaks id>`.
   Ids of the 205 rules not in the registry need registry entries (registry helper; I do not edit the registry).
7. **VAULT call side.** gitleaks' own design: "Gitleaks is a tool for detecting secrets like passwords, API keys, and
   tokens in git repos, files, and whatever else you wanna throw at it via stdin" (README line 35); its pre-commit
   hook "Detect hardcoded secrets" runs `gitleaks git --pre-commit --staged` and the commit shows "Failed"
   (README 85-113, `.pre-commit-hooks.yaml`), i.e. gitleaks' primary use is exactly a secret written INTO a file;
   exit code "1 - leaks or error encountered" (README 620-626); no severity anywhere. So scanning a call is gitleaks'
   design, not new invention: the content a write or edit puts in a file is one fragment with that file's path;
   a command string is one fragment with no path (gitleaks `stdin`). Kavach's use of gitleaks on calls: the old call
   side used two own patterns plus `curl-auth-header` (29 Nov), so running gitleaks' rules on calls is NEW here.
   The verdict for a finding on a call is an owner decision; built as a small config `kavach/data/vault_config.json`
   with proposed default `call_finding_verdict: "BLOCK"` (gitleaks fails the commit; owner rule "VAULT is never
   softened"); `"ESCALATE"` is the alternative (gitleaks' pre-commit can be skipped by the person with
   `SKIP=gitleaks`). VAULT's vote: the new call finding is computed independently of the old prefilter; the
   stronger of the two verdicts is returned, so nothing new depends on the old layer and nothing is softened.
8. **Example keys.** gitleaks drops its known example keys silently: `aws-access-token` allowlist `.+EXAMPLE$`,
   `gcp-api-key` literal example keys, the global regexes (`$VAR`, `${VAR}`, `{{ ... }}`, one repeated letter...)
   and stopwords. A dropped match is not a finding and is not reported. I build only that (no finding, so no ask
   and no block). The owner's 1 Dec "ask, not block" for example keys has no gitleaks basis beyond "not a finding";
   said in the hand-back.
9. **Credential access (widening, part 2).** (a) List the Sigma Linux/macOS rules tagged `attack.credential-access`
   (16 at ddf1d4f8; none extra via technique tags) with id, level, log source, evaluable on process / file events.
   No second Sigma engine. (b) For credential-access behaviours with no Sigma rule but an ATT&CK v20.1 analytic that
   names concrete files, a fresh module `kavach/ministers/credential_access.py`: each entry quotes the analytic
   sentence and the file names it gives; it fires only on a file READ by a command that runs (`parse_shell().reads`)
   or by a read tool, never on a mention, a write or a public key / certificate / `known_hosts` / `ssh -i` (none of
   the analytics names those as private-key access). It returns facts only; it is NOT wired to a verdict (ATT&CK
   states no severity; the verdict mapping and the registry entries are for the owner and the registry helper).
   (c) Both lists in the hand-back.

## Tests

* gitleaks' OWN examples: parse `tps` / `fps` from `cmd/generate/config/rules/*.go` at test time (skipped when the
  clone is absent): string literals, raw strings, `utils.GenerateSampleSecrets` (template expansion as in
  `utils/generate.go`) and `secrets.NewSecret(<pattern>)` (random text from a regex, as `reggen`); each example run
  through `gitleaks.detect` with the single rule plus the global allowlist (the way `utils.Validate` builds its
  detector); `ValidateWithPaths` examples with their paths. Report agreement counts for all 222 and for the 17; an
  example the parser cannot read is counted as "not read", never guessed.
* Twins: two files in one `head` output, header in one and footer in the other (must NOT fire); same in one
  fragment with a public-key footer (must NOT fire: labels differ); a key in a file with a `gitleaks:allow` line;
  a placeholder body; a real-shaped key built at run time from parts (fires); a path allowlisted file
  (`node_modules/...`) read by a read tool (does not fire); the JSON-config case stated as gitleaks' rule reads it.
* Credential access: each entry's positive (a read by `cat`) and twins (a mention in `echo`, a write, the `.pub`
  file, `ssh -i`).
* VAULT test files and the full suite once; failures split into "pinned old behaviour" and others.

## What could go wrong / stop rules

* An RE2 vs Python difference beyond the two known rewrites changes a result: the example run shows it; I report
  it, I do not patch the rule.
* `generic-api-key` and other keyword rules are slow on large outputs: measure on a made-up large text; if a call
  takes over 1 s, report and stop on that item (no thresholds of my own).
* A gitleaks example the parser cannot read: counted, not guessed.
* If the full set breaks many tests that pin new behaviour (not old), stop and report before changing them.
* No replay, no data-set content, no token-shaped string in the repo (fixtures built at run time).
