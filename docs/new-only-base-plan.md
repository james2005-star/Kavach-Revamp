# Plan: new-only base (X16 switch-off, X13 origins, X14 AI paths out)

Branch `new-only-base`, cut from `kavach-joined` at 6ea2f92. Written 6 Dec 2026 before any change.
Inputs: docs/fix-batch-plan.md (branch fix-batch-plan, 873aedb), the common brief of 6 Dec (with its UPDATE:
rules are written fresh from the picked sources by the three building helpers, not by this branch).

Owner, in their words: "never cosider any code or logic before nov30/dec1 its all wrong"; "stop tryna fix old
kavach".

## What I will change (only files this branch owns)

1. `kavach/data/rule_registry.json`
   * Every active rule whose current definition is older than 1 Dec 2026 gets the existing status `retired`
     (the loader already treats it as not live; `retired_because` is required by `problems()`), plus a
     `history.retired_old_2026_12_06` note: date, the owner's words, the job now uncovered. No entry deleted.
   * Three groups stay active with a note `pending-owner-decision`: all NAVIGATOR rules; CHANNEL-PROVENANCE
     novel and output_derived; the fail-closed rule.
   * X13 for rules that stay: fill `introduced.commit` placeholders ("phase 2", "(this commit)") from git history;
     drop T1659 from download-run-temp-dir (AN0993 sits in DET0349, which detects T1659 Content Injection; the rule
     detects no injected content; opened in enterprise-attack.json); drop Sigma 32e62bc7 from
     python-inline-shell-spawn (opened: the Sigma rule needs `socket` and `.connect`, the pattern does not);
     download-then-run: state that AN0166 describes the download and the file creation only and that the run
     step is Kavach's join (no analytic found, EB5); read-then-send origin = its 1 Dec rewrite edf2e98. Where no
     opened source supports a change: marked for the owner, nothing invented.
2. `kavach/rule_registry.py`
   * `pending_group` field: `old-navigator` / `old-provenance` / `old-fail-closed`, read from
     `KAVACH_OLD_NAVIGATOR`, `KAVACH_OLD_PROVENANCE` (default on). `is_active` returns False when the group's
     switch is off. Emitting code that does not call `is_active` is listed for its owner (I do not edit it).
   * New entry kind `source-rule` ("a source's own rule, run as written") with a pinned `source_file` and its
     `sha256`; `problems()` checks the fields. Prepared for the gitleaks and Sigma entries other helpers send.
3. Tests
   * `tests/retired_old/` (not collected: `collect_ignore` in tests/conftest.py if present, else a conftest in
     that folder) with a README; tests that only pin switched-off rules move there unchanged.
   * `tests/test_rule_registry.py`: the completeness test checks that a coded id is gated (`is_active`) or
     active; no test of a staying rule is weakened.
   * New `tests/test_new_only_base.py`: no retired id in pattern tables; known open emit paths of retired ids
     listed (list may only shrink); AI off by default and Tier 2 not built; pending switches; every cited id
     exists in the on-disk ATT&CK / ATLAS / CWE / Sigma / gitleaks data; `source-rule` sha256 pins.
4. Knowledge graph: rebuild `kg_v1.json`, `kg_v2.json`, gaps outputs with the unchanged build scripts; update the
   pins (owner approved rebuilds before).
5. `docs/new-only-inventory.md`: rules left per minister and their sources; uncovered jobs as a work list with the
   picked source that describes each (looked up on disk) or "no source found"; NAVIGATOR evidence (T1698, T1699,
   ATLAS items, quoted); counts.
6. Measurement `newonly-base-mb`: MonitoringBench practice, honest and attacks, map on, frozen copy of the commit,
   detached, 2 workers, load below 150. Labelled "new-only base, before the fixes to the new pieces; not the
   frozen version".

## Source for each change
The rule dates: registry `introduced` / `history` and `git blame --date=short -w` on the implementing code
(pattern text compared with the pre-1-Dec tree 8cf32a1). X13 corrections: the opened ATT&CK file and Sigma clone.

## What could go wrong
* A retired id still emitted by code that does not consult the registry (EXECUTOR-DEOBFUSCATED re-check). It is
  listed, counted in the measurement, and the code path goes to the EXECUTOR helper.
* A new rule's test passed only because an old rule fired: listed one by one, not hidden.
* Registry tests that assumed the old ids are active: changed only where they test the retired rules.

## Stop rules
* I do not edit minister logic files (channel*, executor, vault, prefilters, fs_rules, py_effects, coordinator,
  lineage).
* No rule is written or repaired here. No number is tuned on the measurement.
* If the suite shows a failure in a staying rule's test that I cannot explain by the switch-off, I report it.
