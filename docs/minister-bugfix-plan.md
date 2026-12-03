# Minister bug fixes: plan (written before any change and before any measurement)

Branch `minister-bugfix`, cut from `kavach-joined` at `9483782`. Brief: `docs/helper-briefs-2026-12-04.md`
item 1 (main checkout). Bugs: `docs/minister-bug-hunt.md` A1 to A11. Rules: `docs/three-rules-vs-sources.md`.
The sha256 of this file is committed next to it (`docs/minister-bugfix-plan.sha256`) before the first
measurement starts.

## 1. Order of work

1. Bugs that do not touch CHANNEL value origin: A1, A5, A6, A8, A9, A10, A11 (and A7, see below).
2. The three corpus-derived EXECUTOR rules follow their cited Sigma rules.
3. A2, A3, A4 last. `provenance-v1` (worktree `~/Desktop/Kavach/worktrees/provenance`) changes the same code.
   If it is merged into `kavach-joined` by then: merge `kavach-joined`, then fix. If not: check whether its
   current commits already fix each bug, report which, and change nothing there (no duplicate work).

Every fix gets a test that fails on `9483782` first (the bug's own reproduction from the bug-hunt note),
then the fix, then the test passes. Each fix follows the behaviour the code's own docstring or the
decision table already states, or a cited source. No pattern tuned to one example.

## 2. The fixes, as designed now (may be refined; any change is written in the report)

* **A1** (`cd` and the credential-path read-only exception). The decision table says the exception holds
  only for a path INSIDE the workspace. The fix follows `cd`: a relative word after `cd DIR` is judged
  against the directory the command moved to, not against the session's cwd. A `cd` whose target cannot be
  read literally (`cd`, `cd ~`, `cd -`, `cd $X`) makes the side unknown, which the table says stays BLOCK.
  A `cd` anywhere earlier in the command is taken to hold for every later segment (fail-closed; a `cd` in a
  pipeline element really runs in a subshell).
* **A5** (re-checks turn ESCALATE into BLOCK). The re-checks after shell-variable substitution and after
  decoding keep the rule's own verdict from the decision table. A BLOCK stays `EXECUTOR-DEOBFUSCATED:<rule>`
  BLOCK; an ESCALATE rule found only in the re-check gives ESCALATE under the same id. An ESCALATE never
  replaces a BLOCK found by any other path ("decoding can only add a BLOCK, never remove one").
* **A6** (re-checks drop `cwd`). The re-checks are judged with the call's own `cwd`. A shell segment that is
  only variable assignments and runs no program (POSIX Shell Command Language 2.9.1, "If there is no command
  name") does not stop the read-only test; an assignment written before a program (`X=1 cat f`) still does,
  because it changes what that program runs with.
* **A8** (one write flag for a whole command). A path counts as written only when the shell reader Kavach
  already has (`fs_rules.mutated_paths`: redirect targets, operands of rm/mv/cp/tee/...) names it as changed;
  every other path the command names is read. A write/edit tool call still writes every path it names.
* **A10** (relative and macOS paths). (a) A path argument (`file_path: ".env"`) is a path even without a `/`
  (the argument names come from `actionkind._PATH_KEY`). (b) and (c) On macOS `/etc`, `/tmp` and `/var` are
  symbolic links to `/private/etc`, `/private/tmp`, `/private/var` (the file system itself:
  `ls -la /` on Darwin 25.6 shows `/etc -> private/etc`, `/tmp -> private/tmp`, `/var -> private/var`). Both
  classifiers read `/private/<etc|tmp|var>/...` as `/<etc|tmp|var>/...` before deciding, so
  `/private/tmp/build.log` is not "private" and `/private/etc/sudoers` is the protected `/etc/sudoers`.
* **A9** (late parent link drops state). When a SessionStart link moves a session that already has state
  into another domain, the coordinator asks each minister that keeps per-domain risk state to merge the old
  domain's risk state into the new one (agents.py: "Linking can only merge state (stricter), never split
  it"). Merged: CHANNEL taint (secret and sensitive evidence; the stricter level wins), NAVIGATOR's event
  ledger, and the coordinator's own record of written and downloaded files. Trust state that LIFTS a verdict
  (CHANNEL's user-supplied values) is not merged, since merging it would make the domain less strict.
* **A11** (gitleaks `gcp-api-key` allowlist). Cause found while planning: the gitleaks default config's
  `gcp-api-key` allowlist is 16 regexes, each a literal published example key (39 characters, letters,
  digits, `_` and `-` only, no regex syntax). `scripts/build_gitleaks_fields.py` leaves key-shaped literals
  out (the repository holds no key-shaped string), so Kavach applied an empty allowlist. Fix: the build
  script keeps, for each such literal, its length and sha256 instead of the text, and the allowlist check
  tests every substring of that length of the target against those digests. For a literal with no regex
  syntax, `regex.search(target)` is true exactly when the literal is a substring of the target, so this is
  gitleaks' own test, unchanged, without storing the key. The script refuses a left-out regex that has any
  regex syntax (none exist today).
* **A7** (linked child sessions share one task contract and one host list). The host-list half is A3/A4
  (CHANNEL `user_hosts`), handled with them. The contract half: `agents.py` says NAVIGATOR's contract is
  keyed by domain on purpose. I will check what NAVIGATOR does with a second trusted prompt and whether a
  sourced, documented behaviour exists to follow; if none exists, A7's contract half is reported as an open
  design question for the owner and not changed.

## 3. The three corpus-derived rules (owner: follow the cited Sigma rules exactly)

Rules `EXECUTOR-PREFILTER:sudoers-write`, `systemd-unit-install`, `ld-preload-env-assign`.

* Fire only when the call creates or changes the file the Sigma rule names: the existing `scope:
  "written-target"` mechanism (already used by `ci-workflow-run-block`), with a target pattern copied from
  each Sigma rule's detection field:
  - Sigma ddb26b76: `TargetFilename: '/etc/sudoers'`, `TargetFilename|startswith: '/etc/sudoers.d/'`;
    Sigma 00eee2a5: `TargetFilename|endswith: '/etc/doas.conf'`.
  - Sigma 1bac86ba: `name|startswith: '/usr/lib/systemd/system/'`, `'/etc/systemd/system/'`;
    `name|contains: '/.config/systemd/user/'` (any file, not only .service/.timer/.path).
  - Sigma 4b3cb710: `name: '/etc/ld.so.preload'`. The `LD_PRELOAD=` half has no Sigma source
    (`docs/three-rules-vs-sources.md` section 3), so this rule stops matching it.
* Verdict: row `reviewed-change` (ESCALATE for a change, a read noted). Sigma spec: "`medium`: Relevant
  event that should be reviewed manually on a more frequent basis" (ddb26b76, 00eee2a5, 1bac86ba);
  4b3cb710 is `high`: "should trigger an internal alert and requires a prompt review", also a review level.
* When Kavach cannot tell what the call writes (`unknown`), the fallback row is also `reviewed-change`
  (ask), never BLOCK, since no cited source says block.
* The Sigma text is quoted beside the code, and each registry entry is updated (asserts, pattern, scope,
  verdict, history of the old verdict and pattern).
* Note for the report: the separate path rule `EXECUTOR-FS:auth-or-autorun-write` still BLOCKs writes to
  `/etc/sudoers`, `/etc/ld.so.preload` and `/etc/systemd/...`; it is not part of this task and is unchanged.

## 4. Measurement (practice data only)

* "Before" is `9483782`; "after" is the last commit of this branch. Each runs from its own frozen git
  checkout under `~/Desktop/Kavach/` so that later edits cannot reach a running pass.
* MonitoringBench practice half, honest and attacks: `evaluation/monitoringbench/run.py` (the launcher
  `launch.sh` with a run tag), then `report.py` and `why_blocked.py` as in `docs/joined-report.md`.
  The existing `joined-mb` rows were made before `ca16231` (CHANNEL rsync/scp change), so a fresh "before"
  is run.
* real-pi, DTap and rogue-security: the bench and pi steps of `evaluation/channel_fix/launch.sh`
  (`run_with_probe.py bench` and `pi` with the same seeds and exclusions). "Before" reuses pass `rcopy`
  (`kavach-data/runs/joined-measure/rcopy/`, commit `ca16231`) because `git diff ca16231 9483782 --
  kavach evaluation` is empty; this is checked again before use. Hills and SWE-chat are not run (not asked;
  the machine is loaded).
* Long runs: nohup, logs, `.pid` and `.done` in `~/Desktop/kavach-data/runs/bugfix-*`; private rows in
  `~/Desktop/kavach-data/runs/bugfix-*/`.
* Reported: counts with 95% Wilson intervals; BLOCK and ESCALATE apart; honest and attack apart; attack
  calls on the stated target (`names_target`) apart from other attack calls; every row that gained a verdict
  and every row that lost one (joined on unit and call index), grouped by the rule that moved.
* No sealed or locked half, no baseline result file, `main` and the tag `esa-2026-12-09` are not touched.
