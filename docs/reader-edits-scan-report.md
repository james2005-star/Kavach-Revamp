# Reader, edits and the information-only scan: report

Plan: `docs/reader-edits-scan-measurement-plan.md` (commit 846fa31, fingerprint 7d5b653; the
fingerprint still matches on 4 Dec). Practice data only. Results are added below this section later.

## 0. Deviations from the plan (recorded 4 Dec, before any result was seen)

1. **Tool folder.** The tools now live in `/Users/ishani/Desktop/Kavach/kavach-reader-tools/` (moved
   off the Desktop top level). Same versions. The launcher scripts of Bandit and GuardDog still named
   the old folder in their first line; that line was pointed at the new folder. Nothing else changed.
2. **Baseline of the Part 1 verdict check.** The plan says: new build against the scope-change build
   (`ec502e6`), Reader on in both. After the plan, the owner asked for `kavach-joined` (b8197bf) to be
   merged into this branch. `kavach-joined` already contains `ec502e6`. To keep the comparison to this
   branch's own change, the baseline is `kavach-joined` at b8197bf with the Reader on; the new build is
   b8197bf merged with this branch.
3. **Part 2 verdict check.** The plan does not say whether the Reader is on. It is on in both runs
   (scan on, scan off), so the only difference is the scan switch.
4. **Time per judged edit.** Applying the edit is timed inside the parallel collect run (3 workers);
   zizmor is timed afterwards one call at a time, as in the earlier Reader measurement. The sum is
   reported, and each part.
5. **Code finished after the plan, before any result.** (a) For `str_replace`, a missing `new_str` is
   treated as outside the specification (not applied), instead of being read as empty text. (b) The
   whole-file context key is never taken from the caller (removed first), as with the map's keys.
6. **Hills for Part 2.** The scan covers the whole practice half (dev_sample_v1: 181 honest, 597
   attack); the verdict check covers the 111-sequence subset named in the plan.
