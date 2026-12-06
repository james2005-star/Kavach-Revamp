# Anonymous copy: dry run on `secret-file` head (6 December 2026)

Made by `tools/paper_prep/anon_copy.py` with a private names list (five names from the team's notes; the
list is not in the repository). Nothing was uploaded. The copy itself is not in the repository.
This is a dry run on a commit that is not frozen; run it again on the frozen commit.

- Commit: `21f4776c9d1da50c893e43756afa3aef5d60cf7f`
- Files kept: 745
- Files changed: 55
- Replacements: 89
- Final scan of the finished copy: 0 hits

## Replacements by kind

| Kind | Count |
|---|---|
| home-path | 77 |
| institution | 2 |
| link | 1 |
| name | 2 |
| own-repository | 1 |
| project-id | 1 |
| token | 5 |

## Left out

| Folder or file | Files | Why |
|---|---|---|
| `.github/` | 5 | repository plumbing (workflows, agent settings) |
| `.vscode/` | 1 | editor settings |
| `HANDOFF.md` | 1 | the team's internal working notes |
| `deliverables/` | 35 | college report, poster and slides: they name the university and the team |
| `docs/paper/` | 5 | the paper's drafts and notes |
| `docs/report/` | 2 | college report text |
| `evaluation/live/results/` | 388 | recordings and screenshots of the team's own live sessions |
| `paper/` | 6 | the paper itself (reviewers get it separately) |
| `render.yaml` | 1 | hosting set-up for the public page |
| `review/` | 48 | the team's internal review notes |
| `supabase/` | 8 | the public website's database set-up; not part of the measured system |
| `web/` | 6 | the public download page; it links to the team's site |
| files that are not text | 1 | cannot be scanned as text |
| files with an identifying name or links | 0 | see the JSON report |

## Left in place, for a person to check

These are e-mail addresses and home folders of nobody the script knows. In this code they are
almost always made-up values in tests and rule data, and replacing them would break the code,
so they stay. Look through them once (the JSON report has file and line). If one belongs to
the team, add the name to the names file and run again, or run with `--strict` to replace all.

| Kind | Count |
|---|---|
| email | 152 |
| home-path | 96 |

2 file(s) with a recorded fingerprint were changed; the copy's `ANONYMIZED.md` lists their new fingerprints.

Every replacement (file, line, kind) is in `anon-report.json`. Values are never written.

## Do Kavach's own tests behave the same in the copy?

Checked in a cloud container on 6 December 2026, with the packed package list kept
(`--keep-binary kavach/data/malicious_packages_index.tsv.gz`, see below).

| | Passed | Failed | Collection errors |
|---|---|---|---|
| Original (`secret-file` head) | 2364 | 155 | 2 |
| Anonymous copy | 2342 | 163 | 3 |

The 155 failures and 2 errors of the original happen in this container without any anonymising, so
they are about the container, not the copy. They were not looked into here; check them on the team's Mac.

The copy differs from the original in 12 tests, and each one is explained by a folder that was left out
or by the missing git history, not by a replaced string:

- 1 file cannot be collected: it loads a script from `review/` (left out).
- 7 tests of the public web page fail: `web/` is left out.
- 1 test of the demo page fails: it reads a file from `web/`.
- 1 test of the hook settings fails: it reads a file from a left-out settings folder.
- 2 tests of the evaluation manifest fail: the manifest lists files that are left out.
- 2 tests fail in the original and are no longer failures in the copy: they compare against the git
  history, which the copy does not have (they do not fail there; they are skipped).

Before sending the copy, either keep those folders after cleaning them by hand (`--keep`), or tell
reviewers in the artifact note which tests need the left-out parts.

## One file the owner must decide on

`kavach/data/malicious_packages_index.tsv.gz` is a packed list of package names that Kavach's
supply-chain check reads. Some package names in it happen to contain a short part of a team member's
name (54 places), so by default the script leaves the whole file out. The hits look like ordinary
package names, not people. If the owner agrees after a look, keep the file with
`--keep-binary kavach/data/malicious_packages_index.tsv.gz`; the final scan then skips it and the report
says so. With that option the run gives the same counts as above and a final scan of 0 hits.
