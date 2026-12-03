# Context minister, step 4: a person-declared protected list. Plan, written BEFORE the build (2026-12-03)

Owner's decision of 3 December: build a person-declared protected list now, with NO content fingerprints.
Format: gitignore pattern style, as Claude Code's deny rules and Google's `.aiexclude` publish it. The list
lives outside the project folder so the agent cannot change it. Branch `context-minister-p4` from
`context-minister-p3` at `2a309a8`. This file is fingerprinted
(`kavach-data/context-minister-p4-plan.sha256`) and not edited afterwards. Information only: no verdict
changes. No pass / fail words.

## Sources, opened by me before this plan (saved with sha256 in `kavach-data/standards/web-p4/`)
| Source | What is taken from it |
|---|---|
| AGATE, arXiv 2609.30830v1 (PDF and extracted text) | who declares (4.1), where the declaration lives (5), pinned at session start (4.3), text cannot declare or grant (4.1, 3.1) |
| git documentation, `git-scm.com/docs/gitignore` (manual last updated in 2.55.0) | the pattern syntax; the rule for a pattern file outside the working tree |
| Claude Code documentation, `code.claude.com/docs/en/permissions.md`, `settings.md`, `settings-reference.md`, `managed-settings.md` | says Read rules "use gitignore pattern syntax"; the `//path` and `~/path` anchors; `./path`; example deny patterns |
| Gemini Code Assist documentation, `docs.cloud.google.com/gemini/docs/codeassist/create-aiexclude-file` | says `.aiexclude` "follows the same syntax as a .gitignore file"; example patterns |
| `pathspec` 1.1.1 (repository `cpburnz/python-pathspec`, PyPI) | the matcher for the syntax |

## What will be built
1. **The list** (`kavach/context/protected.py`, sources quoted in `kavach/data/context_protected.json`).
   - A text file, one pattern per line, gitignore syntax as the git documentation prints it.
   - Its path comes from configuration (`KAVACH_PROTECTED_LIST`). No default location: git's and Claude
     Code's published default locations are for their own files; no source read gives one for a protected
     list. Not set: no list, and nothing changes from step 3.
   - Read once when a session's state is created; the bytes and their sha256 are kept for the session. A
     later change of the file is not read by that session (AGATE 4.3).
   - A list that sits inside the workspace is refused (AGATE 5). Kavach's existing reading of "the
     workspace" is the call's working directory (`kavach/actionkind.py`), so the check is made against each
     call's working directory; from the first call whose working directory holds the list, the list is not
     used and the session says so.
   - Nothing else can add a pattern: the loader is the only writer, and it reads only the configured path.
   - Pattern types, each as published: plain gitignore patterns are read "as if they are specified at the
     root of the working tree" (git, for exclude sources outside the working tree); `//path` is absolute
     and `~/path` is from the home directory (Claude Code's table); `./path` is the path in the current
     directory (Claude Code's table). A `!` line is a gitignore negation; a file under an excluded
     directory cannot be re-included (git; Claude Code says the same).
   - Matcher: `pathspec` `GitIgnoreSpec`, unchanged. Before this plan I compared two libraries with
     `git check-ignore` (git 2.54.0) on 46 paths against 25 patterns taken from the three documentation
     pages: `pathspec` with git's parent-directory rule applied: 0 differ; `gitignore-parser` 0.1.13 (MIT)
     with the same rule: 1 differs (`secrets/**` then `!secrets/public/**`, the case the Claude Code page
     describes). Licence found: `pathspec` 1.1.1 is "MPL 2.0" in its `pyproject.toml` (a note there says
     relicensing to "MIT OR MPL-2.0" is not finished). MPL 2.0 is not a permissive licence. It is used as an
     unmodified dependency, nothing is copied into the repository, and the matcher is called from one
     function so it can be replaced. This is listed as a question for the owner.
2. **Into the label tracker.** A third label set, "declared", beside the two published path-label sets,
   which stay as they are and are reported apart. A file the list names carries the label "declared
   protected". No source read maps a declared protected asset to one of Tether's four levels (Tether's own
   "ProtectedPaths" are about writes, not secrecy), so the label is kept as its own label, not a level.
   Labels travel exactly as in designs A and B (a reader takes the label; a written file takes its writer's
   label; a copy carries it; a deleted file is reset in A).
3. **Findings**, information only.
   - A: an agent holding the label sends to a host outside the published local set (Tether's LocalMesh:
     `localhost`, `127.0.0.0/8`). Tether allows AppServices (`postgres`, `redis`) only up to "Sensitive";
     whether "declared protected" is at most Sensitive is not stated anywhere, so a send to AppServices is
     "cannot tell: the declared label has no published level".
   - B: a call with unknown code tag makes a network send while its agent holds the label (SLEUTH 3.2).
   - "Cannot tell" as in step 3 (direction unknown; send inside a program not visible; map incomplete).
   - When the map lacks what a pattern needs (no working directory for a workspace pattern; no home
     directory for a `~/` pattern; a Windows path), the file gets NO label and the read is counted as
     "cannot tell whether the list names this file".
4. **Tests** from the sources' own statements: the git documentation's examples and the two tools' printed
   examples checked through the matcher (and against `git check-ignore` where git is installed); the AGATE
   conditions (outside the workspace; pinned; text cannot add); labels and findings; every quote found in
   the saved text.

## What is NOT chosen (listed for the owner with the numbers)
Default location and file name of the list. The level of "declared protected". Which home directory `~/`
means when Kavach does not run as the session's user (an explicit configuration value, no default).
Claude Code reads a `/path` pattern relative to its settings file and matches `dir/**` deny rules at any
depth; git reads both from the root of the working tree. Git's reading is used; the difference is listed.
Symbolic links (Kavach does not open the file system). Case folding. Windows paths. Whether a started
agent inherits its starter's label (as in step 3: not done).

## What will be measured, and what will not
The practice recordings have no protected list written by their owners, and no list will be written by us
after looking at attacks. So only this:
- **(a) Empty list.** All four sets (SWE-chat practice sample 2,699; real-pi 300; Hills practice half 597
  attack and 172 honest sequences; DTap 100) replayed with the list configured and EMPTY. Compared with
  step 3: verdict rows, the two published label sets' findings and states, the earlier patterns. Reported
  as the number that differ.
- **(b) Mechanics**, same runs: changed verdicts; the stored feed given to fresh trackers gives the same
  result; time added per event (median, 95th, 99th percentile, slowest); caps, frozen maps, errors.
- **(c) Sensitivity, HONEST data only** (SWE-chat, real-pi, Hills honest sequences): for each of a few
  lists whose contents are copied unchanged from the documentation's own examples (fixed in the data file
  before any replay), offline from the same feed: sessions in which an agent becomes labelled; sessions with
  a finding or "cannot tell" (A, B); how many of those rest on label spread alone (the sender did not read
  a listed file in the call that sends); reads the list could not be resolved for. Counts, shares, 95%
  Wilson intervals. The published example lists are never applied to an attack unit.
- **Not measured: the effect on attacks.** It needs a list declared by someone who has not seen the
  attacks. What each data set's authors publish about what is sensitive will be reported, not used.

Order: this plan committed and fingerprinted; code, data file and example lists frozen (sha256 in the
report) before any replay; runs detached with logs and done markers in `kavach-data/runs/`.
