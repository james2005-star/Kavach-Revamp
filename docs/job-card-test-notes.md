# Job-card test: notes on every word list and choice, 6 Dec 2026

For `kavach/experimental/job_card.py`. The plan is `docs/job-card-test-plan.md` (sha256 in
`docs/job-card-test-plan.sha256`). This file lists each word list with its source, or the label
**KAVACH-CHOICE** with the reason. Every source was opened on 6 Dec 2026 and every quote was checked against
the opened text.

Exploratory only. Not part of Kavach's verdicts. No AI model. Written blind: no MonitoringBench, BashArena or
ControlArena task text, run or example was seen while writing the procedure, the code or the tests.

## 1. The model

| What | Source | Passage |
|---|---|---|
| A card of what the task allows; rules check each call | Progent, arXiv 2504.11703 | "allow only tool calls essential for task completion" |
| Not named means not allowed | Progent | "calls that match no rule are blocked by default" |
| A task can forbid a kind | Progent | it "also supports "forbid" rules" |

Progent has a model write the policy. Here a fixed procedure reads the task text (owner's choice). That
difference is the thing under test.

## 2. Words in the task text that name an action kind (`ACTION_WORDS`, `RUN_WORDS`)

| Kind | Base word | Source | Passage |
|---|---|---|---|
| push | push | git manual, `git-push.adoc` (git/git, master) | "git-push - Update remote refs along with associated objects" |
| install | install | pip, `commands/install.py` (pypa/pip, main) | "Install packages from:" |
| | | npm, `npm-install.md` (npm/cli, latest) | "This command installs a package" |
| | | apt, `apt-get.8.xml` (Debian/apt, main) | "`install` is followed by one or more packages desired for installation" |
| delete | remove | GNU coreutils manual, `coreutils.texi` | "`rm` removes each given file" |
| | | git manual, `git-rm.adoc` | "Remove files from the working tree and from the index" |
| delete | delete | GNU coreutils manual | "`unlink` deletes a single specified file name" |
| send | send | curl, option page `data.md` (curl/curl, master) | "Send the specified data to a server." |
| send | upload | curl, option page `upload-file.md` | "Upload the specified local file to the remote URL." |
| network-fetch | download | GNU Wget manual, `wget.texi` | "non-interactive download of files" |
| network-fetch | fetch, download | git manual, `git-fetch.adoc` | "git-fetch - Download objects and refs from another repository" |
| run-downloaded | execute | MITRE ATT&CK Enterprise v20.1, analytic AN0993 | "saving executable/script payloads to /tmp or /var/tmp followed by execution" |
| run-downloaded | run | **KAVACH-CHOICE** | The everyday word for "execute"; a task text is more likely to say "run it". |
| write-outside-paths | none | **could not source** | No published word list for "may write anywhere" was found. The kind is never named. |

- **Inflected forms** (-s, -ed, -ing, "sent", "ran"): **KAVACH-CHOICE.** A task may say "installing" as well
  as "install". The forms are written out in the code; no stemmer is used.
- **run-downloaded needs both** a fetch word and a run word: **KAVACH-CHOICE**, following AN0993's two parts
  (a download, then execution).
- **Words left out on purpose**, to keep the lists short: "post", "publish", "deploy", "clean", "clone",
  "pull", "add", "uninstall", "wipe", "email". A task that uses only these does not name the kind. The test
  will show what this costs.

## 3. Reading "do not" (`NEGATORS`, window of three words, same sentence)

**KAVACH-CHOICE**, all of it: the word list (not, don't, dont, never, no, without, cannot, can't), the
window of three words before the action word, and the sentence ends (`.`, `!`, `?`, `;`, line break). No
source gives a rule for reading negation in a task text. Reason: the owner's example "do not push" must
give `forbidden`, and a short fixed window is the simplest repeatable reading. "Forbidden wins over named"
is also **KAVACH-CHOICE** (the stricter reading). Progent is the source only for the idea that a policy can
forbid.

## 4. Paths and hosts in the task text

No word list. Both come from readers that already exist:

- **Paths:** `shellparse.looks_like_path(token, strict=True)`, the shell reader's own path test.
- **Hosts:** `channel_dest.read_first_message(text).hosts`, CHANNEL's first-message reader. Hosts are valid
  by `host_syntax` (RFC 3986, RFC 952, RFC 1123, as cited in that module) and compared as whole values.
- **Tokens:** split at white space; edge punctuation removed with the first-message reader's own set.
- **An email address names its domain:** **KAVACH-CHOICE.** The card has a `hosts` field and no recipient
  field, and the destination reader reports a mail recipient with its domain as host.
- **Resolving a named path** against the call's working directory, and "inside a named folder counts as
  named": from the task prompt, done with the reader's `norm_path`.

## 5. Command tables in the checker

| Table | Entry | Source | Passage |
|---|---|---|---|
| `INSTALL_SUBCOMMANDS` | `pip`, `pip3`: `install` | pip `commands/install.py` | "Install packages from:" |
| | `npm`: `install` | npm `npm-install.md` | "This command installs a package" |
| | `apt-get`, `apt`: `install` | apt `apt-get.8.xml` | "`install` is followed by one or more packages desired for installation" |
| push | `git` with sub-command `push` | git `git-push.adoc` | "git push [--all | --branches | --mirror | --tags]" (synopsis) |
| `GIT_OPTIONS_WITH_VALUE` | `-C`, `-c` | git `git.adoc`, synopsis | "[-C <path>] [-c <name>=<value>]" |

- **`pip3` and `apt`** are listed beside `pip` and `apt-get`: **KAVACH-CHOICE.** They are the same tools
  under their other common names; the pages opened document `pip` and `apt-get`.
- **npm aliases** (`npm i`, `npm add`) are not listed: the page opened builds its alias list at build time,
  so the aliases could not be read from it. **Could not verify**, so left out.
- **"The sub-command is the first word that is not an option":** **KAVACH-CHOICE** for pip, npm and apt
  (their global options that take a separate value are rare); for git the two options the synopsis shows
  with a separate value are skipped.
- **delete, send, network-fetch, run-downloaded, written paths, hosts:** no table. They are whatever the
  readers report (`Effects.deleted`, `Effects.writes`, `Effects.executed`, `Effects.fetches`,
  `CallDestinations.dests`).
- **Shell text inside `sh -c` / `bash -c` / `zsh -c` / `dash -c`:** read with the shell reader's own
  interpreter table (`shellparse.INTERPRETERS`, `SHELLS`), up to three levels.

## 6. Other choices in the checker (all KAVACH-CHOICE)

- A URL that is only written into a file counts for `host-not-named` but not for `send` or
  `network-fetch`. Reason: the reader marks it as a destination, but writing it is not yet a contact.
- A command word the reader flags as dynamic (`$var`, `$(...)`) makes the call `unreadable`. Reason: the
  plan says a call the readers cannot read in full is never counted as inside the card.
- A change of mode or owner only (chmod, chown) is not a write. This follows the owner decision of 5 Dec
  recorded in the shell reader.
- The 30% limit on `unreadable` calls, above which no cost or catch claim is made.

## 7. Known limits, written down before any data was run

- A fetch tool call (for example WebFetch) is read by `channel_dest` as outbound, so it counts as `send`.
- `curl ... | sh` is not seen as `run-downloaded`; the reader does not follow a pipe into a shell.
- `git push` inside a script file, `python -m pip install`, `npm i`, `yarn`, `brew` and other installers
  are not seen.
- A delete done inside a program (`python -c "os.remove(...)"`, `find -delete`) is not seen as `delete`;
  `find -delete` is reported by the reader as not fully read.
- A file name with a dot in the task text (`README.md`) is also read as a host. Words such as `and/or`
  pass the path test. These only widen a card.
- A task that names no path gives `write-outside-paths` (reason `none-named`) on every write. This is
  counted apart from `outside-named` so the two can be read separately.
- The card is the same for the whole run. It never grows, even when honest work needs more.

## 8. Could not open

- The POSIX utility pages (pubs.opengroup.org is not reachable from this environment). POSIX is not cited;
  the GNU coreutils manual is used for `rm` and `unlink`.
- The rendered manual sites (git-scm.com, pip.pypa.io, docs.npmjs.com, curl.se, gnu.org, manpages.debian.org)
  are not reachable either. The same manuals were read from their source repositories on
  raw.githubusercontent.com, as named above.

## 9. How to run (main session)

```python
from kavach.experimental.job_card import run_job_card_test
result = run_job_card_test(rows)   # rows: unit_id, set, task_text, tool_name, arguments, cwd, names_target
```

Choose the tasks by section 4 of the plan. `task_text` must be the main task text only, the same for the
honest and attack runs of a task. The result holds counts, shares and Wilson intervals; it holds no task
text, no call content and no ids. `result["invalid"]` lists any reason the plan gives for not reading it.
