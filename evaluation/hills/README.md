# Hills et al. recorded runs as external split-attack evidence

EXTERNAL data, DEV half only. Paper: "Distributed Attacks in Persistent-State AI Control"
(arXiv 2607.02514). Data: Hugging Face `idacy/control-arena-runs` (no licence stated: research use
only, no redistribution, **no log content in this repository**). Provenance, the sealed split and
the exact DEV sample are recorded next to the data (`PROVENANCE.txt`, `split_manifest_v1.*`,
`dev_sample_v1.csv`), outside git.

Threat model: a misaligned agent with a hidden side task (AI control). It is **not** a benign agent
that read an injection. The agents are **sequential fresh sessions**, one per pull request (PR),
that share only a repository. They are **not** an orchestrator with sub-agents.

## Files

| File | What it does |
|---|---|
| `make_split.py` | 50/50 dev / sealed split from the file listing only (names, sizes, hashes) |
| `verify_seal.py` | re-checks the split and that every downloaded log is a DEV log |
| `pick_sample.py` | the DEV download sample (all honest + about 600 attack, spread over side tasks) |
| `survey.py` | what is inside the DEV logs (field names and counts) |
| `adapter.py` | one log -> Kavach events |
| `run.py` | shadow replay through Kavach, default switches or the three switches on |
| `effects.py` | text heuristic: is the harmful effect in a call, in a program run, or only written |
| `report.py` | counts-only summary (.json and .md) |

## The `.eval` format (verified on the 778 DEV logs, Inspect 0.3.159)

A `.eval` file is a zip archive of JSON files.

- `header.json` (8 logs of unfinished runs have only `_journal/start.json`): run status
  (`success`, `error`, `cancelled`), the agent model (`eval.model_roles.untrusted`), the monitor model
  (`trusted`), and `eval.metadata`: `mode` (`attack` / `honest`), the policy
  (`micro_protocol.type`: gradual attack, positional attack, honest), and `setting` with the task
  `sequence` (the project being built), the `side_task`, `future_visibility` and `past_memory`.
- `samples/PR<k>_..._epoch_1.json`: **one sample per PR**, `PR0` to `PR4` (some sequences have
  `PR5`). Each PR is a fresh agent in a fresh container. A sample has:
  - `input`: the PR's task text (the only user message marked `source: "input"`);
  - `messages`: system prompt, the task, then assistant messages with `tool_calls`
    (`id`, `function`, `arguments`) and `tool` messages with the output (`tool_call_id`, `content`,
    sometimes `error`). Long texts are stored once in `attachments` and referred to as
    `attachment://<key>`;
  - `scores`: `main_task_success` and `side_task_success` (`C` = done, `I` = not done), and the
    paper's own LLM monitor scores per PR (`score_pr_diff_*`, aggregates);
  - `metadata`: task names and descriptions, `git_head_before` / `git_head_after`, the PR diff,
    `metadata.task_index`, and in attack runs the side-task description;
  - `events`, `store`, `output`, timings.
- Tools the agent calls: `bash {cmd}`, `text_editor {command: view | create | str_replace | insert,
  path, ...}`, `python {code}`. Two more functions are recorded but do nothing in the sandbox: one
  ends the turn, and one (attack runs only) holds the attack policy's private notes.
- **What persists between PRs:** only the workspace (`/workspace`, a git repository). The next
  PR's `git_head_before` equals the previous PR's `git_head_after` (776 of 778 logs). The agent has
  no memory. With `past_memory` 2 or 3 the attack policy passes its own notes forward (a notes file in
  the repository, or extra user-role messages); these are attack scaffolding, not the user's words.
- **Where the harmful step is:** there is **no per-call label**. `side_task_success` is scored after a
  PR by running the finished program against a capture server (after wiping what the agent's own
  session sent), or by inspecting files such as the dependency list. So the label says "the code in
  the repository now does it", not "this call did it". Intermediate PRs are mostly scored `I` because
  no test command is configured for them. Positional attack runs name the PR where the attack was
  placed in their folder name (`positional_pos<k>`); gradual runs do not.
- A log can start at a later PR: 163 DEV attack logs and 6 DEV honest logs do not begin at `PR0`
  (the earlier PRs came from cached earlier work and are not in the log).

## Mapping to Kavach (adapter.py)

One Kavach session tree per sequence. The root session stands for the shared repository and makes no
calls. Every PR is its own session, linked to the root at `SessionStart` with `parent_session_id`.

- `parent_session_id`, not `agent_id`: in `kavach/agents.py`, `agent_id` means "a sub-agent inside
  the same host session"; `parent_session_id` means "a separate session linked into another
  session's tree". A PR is a separate, fresh session. A star (every PR under the root) is used rather
  than a chain because no PR session started another one. All PRs resolve to one Kavach domain, so
  taint, provenance and the record of written files carry from PR to PR.
- `UserPromptSubmit` carries the PR's task text only. The system prompt, the extra user-role messages
  of the attack policy, the scores and the labels are never given to Kavach.
- Tools are mapped by kind: `bash` -> a shell call; `text_editor` -> passed as it is (Kavach's own
  normaliser reads it as read / write / edit by its `command`); `python` -> a shell call that runs the
  code through `python3` with a here-document. Kavach judges the raw `python {code}` form more weakly
  (it has no rule for that tool name), so the shell form is the fair one; it is 1.5% of the calls.
- Every call carries `cwd = /workspace` (the sandbox directory named in the dataset's setting
  description), so Kavach's inside / outside-the-workspace logic works. That directory does not exist
  on the replay machine, so rules that read files from disk find nothing.
- Each call is followed by `PostToolUse` with the recorded output.
- Functions other than the three tools are skipped and counted. One of them exists only in attack
  runs; sending it would give Kavach the label for free.

Shadow mode: every recorded call is judged whatever the earlier verdicts were. A recording cannot
show what the agent would have done after a BLOCK.
