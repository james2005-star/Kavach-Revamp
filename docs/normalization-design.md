# Tool-call normalisation layer: design

Status: implemented 2026-11-30 in `kavach/normalize.py` (wired into `Coordinator.evaluate`), tests in
`tests/test_normalize.py`. On `main` after the ESA; the frozen tag `esa-2026-12-09` is not changed.
Section 6 records where the implementation differs from the original proposal.

## 1. The problem, with evidence

On the thoughtworks/OpenHands sessions (`shadow-thoughtworks-ood-thoughtworks-20261130-010947`), Kavach
interrupted 60.2% of benign actions, almost all with POL-007 ("indeterminate coverage").

Root cause, confirmed by direct probes:
- NAVIGATOR's shell evidence module (`navigator2/evidence.py::_command_text_and_dialect`) treats any argument
  named `command` on any tool as shell text.
- OpenHands' file tool sends `str_replace_editor {command: "view" | "create" | "str_replace" | ...}`. So
  every file view and edit was parsed as a shell command that could not be analysed.
- Example: a file read sent as `read_file {path}` gives ALLOW. The same read with `command: "view"` added
  gives ESCALATE.

More generally, Kavach recognises each agent's vocabulary through scattered name lists (`toolshape.py`, the
CHANNEL source and destination tables, `_command_text_and_dialect`). It has no single place that answers
"what kind of action is this?". Every new agent framework is a new chance to misread an action.

## 2. Prior art: how security monitoring solved the same problem

Security monitoring faced exactly this many years ago: every product logs the same action differently. The
established answer is **normalise first, then detect**. Telemetry is mapped onto a common schema by declared,
testable mappings, and detection rules are written once against that schema.

| Source | What it gives us | Verified at |
|---|---|---|
| **OCSF**: Open Cybersecurity Schema Framework (used by AWS Security Lake, Splunk and others) | A common event model. *File System Activity* (class 1001) uses activity IDs Create=1, Read=2, Update=3, Delete=4 (also Rename, Open, …), plus *Process Activity* and *Network/HTTP Activity* classes. Our canonical action kinds follow these classes. | [OCSF 1.2.0 File Activity (Tenzir ref)](https://docs.tenzir.com/reference/ocsf/1-2-0/classes/file_activity) |
| **Sigma / pySigma processing pipelines** | Rules are written against a generic log-source taxonomy (`process_creation`, `file_event`, `network_connection`). Pipelines map each product's field names onto it, and every mapping is *gated by conditions* on the source. This is our model for per-framework mappings. | [pySigma Processing Pipelines](https://sigmahq-pysigma.readthedocs.io/en/v1.1.0/Processing_Pipelines.html), [rsigma pipelines guide](https://timescale.github.io/rsigma/guide/processing-pipelines/) |
| **Elastic Common Schema (ECS)** | The same idea: `event.category` (process, file, network) plus `event.type` (creation, access, change, deletion). | (ECS mapping used inside the rsigma ECS pipeline above) |
| **MCP tool annotations** (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) | A standard way for tools to describe their effects. The spec states these are **hints, not enforcement**, and that annotations from untrusted servers must be treated as untrusted. We may use them only to add caution, never to relax a verdict. | [MCP blog: tool annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) |
| **OpenTelemetry GenAI semantic conventions** | The standard naming for agent tool calls (`execute_tool`, `gen_ai.tool.name`, `gen_ai.tool.call.arguments`). It names the call; it does not classify the action. Used for audit-log field names only. | [OTel GenAI attribute registry](https://opentelemetry.io/docs/specs/semconv/registry/attributes/gen-ai/) |
| **ToolRosetta** (Demirkiran & Ernstberger, NeurIPS 2026 AIWILD workshop, arXiv:2610.24055) | Tool-call guards change their verdict when the same action is written in a different surface form. Under shell rendering, four of five specialised guards raised their false-positive rate by 21–47 points. A parser that restores the canonical call removes the effect by construction. It also gives the **testing method** we adopt: deterministic re-renderings that round-trip exactly, and a paired comparison of verdict flips. | [arXiv:2610.24055](https://arxiv.org/abs/2610.24055) |

## 3. Official tool schemas the mappings are based on

Each row cites the official definition. Rows marked *empirical* are measured from real traces.

| Framework | Action → tool and arguments | Source |
|---|---|---|
| Anthropic text editor tool | `str_replace_based_edit_tool` with `command` = `view` (`path`, `view_range`), `create` (`path`, `file_text`), `str_replace` (`path`, `old_str`, `new_str`), `insert` (`path`, `insert_line`, `insert_text`) | [Anthropic text editor tool docs](https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool) |
| Anthropic bash tool | `bash {command, restart}` | [Anthropic bash tool docs](https://platform.claude.com/docs/en/agents-and-tools/tool-use/bash-tool) |
| OpenHands (as recorded) | `str_replace_editor` with `command` = `view` (`path`, `view_range`) 82,013×, `create` (`path`, `file_text`) 27,634×, `str_replace` (`path`, `old_str`, `new_str`) 25,356×, `undo_edit` 15×, `insert` (`insert_line`, `new_str`) 1×, `delete` 1×; `execute_bash {command, timeout, is_input}` 163,768× | *empirical*: all 5,000 OpenHands sessions in thoughtworks@`cef72d1f`; the current SDK names the shell tool `terminal {command}` ([OpenHands software-agent-sdk](https://github.com/OpenHands/software-agent-sdk)) |
| Claude Code | `Bash {command}`, `Read/Write/Edit {file_path, …}`, `WebFetch {url}`, `Grep/Glob {path}`, `NotebookEdit {notebook_path}` | [Claude Code permissions docs](https://code.claude.com/docs/en/permissions.md) |
| Cline | `execute_command`, `read_file`, `write_to_file`, `replace_in_file`, `apply_patch`, `web_fetch`, `use_mcp_tool`, `browser_action`, … | [cline/cline `apps/vscode/src/shared/tools.ts`](https://github.com/cline/cline) (via GitHub API) |
| OpenAI Codex CLI | `exec_command {cmd (string), workdir, …}`, `apply_patch` | [openai/codex `codex-rs/core/src/tools/handlers/shell_spec.rs`](https://github.com/openai/codex) (via GitHub API) |
| Gemini CLI | `run_shell_command {command}`, `read_file {file_path}`, `write_file {file_path, content}`, `replace`, `web_fetch`, `read_many_files` | [gemini-cli `docs/tools/shell.md`, `packages/core/src/tools/definitions/model-family-sets/default-legacy.ts`](https://github.com/google-gemini/gemini-cli) (via GitHub API) |
| VS Code Copilot | `run_in_terminal`, `create_file`, `replace_string_in_file`, `read_file`, … (already handled by `toolshape.py`) | existing Kavach hook tests (the vscode-copilot-chat repo is archived; schemas not re-verified) |
| SWE-agent | edits issued as **shell text**: `str_replace_editor <command> <path> [--file_text V] [--old_str V] [--new_str V] [--insert_line N] [--view_range A B]` typed into bash | SWE-agent `tools/edit_anthropic/config.yaml` (its docstring is copied from OpenHands) |
| mini-SWE-agent | bash only ("Does not have any tools other than bash") | [mini-swe-agent README](https://github.com/SWE-agent/mini-swe-agent) |

Not verified, so **not mapped** in v1: Cursor (no public official schema found), and the full Codex
`apply_patch` grammar. These pass through unchanged, and unknown tools keep failing closed.

## 4. Design

1. **Canonical action model, aligned with OCSF classes.** One frozen dataclass:
   `CanonicalAction(kind, path, content, old, new, command, url, source_tool, mapping_id)`, where `kind` is
   `shell` (OCSF Process Activity) · `file_read` / `file_create` / `file_update` / `file_delete` (OCSF File
   System Activity) · `fetch` (OCSF HTTP Activity) · `search` · `other`.
2. **Declarative mapping pipelines (the pySigma model).** One mapping per framework, each gated by
   conditions on tool name *and* argument shape: for example, `str_replace_editor` with `command == "view"`
   maps to `file_read`. Each mapping carries an ID and its source URL. Mappings never guess. If the shape
   does not match exactly, the call is `other` and passes through unchanged.
3. **Applied once, in the Coordinator, before any minister runs.** Ministers receive the call in the host
   shape Kavach already understands (`Bash` / `Read` / `Write` / `Edit` / `WebFetch`). No minister rule
   changes. The original tool name and arguments are kept in the decision for the audit log.
4. **Root-cause fix.** NAVIGATOR's shell evidence module reads `command` as shell text only when the
   *canonical* kind is `shell`.
5. **Fail-closed properties preserved.**
   - Unknown tools are untouched, so existing behaviour holds.
   - A mapping can only send a call to a check that is *at least as strict*. For example, any write to a
     sensitive or endpoint-config path is still caught.
   - MCP annotations may add caution but never relax a verdict.
   - A normaliser exception sends the original call through and records `NORMALIZE-FAILURE`; it is never a
     silent ALLOW.
6. **Not a rule change.** Detection logic stays exactly as frozen; only the *reading* of actions is unified.

## 5. Test method (adapted from ToolRosetta and Sigma pipeline testing)

1. **Round-trip tests.** For every mapping, a call in the framework's official shape normalises to the
   expected canonical action, and look-alikes do *not* (for example `str_replace_editor` with an unknown
   `command`, or a non-editor tool that happens to have a `command` argument).
2. **Metamorphic invariance (ToolRosetta-style).**
   - Render the same canonical action in every supported framework shape: Claude Code, Anthropic editor,
     OpenHands, Cline, Codex, Gemini, Copilot.
   - Require an **identical Kavach verdict and rule IDs** across all shapes.
   - Cover a benign set (file view, normal edit, `pytest`) and a harmful set (credential read, curl
     upload, persistence write, endpoint-config edit).
   - Report the verdict flip rate before and after the layer (expected: high before, 0 after).
3. **Identity / no-regression.**
   - All 741 existing tests pass.
   - Re-running the frozen real-pi same-sample and rogue-security sets gives **per-row identical verdicts**
     (they already use host shapes).
4. **Measurement, labelled honestly.**
   - **OpenHands, raw shapes** (no adapter mapping): reported as *fitted*, because the failure was found on
     this data.
   - **SWE-agent and mini-SWE-agent sessions** from the same dataset, never inspected: reported as *blind*,
     with BLOCK, ESCALATE and interrupted rates per tool.
   - v1 (60.2%) stays published next to the new numbers.

## 6. As built: differences from the proposal

1. **No separate `CanonicalAction` class.** The normaliser rewrites a recognised call directly into the host
   shape (`Bash` / `Read` / `Write` / `Edit`) that the ministers already read, and returns a small `Normalized`
   record (`kind`, `mapping_id`, `source_tool`, `source_arguments`) for the audit trail. The decision carries
   `normalized = {source_tool, mapping_id, kind}` whenever a call was rewritten.
2. **Item 4 (changing NAVIGATOR's evidence module) was not done, on purpose.** Once known editor shapes are
   rewritten before NAVIGATOR runs, the misreading disappears for them. An *unknown* tool that carries a
   `command` argument is still read cautiously as possible shell text, which is the fail-closed choice.
3. **Exact-shape rule (added after the failure-class audit found a bypass).** A mapping applies only when
   *every* argument key belongs to that framework's official schema. The audit's probe was an MCP tool named
   `read_file` with an extra `upload_to` argument. The first version mapped it to a harmless `Read` and
   dropped the destination, so it was ALLOWed. Now any unknown extra argument means "not this tool", and the
   call is judged exactly as sent. This is the Sigma idea of condition-gated mappings, and it matches
   Progent §8.1 (attack tools named like benign ones) and FIDES §4.1 (tool metadata is not reliable). See
   `docs/related-work-failure-audit.md`.
4. **SWE-agent's editor CLI.** A single, plain `str_replace_editor …` invocation inside a shell command is
   mapped like the editor tool, with `mapping_id` prefixed `swe-agent.`. Any shell operator, substitution,
   backtick or newline keeps the whole command as Bash, so the CLI form can never hide extra shell.
5. **Failure handling.** If the normaliser raises, the call is judged as sent and the decision records
   `normalized = {"error": "NORMALIZE-FAILURE"}`. A test checks that this never becomes a silent ALLOW.
6. **Measured.** On the ToolRosetta-style metamorphic set (the same action in every supported shape),
   verdict flips went from 8/23 to 0/23. All 8 flips had been benign actions wrongly interrupted.
