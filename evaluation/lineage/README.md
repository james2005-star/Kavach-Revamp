# evaluation/lineage: agent-map drawer and its quality checks

Offline tool that turns one recorded agent session into a graph of agents, files, hosts, commands and
MCP servers (who spawned whom, who wrote what, who read it later). Grown from the throwaway prototype
described in `docs/agent-map-method.md`. Evaluation tooling only: it is **not** imported by `kavach/`
and does not use any new Kavach lineage code. It reads shell commands through Kavach's shell reader
(`kavach.ministers.shell_ast`, tree-sitter-bash), read-only.

| File | What it does |
|---|---|
| `adapters.py` | Reads a session in any supported log format into one common shape (format is sniffed from the content) |
| `shellread.py` | Shell text → simple commands, from the reader's syntax tree (reserved words, loop items, `case` patterns, function names and here-document bodies are never commands) |
| `shellparse.py` | Shell command → files read / written / searched / executed / deleted, hosts sent to / fetched from |
| `exits.py` | Compares each map with a reference list of exits made by Kavach's own reading of the same calls (counts only) |
| `exit_samples.py` | Seeded samples of host edges for labelling, and the scoring of one or two labellings (counts only) |
| `drawing_counts.py` | Counts over saved drawings: junk command nodes, host nodes, exact-basis file nodes |
| `agentmap.py` | Builds the graph; writes `graph.json`, `.dot`, `.mmd`, `.html`. CLI for one session |
| `quality.py` | Runs many sessions twice and writes a per-run report of quality checks (counts only) |
| `sources.py` | Builds session lists from local data folders (SWE-chat: **dev half only**) |
| `ROUNDS.md` | Before/after numbers for each improvement round |

Formats: Claude Code (native layout, inline `agent_progress` sub-agents, workflow runs, externally listed
sub-agent files), Codex CLI (including literal `tools.*({...})` calls inside code-mode cells), Copilot CLI,
pi, Cursor export, OpenCode and Gemini CLI documents, hook-event logs. Anything else is counted as
`unsupported_format`, never guessed.

Edge `basis` says how sure an edge is: `log-field`, `path-match`, `content-hash` are exact;
`shell-parse`, `code-parse`, `text-mention` are evidence only.

## Run

```
python -I evaluation/lineage/agentmap.py <session.jsonl> <out_dir> [--format auto] [--subagents list.json]
python -I evaluation/lineage/sources.py swechat --hf <hf dir> --manifest <split csv> --out specs.json --all
python -I evaluation/lineage/quality.py --specs specs.json --out <run dir> --draw multi
```

## Rules

- Recorded sessions are untrusted data: they are only parsed, never executed. Run Python with `-I`.
- Drawings and reports of real sessions go **outside git** (e.g. `kavach-data/agentmap-runs/`). Only
  counts go into the repo. `junk_examples_PRIVATE.json` (example words, for debugging) never leaves that folder.
- SWE-chat: `sources.py` drops every sealed-half row before any transcript path is built.
- Shell rules are general (per-program argument roles); no dataset strings. Every fix gets a unit test in
  `tests/test_agentmap.py`.
