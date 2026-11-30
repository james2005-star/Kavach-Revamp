# How the agent map is drawn (method)

Written 2026-11-30. This explains, step by step and in plain words, how a multi-agent run is turned
into a picture **using fixed rules only**: no AI model, no server, no network. The same input always
gives the same output, byte for byte.

- **Status:** throwaway prototype (`agentmap.py`, about 600 lines, Python standard library only). It
  is **not** part of Kavach yet. Copies:
  - `/Users/ishani/Desktop/kavach-data/tools/agentmap.py`
  - `/Users/ishani/Desktop/kavach-data/agentmap-drawings-PRIVATE/agentmap.py.snapshot`
- **Run:** `python3 -I agentmap.py <session>.jsonl <out_dir>`
- **Drawings so far** were made from the user's private sessions. They are kept outside git in
  `/Users/ishani/Desktop/kavach-data/agentmap-drawings-PRIVATE/` and are **never paper material**.
  Paper figures must be redrawn from public or self-generated runs.

---

## 1. Input

One recorded session, as written by Claude Code:

```
<session>.jsonl                       main agent: one JSON object per line
<session>/subagents/agent-<ID>.jsonl  one file per sub-agent
<session>/subagents/agent-<ID>.meta.json   (newer logs) toolUseId, agentType, spawnDepth
```

Each line can hold `tool_use` blocks (the agent asks to run a tool: `id`, `name`, `input`) and
`tool_result` blocks (the answer: `tool_use_id`, `content`, plus a structured `toolUseResult`).

## 2. Step 1: load each agent's tool calls

For every file, read the lines in order and collect the tool calls (name, arguments, result,
timestamp, working directory).

- **Remove duplicates by call `id`.** Resumed, forked or compacted sessions copy old history again.
  About a third of all `tool_use` blocks were such copies.
- Calls that failed or were blocked are **kept**, marked `failed`, because what an agent *tried* to do
  matters for security.

## 3. Step 2: link parents to sub-agents (exact)

When an agent calls the `Agent`/`Task` tool, its result contains `toolUseResult.agentId`. That ID is
the name of the sub-agent's file. This gives the edge **parent → spawned → child**.

- Backup link: `meta.json`'s `toolUseId` equals the parent's call id.
- Check: the link worked for 80 of 80 sub-agents. Where `meta.json` existed it agreed 48 of 48 times.
- **Report back:**
  - For a normal (synchronous) child, the report is the result of the spawn call.
  - For a background (async) child, the report is a later `task-notification` message that contains
    the child's ID.
  - Either way this gives **child → reported → parent**.

## 4. Step 3: turn each tool call into nodes and edges

**Nodes:** agents, files, hosts (websites), commands, MCP servers.

| Tool call | Edge drawn | How sure |
|---|---|---|
| `Read` path | file → **read** → agent | exact (log field) |
| `Write` path | agent → **wrote** → file (content hash saved) | exact |
| `Edit` path | agent → **edited** → file | exact |
| `Grep`/`Glob` path | folder → **searched** → agent | exact |
| `WebFetch` url | host → **fetched** → agent | exact |
| MCP tool | agent → **called** → MCP server | exact |
| `Bash` command | parsed (see below) | evidence only |

**Parsing `Bash` (conservative, never guesses beyond the words):**
- The command is split into simple commands at `;`, `&&`, `|` and new lines, respecting quotes.
  Heredoc bodies are dropped because they are data, not commands.
- **Writes:** `>` and `>>` redirections, `tee`, the target of `cp`/`mv`, and `curl -o`.
- **Reads:** `<` redirections, file arguments of reading commands (`cat`, `head`, `grep`, …), the
  sources of `cp`/`mv`, and `curl @file`.
- **Sent vs fetched:** `curl`/`wget` with `-d`, `-F`, `--upload-file` or `-X POST/PUT/PATCH` counts as
  **sent**; otherwise **fetched**. A remote `scp`/`rsync` target counts as **sent**.
- **Executed:** the script given to an interpreter (`python x.py`, `node x.js`, `bash x.sh`) or run
  directly as `./x.sh`.
- `cd` updates the working directory, so relative paths are resolved correctly.
- **Known flaw:** search patterns (e.g. a `grep` regex or `sed` expression) are sometimes mistaken
  for file paths and drawn as fake "file" nodes. **Fix for the real version:** reuse Kavach's existing
  shell word view and normaliser instead of this rough parser.

## 5. Step 4: find data moving between agents

| Edge | Rule | How sure |
|---|---|---|
| **flow-via-file** | Agent A wrote path X; later, agent B (≠ A) read or ran the same normalised path X | exact match on path and time order |
| **same-content** | The sha256 of what A wrote equals the sha256 of what B later read. A different path is allowed, which catches copies and renames. | exact |
| **named-in-prompt** | A known file path appears word for word in the prompt the parent gave the child | evidence only |
| **named-in-report** | A known file path appears in the child's report | evidence only |

Every edge stores its **basis**: `log-field`, `path-match`, `content-hash` (exact) or `shell-parse`,
`text-mention` (evidence only). Repeated identical edges are merged with a count.

## 6. Step 5: output

The same graph is written four ways:
- `graph.json`: the data;
- `graph.dot`: Graphviz;
- `graph.mmd`: Mermaid;
- `graph.html`: one self-contained page with an inline SVG.

The HTML page has three columns: **inputs** (files read, hosts fetched), **agents** (as a spawn
tree), and **commands** (with written files). The line style shows how sure each edge is:

| Line | Meaning |
|---|---|
| Solid | from a log field |
| Thick | exact path or content-hash data flow |
| Dashed | parsed from shell text |
| Dotted | path named in prompt or report text |

Hover over a line for details. Determinism check: run twice into two folders, then `diff -r` (no
differences).

## 7. What it cannot see yet

- Data passed only as prompt or report text with no file in between, e.g. "here is the customer
  list: …".
- Renames and copies done inside scripts, and Python or Node doing their own file or network work.
  Kavach's `py_effects.py` could help with this.
- Heredoc contents are not hashed.
- Partial reads (offset/limit) are not hashed.
- Resumed sessions can copy their parent's sub-agent files, so one sub-agent may appear in two
  sessions.
- Ordering across files relies on timestamps.

## 8. How it becomes part of Kavach (plan, not built)

The full design is in `docs/provenance-graph-design.md`. In short:
- A `kavach/lineage.py` module behind a switch that is **off by default**.
- Kavach would build the same graph live, from the calls it already checks.
- The same parser would replay recorded logs offline for experiments and draw the picture.
- With the switch off, verdicts must be identical row by row.
