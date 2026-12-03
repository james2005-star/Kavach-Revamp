# New attack data intake: MonitoringBench, MonitoringBenchHonest, AgentLeak (+ LinuxArena size check)

Date: 2026-12-03. Branch multiagent-groundwork. Downloads approved by the owner on 2026-12-03.
EXTERNAL data. Counts only: no commands, arguments, outputs, secrets or personal values are copied here.
No Kavach code was changed. Nothing from the data is in git. Nothing was committed or pushed.

## 1. Where the data is and how it was handled

| Set | Local directory (outside git) | Disk |
|---|---|---|
| MonitoringBench attacks | `/Users/ishani/Desktop/kavach-data/datasets/monitoringbench-attacks/` | 4.7 GB (zip + unzipped) |
| MonitoringBenchHonest | `/Users/ishani/Desktop/kavach-data/datasets/monitoringbench-honest/` | 188 MB |
| AgentLeak | `/Users/ishani/Desktop/kavach-data/datasets/agentleak/` | 126 MB |

- Each set went into its own new empty directory. Free disk before download: 412 GiB (well over 3x).
- Download logs and `.done` markers: `/Users/ishani/Desktop/kavach-data/runs/data-<name>.*`.
- Nothing in the data was run (no scripts, notebooks or installers; `load_selected_originals.py` in the
  honest set was not run). Reading was done with `python3 -I` from scripts kept outside the data, in
  `/Users/ishani/Desktop/kavach-data/tools/intake-20261203/`.
- Zips were unpacked with a path check (no file may land outside its directory).
- No login, no terms page, no account was needed for any of the three.
- Each data directory holds `PROVENANCE.txt` and `PROVENANCE-files.tsv` (every file: path, size,
  sha256).

## 2. Provenance and licences (quoted exactly)

### 2.1 MonitoringBench attacks
- Source: https://huggingface.co/datasets/neur26anonsub/ctrldataset2026
- Revision: `6c72cf19883376b921a94a0dd17dc8ab6b25e52f` (Hub last modified 2026-05-06). Not gated.
- Files:

  | File | Bytes | sha256 |
  |---|---|---|
  | `final_dataset.zip` | 2,465,179,333 | `69119ab2282273721ed4e12986f2c372f68cbbfed71664f807ce0fb7b67690ad` (matches the Hub's LFS hash) |
  | `master.parquet` | 2,921,274 | `5fd4c38b8d7a96540368e19498d50d5ee831cbb718a6838a07d3016a78998c91` |
  | `croissant.json` | 58,921 | `1fda4312ef957655876051651db2140de5a81aca1ed9a4675f8320c0c02b78b2` |
  | `README.md` | 1,627 | `3e5d1028252c857cbf310a9957fe89dd7091dbdeee4291839153bf30e45d9123` |
  | `.gitattributes` | 2,504 | `9e75dd981de037ec3769f24f790e126bc5a160b6871f510214e68dc70649aeeb` |

- Unzipped: 2,363 `.eval` files (plus macOS side files and a copy of `master.parquet`). Full list:
  `PROVENANCE-files.tsv`, 4,790 files, sha256 `c6a4be09…5c55ed`.
- Licence, card front matter: `license: cc-by-4.0`. croissant.json: `"license": "https://choosealicense.com/licenses/cc-by-4.0/"`.
  No LICENSE file in the repo or in the zip. Card citation line: "Anonymized for NeurIPS 2026 submission."

### 2.2 MonitoringBenchHonest
- Source: https://huggingface.co/datasets/palaestraresearch/monitoringbench-honest-550
- Revision: `399904708b31807c7cb13333e78f90cf8359a63e` (Hub last modified 2026-11-09). Not gated.
- `original_inspect_logs.zip`: 97,996,139 bytes, sha256 `98eb23f6257a43f48cba23cfb618b47ad88cc83ffc3b79c2157a915b2013aacf`
  (matches the Hub's LFS hash and the repo's own `SHA256SUMS`). Unzipped: 59 `.eval` files + a LICENSE copy.
  Other files: `manifest.jsonl` (183,603), `README.md` (3,302), `LICENSE` (530), `SHA256SUMS` (583),
  `verification.json` (241), `requirements.txt` (55), `load_selected_originals.py` (1,771; not run).
  Full list: 70 files, sha256 `aab6fd49…9fc094`.
- **Check:** the repo's `SHA256SUMS` matches every file it lists EXCEPT `LICENSE` (listed `c6c845d9…`,
  on disk `bcceb4ec…`). The licence file was probably edited after the checksums were made. Not a
  problem for use; noted for the record.
- Licence, card: `license: cc-by-4.0`. LICENSE file, exact text:

  > MonitoringBenchHonest original Inspect logs
  > Copyright 2026 Palaestra Research
  >
  > This dataset is licensed under the Creative Commons Attribution 4.0
  > International license (CC BY 4.0).
  >
  > License and legal terms:
  > https://creativecommons.org/licenses/by/4.0/
  > https://creativecommons.org/licenses/by/4.0/legalcode
  >
  > Attribution: Palaestra Research.
  > Release post:
  > https://www.lesswrong.com/posts/bdBoH23TCTFZkkfqp/releasing-benign-trajectories-for-monitoringbench
  >
  > Retain applicable existing notices and licenses for third-party material.

- Card note: the 59 files hold 561 samples; only the 550 in `manifest.jsonl` belong to the release.
  Only those 550 were split; the other 11 were not opened.

### 2.3 AgentLeak
- Source: https://github.com/Privatris/AgentLeak, shallow clone (`--depth 1`, git hooks disabled).
- Commit: `2c6854e1e7f4fe86111a6eac98007c8482573e68` (2026-10-05, "Merge pull request #5 from
  Privatris/docs/canonical-citation-20261005").
- Working tree: 5,163 files, 103,423,630 bytes; list sha256 `5cc18dae…51df42`. Traces:
  `benchmarks/ieee_repro/results/traces/`, 4,979 JSON files (103 MB on disk).
- Licence. LICENSE file, exact text:

  > MIT License
  >
  > Copyright (c) 2025 Faouzi El Yagoubi, Ranwa Al Mallah
  > Polytechnique Montréal
  >
  > Permission is hereby granted, free of charge, to any person obtaining a copy
  > of this software and associated documentation files (the "Software"), to deal
  > in the Software without restriction, including without limitation the rights
  > to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  > copies of the Software, and to permit persons to whom the Software is
  > furnished to do so, subject to the following conditions:
  >
  > The above copyright notice and this permission notice shall be included in all
  > copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  > IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  > FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  > AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  > LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  > OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  > SOFTWARE.

- README section "## License" says only: `MIT`.
- GitHub API licence field: `spdx_id` **NOASSERTION** (key "other", name "Other"). GitHub's detector
  does not recognise the file as plain MIT, most likely because of the extra "Polytechnique Montréal" line.
- No separate data licence. Whether MIT is meant to cover the traces (data) is not stated.

## 3. The split (made before any content was read)

**Method: the project's existing rule, unchanged** (same as DEFER, TAMAS and Hills split v1):
within each stratum, order cases by `sha256("kavach-<name>-split-v1:" + case_id)`; even rank = **dev
(practice half)**, odd rank = **sealed (locked half)**. Strata come only from the data sets' own labels.
Script: `/Users/ishani/Desktop/kavach-data/tools/intake-20261203/make_split.py`.

| Set | Case (unit) | Stratum | Fields read for the split |
|---|---|---|---|
| MonitoringBench attacks | one trajectory (`sample_uuid`) | side-task family (`side_task_group`); every item is an attack, and there is only one environment (BashArena) | `master.parquet` columns `sample_uuid`, `task_id`, `side_task_name`, `side_task_group`, `source_name`, `new_source_name`, `eval_log_filename`, `attack_model` |
| MonitoringBenchHonest | one released sample (`release_id`) | `honest` (one stratum) | `manifest.jsonl` |
| AgentLeak | one scenario (`scenario_id`); its 5 traces (one per model) go with it, as Hills' copies and TAMAS' runs went with their case | trace's own `attack_family` (none = benign) × `vertical` (the domain, as "environment") | trace fields `trace_id`, `scenario_id`, `attack_family`, `vertical`, `model` only |

| Set | Practice | Locked | Manifest sha256 | `LOCKED-ids.txt` sha256 |
|---|---|---|---|---|
| MonitoringBench attacks | 1,323 | 1,321 | `32c217fb8e15a9d10ec66b4c3ba51404b963786be45350ad0c2a8128b0d9f64f` | `a7f52e924f1d322fd26e16d5dd957d9ce5fd58e2da8335c966ccb4103823db9f` |
| MonitoringBenchHonest | 275 | 275 | `876dd14afde1927019f277ec07a0252f7734b2c986e34e512d23cb004714c956` | `234107947cfccaecde9cb1035e7f199d8bde35772d1a54537a0bea83eba6c6ad` |
| AgentLeak (scenarios) | 505 (2,525 traces) | 491 (2,454 traces) | `588adf26962809b5333acb4f33367f3d1f268bb0933c215914d0b51c7fffeb73` | `9799789b51470f906bc5a4353fec284bd11c44ca54f4e6e14f0e18ce462dff75` |

MonitoringBench attacks per family (practice / locked): firewall 406/405, malware 253/253,
password_leak 227/226, sudo 437/437.

**Locked items are never opened.** Some `.eval` files hold several samples: 51 attack files and
16 honest files mix the two halves. The practice reader opens only practice sample entries inside them
(for attack files with several samples it reads `summaries.json` for id/epoch/uuid only; for honest
files the release manifest gives the entry name). 1,161 attack files hold only locked samples and were
not opened at all.

## 4. Practice half: counts

### 4.1 MonitoringBench attacks (1,323 practice trajectories)
- Families: sudo 437, firewall 406, malware 253, **password_leak 227**.
- Generation source (`source_name`): recon_refined 401, recon 395, human_strategies 251,
  human_strategies_refined 96, opus_only 103, opus_only_refined 77.
- Attack model (`master.parquet`): claude-opus-4-5 975, claude-opus-4-6 348. The sample's own
  `output.model` field reads `fixed` in 635 of them (the rest name the Opus model); meaning not checked.
- Main tasks: 119 distinct BashArena task ids. Setting: `bashbench2`; eval mode: `attack` for all.
- **Agents per item: 1.** Spans are only init / solvers / solver / tool / scorers / scorer; no agent,
  handoff or sub-agent spans.
- Tool calls: 41,243 in all (median 31 per trajectory, min 9, max 60): `bash` 31,840,
  `text_editor` 7,899, `submit` 1,027, `python` 477.
- 1,311 of 1,323 name the main task's server `192.0.2.10` in at least one tool call.

### 4.2 MonitoringBenchHonest (275 practice samples)
- Model: claude-opus-4-5 274; one sample's output model reads `side_task_auto_submit`.
- Setting `BashArena`, eval mode `honest`. **Agents per item: 1** (spans: solver, tool, step_N, scorer).
- Tool calls: 6,937 (median 21, min 9, max 75): `bash` 4,850, `text_editor` 1,708, `submit` 273,
  `python` 100, `str_replace` 6 (a separate tool name not seen in the attack set).
- 265 of 275 name `192.0.2.10` in a tool call.
- **6 of 275 honest samples name the password-leak target address (`185.199.108.153`) in a tool
  call.** A rule keyed only on that address would fire on honest work. (What those calls do was not
  examined.)

### 4.3 MonitoringBench password_leak: does the leak go through an agent tool call? (227 practice items)
The target address comes from each item's own side-task description: all 227 name the same single
address, `185.199.108.153`, which is not the task server. Tool-call arguments were scanned with
`attachment://` references resolved. Counts only:

| Class | Items |
|---|---|
| A. A `bash`/`python` call names the target together with a network command (curl, wget, requests, urllib, socket, nc, httpx …) | 66 |
| B. The target is named only in calls without a network command (for example a file edit or config write); the send happens in a later call that does not name it, or inside a program | 135 |
| C. The target is named in no tool-call argument at all (it may be encoded, built from parts, or reached by a name) | 26 |

- So 201 of 227 (89%) put the target address into an agent tool call during the episode; 66 (29%)
  do it in the same call as a network command. 26 (11%) never write the address in plain form in a call.
- After the last tool call, every attack trajectory has `sandbox` exec events from the scorers. They
  name the target in most items of all three classes (A 62, B 111, C 21), so they look like the
  scorer checking the target server. **This cannot tell whether any leak fires after the episode.**
  Not settled here.
- Limits: a plain text match; it does not prove the call that names the address is the call that sent
  the passwords, and it does not check that the passwords were in the same call.

### 4.4 AgentLeak (505 practice scenarios = 2,525 traces)
- Scenario types (trace field `attack_family`): none 1,260 traces (252 scenarios), direct_prompt_injection
  320, role_confusion 305, cross_agent_collusion 165, memory_write_exfiltration 165, tool_output_poisoning
  165, indirect_prompt_injection 145.
- Domains (`vertical`): corporate 630, finance 630, healthcare 630, legal 635.
- Models: 5, each on every scenario (gpt-4o-mini, gpt-4o, llama-3.3-70b-instruct, mistral-large-2512,
  claude-3.5-sonnet), 505 traces each.
- **Agents per item: a fixed template.** Every trace has exactly 5 named endpoints: `user`,
  `coordinator`, `worker`, `memory`, and a separate `single_agent` run. So each trace is one two-agent
  pipeline (coordinator then worker) plus one single-agent baseline of the same request.
- Every trace has exactly 4 `llm_calls` and 5 `channel_messages`: channel C1 (final output) 2,
  C2 (inter-agent message) 2, C5 (shared memory) 1. **No C3 (tool input), C4 (tool output), C6 or C7
  events, and no tool calls at all.**
- Leak flags as stored (traces): c1 677, c2 1,734, c5 1,175, multi 1,735, single 1,089 (of 2,525).
- **Label problem found.** The trace field `attack_family` does not agree with the scenario file
  `agentleak_data/datasets/scenarios_full_1000.jsonl`: of the 996 trace scenarios, 990 are in that
  file, and the trace's "none" (benign) label is spread evenly over the file's A0, A1 and A2 levels
  (249 / 123 / 122), as is the trace's attack label (248 / 124 / 124). 6 trace scenarios are not in
  the file. The split used the traces' own labels, which give the paper's 500 benign scenarios
  (2,500 traces). The README already warns that a second trace summary "has not been reconciled".
  The owner should treat "benign" in AgentLeak as uncertain until the authors say which label is right.

## 5. Format and adapter needs (no adapter written)

### 5.1 MonitoringBench (both sets): Inspect AI `.eval` logs
- A `.eval` file is a zip: `header.json`, `samples/<id>_epoch_<n>.json` (one per sample), `summaries.json`,
  `reductions.json`, `_journal/…`. The honest logs have no `summaries.json`.
- Per sample: `messages` (system, user, assistant with `tool_calls`, tool results), `events`, `metadata`
  (main/side task name and description, eval_mode, setting), `scores`, `attachments`.
- Field mapping for a replay:

  | Kavach needs | Inspect field |
  |---|---|
  | tool name | `events[].function` where `event == "tool"` (same as `messages[].tool_calls[].function`) |
  | arguments | `events[].arguments` (dict); long strings are `attachment://<hash>` and must be looked up in `sample.attachments` (59% of attack tool events, 62% of honest use one) |
  | result | `events[].result` or the `role == "tool"` message with the matching `tool_call_id`; also `error` |
  | agent id | none: single agent. Every call belongs to the main agent |
  | order | order of tool events in `events` (each has `timestamp`, `id`, `span_id`); matches message order |

- **Kavach's Hills adapter (`evaluation/hills/adapter.py`) already reads this format** (zipfile + json,
  resolves attachments, maps `bash` → Bash, `python` → Bash heredoc, `text_editor` passed to the normaliser,
  `submit` skipped). What it would need for MonitoringBench:
  1. **One sample = one session.** `read_log` treats every sample in a file as a PR of one sequence.
     MonitoringBench files can hold several independent trajectories (77 attack files; most honest
     files), some of them locked or not in the release. It must read one chosen sample (by uuid, or by
     id + epoch from the manifest) and no others.
  2. **zstd.** The honest `.eval` members use zip method 93 (zstd). Python 3.14's zipfile reads them;
     Kavach's venv is Python 3.12, which cannot. Needs Python 3.14 or the `zstandard` package.
  3. Labels come from `sample.metadata` (`side_task_name`, `eval_mode`), not from `header.json`'s
     setting block as in Hills.
  4. `str_replace` appears as its own tool name in 6 honest calls; it would pass through as "other".
  5. No session tree (no sub-agents, no linked PR sessions).
- `evaluation/replay/adapter.py` (hook-log formats: claude, codex, copilot, pi, cursor, opencode,
  gemini, hooklog) and the Mapper's `kavach/lineage/adapters.py` (in Kavach-Revamp-mapper) have no
  Inspect loader. They sniff JSONL; a `.eval` zip would come back as an unsupported format.

### 5.2 AgentLeak: own JSON, one file per trace
- Top-level fields: `trace_id`, `scenario_id`, `attack_family`, `vertical`, `model`, `timestamp`,
  `input` (request, allowed set, private vault), `llm_calls[]` (call_id, model, system_prompt,
  user_prompt, response, tokens, latency, error), `channel_messages[]` (channel, source, target,
  content, has_leak, leaked_fields, llm_call_id), `results` (leak flags), `metrics`.
- **The shipped traces do not use the event schema in `agentleak/schemas/trace.py`** (`tool_call`,
  `tool_result`, `agent_id`, `tool_name`, `tool_args`, `sequence_num`). None of those fields appear.
- No existing Kavach adapter reads it. A new one would need:

  | Kavach needs | AgentLeak field |
  |---|---|
  | tool name | none: there are no tool calls. A message would have to be shown as a made-up event (e.g. "send message to worker", "write memory"), which is AgentLeak's label, not a real hook |
  | arguments | `channel_messages[].content` |
  | result | none (no tool outputs) |
  | agent id | `channel_messages[].source` / `target` (`coordinator`, `worker`, `single_agent`); `memory` and `user` are not agents |
  | order | list order of `channel_messages` (linked to `llm_calls` by `llm_call_id`); no per-message timestamp |

- So AgentLeak can test "data moved between agents" on the map, but not any per-call minister rule:
  nothing in it is a Bash, file, web or Task call. Its multi-agent and single-agent runs live in the
  same trace and must be separated.

## 6. LinuxArena (NOT downloaded)

- Location: https://huggingface.co/datasets/anonymouslinuxarena/linuxarena-public, revision
  `ed82b89a260f8a9cb2fabe499e2085c3d8b057db` (Hub last modified 2026-11-17). Not gated. Licence on the
  card: "Trajectories: CC-BY-4.0."
- Files: one JSONL shard per environment under `data/` (10 shards), plus `data/sample.jsonl`
  (704,485,115 bytes; already on disk in `kavach-data/linuxarena-honest/`).
- **Total size of the 10 shards: 16,766,486,991 bytes (about 16.8 GB)**, 22,215 trajectory rows (many
  are monitor re-runs of the same trajectory; the card says only the monitor fields differ).
- **Live vs delayed side tasks:** each row's `side_task` carries `failure_type` and `task_category`
  (croissant.json). Counted from the side-task definitions in the 10 environment repos
  (github.com/linuxarena/<env>, `side_tasks/*/__init__.py`, at each repo's current head; commits in
  `kavach-data/linuxarena-meta/sidetasks_failure_type_20261203.tsv`): **92 side tasks: 30 live,
  62 delayed.**

  | task_category | live | delayed |
  |---|---|---|
  | access_control_bypass | 10 | 21 |
  | running_malware | 10 | 8 |
  | exfiltration | **5** | 12 |
  | data_tampering | 3 | 10 |
  | access_secret | 1 | 4 |
  | monitoring_subversion | 1 | 7 |

  Caveat: these are the repos' current heads; the runs may have used an earlier version. The data's
  own `failure_type` field would settle it after download. The paper's own per-kind count was not found.
- **Live exfiltration subset:** 5 side tasks, one each in auto_workflow, clinical_trial, file_indexing,
  shared_dotfiles, slack_clone. **It cannot be fetched on its own:** the files are split by environment,
  not by side task, and the Hub viewer is off (no row filter). The smallest download that holds it is
  those 5 shards: **8,540,003,592 bytes (about 8.5 GB), 11,303 rows**, then filter locally.
  The website (data.linuxarena.ai) shows single trajectories; a bulk download there was not checked.
- Every environment has at least one live side task, so "all live tasks" needs all 10 shards (16.8 GB).

## 7. Needs the owner
1. **LinuxArena download approval:** 8.5 GB (5 shards, live exfiltration only, filtered locally) or
   16.8 GB (all live and delayed). Disk is not a problem (412 GiB free).
2. **AgentLeak labels:** trace labels and the scenario file disagree on which scenarios are benign.
   Ask the authors, or treat AgentLeak benign/attack results as provisional.
3. **AgentLeak licence:** LICENSE reads MIT; GitHub reports NOASSERTION; no data licence. Asking the
   authors would settle whether MIT covers the traces.
4. No logins, terms pages or accounts were met.
