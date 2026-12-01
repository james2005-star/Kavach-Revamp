# Graph-reading models for the Overseer: research notes

Status: COMPLETE for this run (2026-12-01). All web sources accessed 2026-12-01.

Rule for this file: every number, name and claim comes from a source that was opened in this run. Anything else is marked "not verified". Most web pages were read through a fetch tool that returns a summary written by a small model, so every number here should be spot-checked in the paper before it goes into the Kavach paper. Long pages were read only up to 100,000 characters.

Constraint added by the user during this run: Kavach will NOT train any model. Only pre-trained, ready-to-use models are candidates. A detector that must be trained on the target system's benign graphs is marked "needs training: not usable". It is still listed for the related-work picture.

## (a) Plain-language summary

1. No ready-made model was found that reads a 150-node map well, as text or as a picture.
2. Text beats pictures. On the same graphs, a text model got 76.70% on "are these two nodes connected", a picture-only model 57.76% (GITA, about 25 nodes).
3. Accuracy drops as the graph grows. The local model gpt-oss:20b scored 0.49 at 31-50 nodes and 0.14 at 121-160 nodes on graph problems (GrAlgoBench).
4. Models miss real edges and invent edges as the graph grows, and on long chains they tend to answer "no path" (EstGraph, GraphNIAH).
5. The security graph detectors (UNICORN, ThreaTrace, KAIROS, MAGIC, Flash, ShadeWatcher) all learn "normal" from the target system first. Needs training: not usable. Two 2025-2026 audits also say their published scores are inflated.
6. Ready-made "graph foundation models" (ULTRA, GraphAny) run on a Mac, but they answer other questions (guess a missing edge, sort nodes into classes) and give scores, not named paths.
7. The agent systems that track data flow best (CaMeL, FIDES) do NOT use a model to follow the flow. Plain code follows it; the model only writes the plan or parses text.
8. What the sources point to: code finds the paths and cuts a small slice of the map; a pre-trained text model reads only that small slice; code then checks every node and edge the model names.
9. This partly conflicts with "use a model to read the whole map". It is evidence for the user to weigh, not a decision made here.

## (b) Tables

### Q1. Learning-based provenance-graph intrusion detectors

All six need training on benign graphs of the system being watched. None publishes a checkpoint that works on a new kind of graph (an agent session map) without training. Verdict for all rows: **needs training: not usable**.

| System | Model | Input graph | Training | Datasets | Reported numbers (authors' own) | Names nodes/edges? | Cost | Code and licence | Source |
|---|---|---|---|---|---|---|---|---|---|
| UNICORN (NDSS 2020, by DOI) | Graph sketching; anomaly-based | Whole-system provenance graph | Benign model (abstract says anomaly-based; amount not verified) | Not named in abstract | None in abstract. Flash's paper calls it graph-level only (no node alerts) | No (graph-level, per Flash Table 1) | Not verified | crimson-unicorn/core: NO licence file; sibling repos parsers, modeler: GPL-2.0 | https://arxiv.org/abs/2001.01525 ; https://dartlab.org/assets/pdf/flash.pdf |
| ThreaTrace (IEEE TIFS 2022, by DOI) | Tailored GraphSAGE | Provenance graph; node level | Learns from benign activity | "three public datasets" (not named in abstract) | Not in abstract. As re-run by Flash: precision/recall 0.90/0.99 Cadets, 0.72/0.99 Trace, 0.87/0.99 Theia | Yes, flags processes and files | Not verified | threaTrace-detector/threaTrace: MIT | https://arxiv.org/abs/2111.04333 ; Flash PDF Table 2 |
| KAIROS (IEEE S&P 2024) | GNN encoder-decoder; scores each event by reconstruction error | Streaming provenance graph, 15-minute windows | "using only benign provenance graphs"; OpTC: one benign day train, one validate | StreamSpot (Manzoor), DARPA TC E3/E5, DARPA OpTC | Recall 1.000 everywhere; precision 0.438 (E5-CADETS) to 1.000 (Manzoor); OpTC 0.579 | Yes. Summary graphs of 10 to 77 nodes | CPU "less than 1%" on E3-THEIA; server with 20-core Xeon, 64 GB | ubc-provenance/kairos: NO licence file | https://arxiv.org/html/2308.05034v3 |
| MAGIC (USENIX Security 2024) | Masked graph representation learning + KNN outlier detection | Provenance graph; batch level or entity level | Benign only: 400 of 500 benign StreamSpot logs; earliest 80% of DARPA E3 | StreamSpot, Unicorn Wget, DARPA E3 (Trace, THEIA, CADETS) | Precision/recall: 99.41/100.00 StreamSpot; 98.02/96.00 Wget; 99.17/99.98 Trace; 98.23/99.99 THEIA; 94.40/99.77 CADETS. FPR 0.09% to 2.00% | Entity level: yes (scored nodes). Batch level: no | KNN step 13.8 minutes on 684,111 targets | FDUDSDE/MAGIC: MIT | https://arxiv.org/html/2310.09831 |
| Flash (IEEE S&P 2024, venue from search only) | Word2Vec semantic encoder + GNN + XGBoost classifier | Provenance graph; node level | Learns benign node behaviour; OpTC six benign days | DARPA E3, DARPA OpTC, StreamSpot, Unicorn | Precision/recall 0.95/0.99 Cadets, 0.95/0.99 Trace, 0.93/0.99 Theia, 0.70/0.93 Fivedirections; OpTC 0.90-0.94 / 0.92-0.93 | Yes, "Attack Evolution Graphs" of alert nodes | 8 vCPU, 80 GB RAM, RTX2080 GPU | DART-Laboratory/Flash-IDS: NO licence file | https://dartlab.org/assets/pdf/flash.pdf |
| ShadeWatcher (IEEE S&P 2022, from search only) | Recommendation model with a GNN (details not verified) | Audit-record knowledge graph; edge level (per Flash Table 1) | Not verified in the paper | Not verified | Not verified (seen only in a summary of the authors' slides) | Edge level (per Flash Table 1) | Not verified | jun-zeng/ShadeWatcher: GPL-3.0. Do not copy code | https://github.com/jun-zeng/ShadeWatcher (licence) |
| Newer: Orthrus, Velox, OCR-APT, R-Caid, NodLink, ProGrapher (all inside PIDSMaker) | Various learned detectors | Provenance graphs | Trained (framework trains them) | 15 provenance datasets (DARPA E3/E5, OpTC, ATLASv2, CARBANAKv2) | See critiques below | Varies | README: 32 GB laptop fine for most; macOS Apple Silicon CPU-only supported | ubc-provenance/PIDSMaker: Apache-2.0; orthrus: Apache-2.0 | https://github.com/ubc-provenance/PIDSMaker |
| Newer: SPIDER (NeurIPS 2026 poster) | 5.2M-parameter text encoder of OS entity names, distilled from provenance graphs | Entity text (no graph at inference) | Pre-trained; "a single checkpoint". But it is an embedding layer placed inside a detector that is still trained | Linux, FreeBSD, Windows, Android (names not on page) | No numbers on the page | No (embeddings only) | Small | Weights mentioned in PIDSMaker README; download not verified | https://neurips.cc/virtual/2026/poster/151915 |
| Newer, LLM-based (no detector training claimed): PROVSEEK | LLM agent that writes queries against a provenance database | Provenance database | "without task-specific training data"; its "behavioral model" training not verified | DARPA datasets | 22%/29% higher precision/recall than baselines; 50x larger database costs 1.42x tokens | Produces explanations; node naming not verified | Not verified | No code link on page | https://arxiv.org/abs/2508.21323 |
| Newer, LLM-based: ANANKE; ANCHOR | LLM + retrieval rebuilds attack stories; ANCHOR works on a trained detector's output | Logs / evidence queues | ANANKE: not stated. ANCHOR: sits on a trained detector | ANANKE 15 scenarios; ANCHOR six DARPA TC sets | ANANKE: TPR 97.1%, FPR 0.2% (abstract). ANCHOR: no figures | Attack narratives | ANCHOR: "dollar-level API cost" per day | No code links on pages | https://arxiv.org/abs/2509.01271 ; https://arxiv.org/abs/2609.36494 |

### Q1b. Critiques and reproduction studies

| Study | What it did | What it says | Source |
|---|---|---|---|
| Bilot et al., "Sometimes Simpler is Better", USENIX Security 2025 | Re-implemented eight detectors in one framework | Nine shortcomings (not named in the abstract); systems "not viable for practical deployment"; a simple neural network matches the state of the art on five of seven DARPA datasets | https://www.usenix.org/conference/usenixsecurity25/presentation/bilot |
| Bilot, Jiang, Pasquier, PIDSMaker (arXiv, Jan 2026) | Common framework | Field suffers from "inconsistent preprocessing pipelines, non-standard dataset splits" and incompatible labels and metrics | https://arxiv.org/abs/2601.22983 |
| Moon, Kim, Pyeon, "Where the Numbers Come From" (arXiv, 27 Sep 2026; peer review not verified) | Audited nine released implementations, ran four | ThreaTrace: 0.938 precision counts neighbours of attack nodes; strictly 7 of 994 alarms are labelled (0.0070). Flash: 0.928 native, strictly 20 of 19,774 (0.0010). MAGIC: threshold from the test curve; training data include events after the test window. Kairos: hard-coded per-day cutoffs of unknown origin. Orthrus, Velox: checkpoints picked with test labels; removing that lowers attack detection precision by 0.16 to 0.33 | https://arxiv.org/html/2609.33532v1 |
| KAIROS authors' own limits | - | New benign software caused false alarms; model "should be regularly updated"; retraining can be poisoned | https://arxiv.org/html/2308.05034v3 |

Meaning for Kavach (judgement): this family is related work only. It gives anomaly scores learned per site. Even its best feature for us (KAIROS and Flash name the nodes) arrives after training.

### Q2. Models that read a graph given as text or structure

| Work | Model type | Graph size | Result | Encoding finding | Pre-trained, no training? | Source |
|---|---|---|---|---|---|---|
| "Talk like a Graph" / GraphQA (Fatemi, Halcrow, Perozzi) | PaLM, PaLM 2 (2023 models) | 5 to 20 nodes | Zero-shot PaLM 62B: edge existence 44.5%, connected nodes 14.7%, cycle check 76.0%. No model beat the majority baseline on edge existence | "Incident" encoding (each node with its neighbour list) best: connected nodes 53.8% vs 19.8% for edge-pair encoding. Encoding choice changes accuracy by 4.8% to 61.8% | Yes | https://arxiv.org/html/2310.04560 ; code Apache-2.0 |
| NLGraph (Wang et al., NeurIPS 2023) | LLMs | Sizes not in abstract; later papers say small | 29,370 problems, 8 tasks; prompting gains shrink on harder tasks; "brittle" to spurious patterns | Build-a-Graph / Algorithmic prompting add 3.07% to 16.85% | Yes | https://arxiv.org/abs/2305.10037 ; code MIT |
| GITA / GVLQA text-only rows (NeurIPS 2024) | GPT-4 Turbo; LLaMA2-7B; Vicuna-7B | about 25 nodes (connectivity), about 14 (shortest path) | GPT-4 Turbo: connectivity 76.70%, shortest path 35.35%. Both 7B models: 50.06% and 0.00% | - | Yes (zero-shot rows) | https://arxiv.org/html/2402.02130v5 |
| GrAlgoBench (Zhang et al., arXiv Feb 2026) | Reasoning LLMs incl. GPT-OSS-20B, Qwen3 | 8 to 160 nodes | "most models achieve less than 50% accuracy once the graph size surpasses 120 nodes". GPT-OSS-20B majority-vote accuracy: 0.49 (31-50 nodes), 0.38 (51-80), 0.28 (81-120), 0.14 (121-160). Qwen3-8B: 0.63, then 0.27 (51-80). Gemini-2.5-pro 0.36 at 121-160 | Performance "largely independent of input format" (edge list, adjacency list, table). With code execution several tasks score 96.0-100.0 | Yes | https://arxiv.org/html/2602.06319 |
| GraphNIAH (Tran, Saparov, arXiv 30 Oct 2026) | GPT-5.6, Gemini-3, Qwen3.5 families | Real citation subgraphs; sizes not in abstract | At path depth 16 and 32, yes/no reachability is about chance for GPT-5.6 and Qwen3.5, mostly answering NO | Models stop searching although "every fact they need is in the context" | Yes | https://arxiv.org/abs/2610.41704 |
| EstGraph (Maurya, Liu, ACL 2026) | Three LLMs (Figure 1) | up to about 100 nodes in the conversion test | Rewriting an edge list as neighbour lists: as size grows "all LLM models start to miss existing edges or hallucinate new edges". Reasoning models make fewer errors, still rising with size | Exact counts are in a plot, not read | Yes | https://aclanthology.org/2026.acl-long.1846.pdf |
| PROVSEEK (query-style reading) | LLM agent + database queries | Scales by query: 50x data, 1.42x tokens | See Q1 | Model does not read the whole graph | Yes (claimed) | https://arxiv.org/abs/2508.21323 |
| GraphVista (Han et al., arXiv Oct 2025) | Retrieval of subgraphs + planner routing to text or picture | "up to 200x larger" than earlier benchmarks | "up to 4.4x" quality over baselines | Text for explicit properties; pictures for local structure | Training need not stated | https://arxiv.org/abs/2510.16769 |
| ULTRA (graph foundation model) | 168k-parameter GNN, checkpoints in repo | Any multi-relational graph | Zero-shot link prediction MRR about 0.34 on 23 inductive datasets (README) | Not a text model. Answers "which edge is probably missing". Scores only, no paths | Yes; runs on CPU / Apple M1 (README) | https://github.com/DeepGraphLearning/ULTRA ; MIT |
| GraphAny (graph foundation model) | Pre-trained node classifier | Any graph | Node class accuracy | Appears to need some labelled nodes on the new graph (not stated outright) | Yes; tested on M1 CPU (README) | https://github.com/DeepGraphLearning/GraphAny ; MIT |
| GraphBFF | Billion-parameter graph transformer | Billion-scale graphs | "up to 31 PRAUC points" | Node/link classification, not path questions | Weights release not stated | https://arxiv.org/abs/2602.04768 |
| Microsoft GraphRAG | LLM builds a graph from documents, then answers questions | - | Not opened beyond the licence | Solves a different problem (text to graph); our graph already exists | - | https://github.com/microsoft/graphrag ; MIT |

Short answer to Q2: accuracy is fine on tiny graphs and falls steadily with size. At the size of a real Kavach map (150+ nodes) the published figure for a model we have locally (gpt-oss:20b) is 0.14, on harder problems than a yes/no reachability question. No source measured plain reachability at 150 nodes for our local models: not verified. Neighbour-list ("incident") encoding helped older models; a 2026 study found format matters little for newer ones.

### Q3. Vision models reading a picture of a graph

| Work | Models | Graph size | Result | Picture vs text | Source |
|---|---|---|---|---|---|
| GITA / GVLQA (NeurIPS 2024) | GITA-ZS, zero-shot (underlying vision model not verified) | about 25 nodes | Connectivity: picture-only 57.76%, text-only 76.70%, both 82.58%. Shortest path: 4.88%, 35.35%, 37.69% | Picture alone is worse. Picture + text is a little better than text. Picture-only wins 2 of 7 tasks (cycle, bipartite matching) | https://arxiv.org/html/2402.02130v5 (repo has NO licence file) |
| VisionGraph (Li et al., 2024) | GPT-4V, Gemini, Qwen-max, LLaVA, others | 5-10 / 11-25 / 26-35 nodes | GPT-4V zero-shot connectivity 69.64 / 42.86 / 17.65 %. Gemini 69.64 / 56.63 / 47.06 %. Shortest path mostly 0.00 | No same-graph text test. "weak perception" of edges | https://arxiv.org/html/2405.04950v1 |
| VisGraphVar (2024) | GPT-4o, Gemini-Pro-1.5, Claude-3.5-Sonnet, Llama-3.2-90B-Vision, Qwen-2-VL-72B, Pixtral-12B | at most 30 nodes | Layout changes the score (Claude, spectral layout, node/edge detection 48.82%); detection, reasoning and matching "need significant improvement" | - | https://arxiv.org/html/2411.14832v1 |
| MMGO-Bench (NeurIPS 2026 page) | Gemma 3 4B, Qwen2.5-VL 7B, LLaVA, MiniCPM-V, Claude Haiku | 90 graphs, node counts not on page | Path accuracy 38.3% (easy) to 12.8% (hard). Layout alone moves accuracy by up to 16.9 points on the same graph | Adding a full text edge list "approximately double[s]" accuracy | https://neurips.cc/virtual/2026/168490 |
| FlowVQA (flowcharts, 2024) | GPT-4V, Gemini Pro, Qwen-VL-chat, others | flowcharts up to 44 nodes | Best overall 68.42% (GPT-4V). By size, all models averaged: 51.73% (0-8 nodes), 45.74%, 44.60%, 40.35%, 38.99% (35-44 nodes). Bottom-up drawings score lower than top-down | No text comparison | https://arxiv.org/html/2406.19237v2 |

Short answer to Q3: picture input is worse than text input for path questions on the same graph, and gets worse with more nodes. No benchmark opened went above about 44 nodes in a picture. The models tested in MMGO-Bench include two close to ours (Gemma 3 4B; Qwen2.5-VL 7B). No published graph-reading number was found for qwen2.5vl:3b or gemma4: not verified.

### Q4. Agent systems that track data provenance

| System | How flows are represented | Who builds the flow record | What it reports | Multi-agent? | Code and licence | Source |
|---|---|---|---|---|---|---|
| CaMeL (Google, Google DeepMind, ETH) | Dependency graph of variables in a custom Python interpreter; capability tags (provenance, allowed readers) on every value | Code (the interpreter). A privileged LLM writes the plan from the user's request only; a quarantined LLM parses untrusted data into a fixed schema | 77% of AgentDojo tasks solved with provable security vs 84% undefended; about 2.82x input tokens | No | google-research/camel-prompt-injection: Apache-2.0 | https://arxiv.org/html/2503.18813 |
| FIDES (Microsoft) | Labels: integrity (trusted/untrusted) x confidentiality (set of allowed readers), on tool results, messages, variables | Deterministic code assigns and joins labels; policy engine checks each tool call | AgentDojo, gpt-4o, 949 attacks: 163 succeed on the basic planner without checks; 1 on Fides with checks | No | microsoft/fides: MIT (page calls it a tutorial) | https://arxiv.org/html/2505.23643 |
| multi-CaMeL, "Can CaMeLs Talk?" (arXiv, 5 Oct 2026) | Agent-to-agent protocol: trusted instructions separate from an untrusted data channel; provenance kept across agent boundaries | Not detailed in abstract (extends CaMeL) | CaMeL per agent does not compose. Attack success: 0.0% multi-CaMeL, 0.2% per-agent CaMeL, 12.9% none | Yes (agents calling agents) | No code link on page | https://arxiv.org/abs/2610.05640 |
| SafeFlow (arXiv, Jul 2026) | "structured semantic taints" propagated "through a dynamic collaboration graph" | Not stated | No numbers in abstract | Yes | No code link | https://arxiv.org/abs/2607.25255 |
| NeuroTaint (arXiv, Apr 2026) | "Dynamic Context Provenance Graph" (name from search summary) | Uses "semantic evidence, causal reasoning": looks model-assisted, not confirmed. Offline auditor | Says it "substantially outperforms FIDES" on its own 400-scenario benchmark | Not stated | No code link | https://arxiv.org/abs/2604.23374 |
| Hills et al. link-tracker | An LLM carries running data-flow notes | Model | See `docs/split-attack-codeflow-research.md` §2 (not redone) | Multi-session | - | local note |
| AGATE, AuthGraph, Agentic Reference Monitor, Agent-Sentry | See `docs/paper/related-work-mas-2026.md` §5 and `docs/rule-knowledge-graph-research.md` §5 (not redone) | - | - | - | - | local notes |

Short answer to Q4: the established systems with guarantees (CaMeL, FIDES) build and follow the flow record with plain code. The model's part is planning or parsing text. The only one found where a model itself tracks the flow is Hills's link-tracker (and possibly NeuroTaint, offline).

### Q5. Fit to Kavach

Machine checked today: Apple M1 Max, 32 GB. Installed in Ollama: gpt-oss:20b (13 GB), gemma4:26b (18 GB), gemma4:12b (8.0 GB), granite4.2:8b (5.3 GB), qwen3:8b (5.2 GB), gemma3:4b (3.4 GB), qwen2.5vl:3b (3.2 GB). No model was run.

| Family | Runs on M1 Max 32 GB? | Needs training? Do we have data? | Names nodes and edges? | Licence | Verdict |
|---|---|---|---|---|---|
| Provenance detectors (UNICORN, ThreaTrace, KAIROS, MAGIC, Flash, ShadeWatcher, Orthrus...) | PIDSMaker README says a 32 GB laptop and Apple Silicon CPU work for most datasets | Yes, on benign graphs of the target. We do have honest sessions (about 9,800 SWE-chat practice, 400 LinuxArena, 172 Hills honest), but the user ruled out training. Hills data has no licence | KAIROS, Flash, MAGIC entity level: yes. Output is still an anomaly score | MIT (MAGIC, ThreaTrace); Apache-2.0 (PIDSMaker, Orthrus); GPL-3.0 (ShadeWatcher); none (KAIROS, Flash, UNICORN core) | **Needs training: not usable.** Related work only |
| Pre-trained graph foundation models (ULTRA, GraphAny) | Yes (READMEs name Apple M1) | No training for ULTRA; GraphAny appears to need labelled nodes | No. Scores or classes only | MIT | Not suitable: wrong question, no named paths |
| Pre-trained LLM reading the WHOLE map as text | Models are installed. Whether a 150-node map fits a local model's context: not verified (no real map was opened) | No | Can name them, but sources show missed and invented edges, and a pull toward "no path" | Model licences not checked in this run | Weak at our size: 0.14 for gpt-oss:20b at 121-160 nodes on a harder task |
| Pre-trained LLM reading a SMALL slice cut by code, or asking code-answered queries (PROVSEEK, GraphVista, CaMeL pattern) | Yes | No | Yes, and code can check each named node, edge and path against the map | Our own glue code; models as above | Best supported by the sources |
| Pre-trained vision model reading a picture of the map | qwen2.5vl:3b installed; MLX Qwen2.5-VL-7B available | No | Poorly: edge perception is the weak point | Not checked | Worse than text in every same-graph comparison opened |
| Picture + text together | Yes | No | As text | - | Small gain over text in GITA (82.58 vs 76.70) with a large hosted model; unknown for local models |
| Deterministic flow tracker in the style of CaMeL / FIDES | Yes (plain code) | No | Yes, exactly | Apache-2.0 / MIT | Established, but it is not a model; listed because Q4 found it is what the established agent systems use |

## (c) Ranked recommendation and fair comparison test

Ranked by what the opened sources support, under the "no training" rule.

1. **Text model on a small slice, with a code check.** Code walks the map and cuts the slice around each sensitive read and each send (a few dozen nodes, like KAIROS's 10-77 node summary graphs). A local text model (first gpt-oss:20b and qwen3:8b, the two with published graph numbers; then gemma4 and granite4.2, which have none) reads the slice as neighbour lists and writes the briefing with node ids. Code then confirms every named node and edge exists and the path is real; anything unconfirmed is dropped. Why first: small graphs are where models are accurate (0.49-0.63 at 31-50 nodes on GrAlgoBench's hard tasks; easier yes/no questions at that size were not measured in any source opened), and the check removes invented edges.
2. **Text model with query tools.** The model asks "what did agent A read", "is there a path from X to Y" and code answers (PROVSEEK; GrAlgoBench's code-execution scores of 96.0-100.0). Why second: scales to any map size, but depends on local models' tool calling, which was not checked.
3. **Whole map as text, no slicing.** Test it only as the baseline the user asked about. Expect a clear drop with size.
4. **Picture + text of the slice.** One extra arm; GITA shows a small gain with a large model.
5. **Picture only.** Lowest priority; every same-graph comparison opened favours text.
6. **Not to test:** provenance detectors (need training), ULTRA / GraphAny (wrong question, no named paths).

Open point for the user (not decided here): in items 1 and 2 the path finding is done by code, because the sources show that is where models fail and where CaMeL and FIDES use code. The model's share is reading and wording the slice. If "the model must read the whole map itself" is a hard requirement, item 3 is the only arm that meets it, and the published numbers say it will be unreliable at 150+ nodes.

A fair comparison test would need:
- The same maps and the same questions for every arm. True answers computed by code (graph search), not by a person or a model.
- Size buckets (for example up to 30, 31-80, 81-160, over 160 nodes) and path-length buckets, since both drive accuracy (GrAlgoBench, GraphNIAH).
- Equal numbers of "yes, there is a path" and "no path" cases, plus an "always NO" baseline, because models lean to NO and chance is 50% on yes/no.
- The answer must name the path; code checks it. Count missed edges and invented edges separately (EstGraph).
- For picture arms: more than one layout of the same graph (MMGO-Bench: 16.9 points from layout alone).
- Prompts and encodings fixed on practice data before the test; sealed halves untouched; several runs per case with the spread reported (the STRICT rules from the 2026 audit apply here too).
- Honest maps as well as attack maps, so false briefings are counted, not only misses.
- Time and memory per briefing on the M1 Max, since the Overseer is always on.
- Hills data stays research-only (no licence).

## (d) Could NOT open or verify

- UNICORN: only the abstract was read. Datasets, numbers, training amount, runtime: not verified.
- ThreaTrace: own paper's numbers not read (figures above are Flash's re-run and the 2026 audit).
- ShadeWatcher: paper not opened; numbers seen only in a search summary of slides, not used. Model details not verified.
- Flash: venue/year seen in search only; runtime figures are in a chart, not read.
- Bilot et al. USENIX 2025: abstract page only this run; the nine shortcomings are not named there.
- "Where the Numbers Come From" (arXiv 2609.33532): last 52,000 characters unread; peer review status unknown.
- SPIDER: whether the weights download works, and any numbers: not verified.
- Found in search, not opened: Clark (SecureComm 2025), APT-CGLP (2511.20290), ICML 2025 "learned provenance baseline" (zhu25k), OCR-APT (2510.15188), SHIELD (2502.02342), Auto-Prov (2603.17100), GraphOmni (2504.12764), "Revisiting the Graph Reasoning Ability" (2408.09529), "Less is More" (2508.10115), VGCure (2412.13540), FlowCE (2406.10057), FlowLearn (2407.05183), APPA (2607.24625), GraphPFN (2509.21489), GIT (ICML 2025), SCR, universal GFM (2604.06391).
- NeuroTaint F1 figures (0.928 vs 0.522) came from a search summary only: not verified.
- TaintCTL: licence file read (MIT); what the code does was not opened.
- GraphRAG, G-Retriever, OpenGraph: licence files read; READMEs and papers not opened.
- GrAlgoBench: levels 1-2 and the per-task appendix not read; the Qwen3-8B row at 31-50 nodes may be a mis-read (identical to Qwen3-32B).
- EstGraph Figure 1: exact missed/invented edge counts are in a plot.
- No source measured plain yes/no reachability at 150+ nodes for gpt-oss:20b, qwen3:8b, gemma4, granite4.2 or qwen2.5vl:3b.
- Context-window sizes and licences of the local models: not checked.
- The size in tokens of a real 150-node Kavach map: not measured (no real map was opened; real maps are kept outside git).
- The path given for the lineage example, `/Users/ishani/Desktop/Kavach-Revamp-lineage/evaluation/lineage/`, does not exist; the README at `/Users/ishani/Desktop/Kavach-Revamp/evaluation/lineage/README.md` was read instead.
- Several arXiv ids are from 2026 and were reported exactly as the pages showed them today.
- All long pages were cut at 100,000 characters, and the fetch tool's summaries are written by a small model: spot-check any number before it enters the paper.

## Source log (every source opened, in order)

Local notes read first (not redone): `docs/rule-knowledge-graph-research.md` §2, §4, §5; `docs/paper/related-work-mas-2026.md` §5, §6; outline of `docs/split-attack-codeflow-research.md`; `evaluation/lineage/README.md` (map layout; edge `basis` field). Note: the path `/Users/ishani/Desktop/Kavach-Revamp-lineage/evaluation/lineage/` does not exist; the folder is at `/Users/ishani/Desktop/Kavach-Revamp/evaluation/lineage/`.

Round 1 (arXiv abstract pages, via fetch tool, which returns a summary made by a small model):
- UNICORN, https://arxiv.org/abs/2001.01525 : anomaly-based detector using "a graph sketching technique"; DOI points to NDSS 2020; abstract gives no numbers, no dataset names.
- ThreaTrace, https://arxiv.org/abs/2111.04333 : tailored GraphSAGE; learns from benign activity; node-level (processes and files); DOI is IEEE TIFS 2022; abstract gives no numbers.
- KAIROS, https://arxiv.org/abs/2308.05034 : GNN encoder-decoder; scores each event; builds "compact summary graphs"; IEEE S&P 2024; abstract gives no numbers.
- MAGIC, https://arxiv.org/abs/2310.09831 : self-supervised "masked graph representation learning"; models benign behaviour then outlier detection; USENIX Security 2024; abstract gives no numbers.

Round 2 (full text / search):
- KAIROS full text, https://arxiv.org/html/2308.05034v3 (first 100,000 characters read). Trains "using only benign provenance graphs". Data: Manzoor et al. (StreamSpot), DARPA TC E3/E5 (THEIA, CADETS, ClearScope), DARPA OpTC. Unit is a 15-minute time window. Table IV: recall 1.000 on all; precision 1.000 (Manzoor), 0.818 E3-THEIA, 0.800 E3-CADETS, 0.714 E3-ClearScope, 0.667 E5-THEIA, 0.438 E5-CADETS, 0.667 E5-ClearScope, 0.579 OpTC. Summary graphs name nodes and edges (Table IX: 10 to 77 nodes). Hardware: 20-core Xeon Silver 4210, 64 GB. New benign software caused false alarms; model "should be regularly updated". Code: https://github.com/ProvenanceAnalytics/kairos
- MAGIC full text, https://arxiv.org/html/2310.09831 (first 100,000 characters read). Trains on benign samples only (400 of 500 benign StreamSpot logs; 100 benign Unicorn Wget batches; earliest 80% of DARPA E3 entries). Table 3: precision/recall StreamSpot 99.41%/100.00%, Wget 98.02%/96.00%, E3 Trace 99.17%/99.98%, THEIA 98.23%/99.99%, CADETS 94.40%/99.77%; FPR 0.59%, 2.00%, 0.09%, 0.14%, 0.22%. Entity-level scores name flagged nodes. KNN outlier step took 13.8 minutes on 684,111 targets. Code: https://github.com/FDUDSDE/MAGIC
- Search hit (not yet opened): Bilot et al. USENIX Security 2025 page; PIDSMaker arXiv 2601.22983; "Where the Numbers Come From" arXiv 2609.33532; SPIDER (NeurIPS 2026 poster 151915); Clark (SecureComm 2025); APT-CGLP arXiv 2511.20290; ICML 2025 zhu25k.

Round 3 (critiques, newer systems):
- Bilot et al., USENIX Security 2025, https://www.usenix.org/conference/usenixsecurity25/presentation/bilot (abstract page). Eight detectors re-implemented in one framework; nine shortcomings (not named in abstract); systems "not viable for practical deployment"; a simple neural network is state of the art on five of seven DARPA datasets.
- PIDSMaker, https://arxiv.org/abs/2601.22983 (abstract). Names "inconsistent preprocessing pipelines, non-standard dataset splits" and incompatible labels and metrics as the field's problems.
- PIDSMaker repo, https://github.com/ubc-provenance/PIDSMaker (repo front page). Licence shown: Apache-2.0. Implements Velox, Orthrus, OCR-APT, R-Caid, Flash, Kairos, Magic, NodLink, ProGrapher, ThreaTrace, ShadeWatcher. README says a 32 GB laptop is fine for most datasets and macOS Apple Silicon is supported (CPU only). README says the SPIDER encoder comes "with pretrained weights". No trained checkpoints stated for the other systems.
- "Where the Numbers Come From", Moon, Kim, Pyeon, https://arxiv.org/abs/2609.33532 (abstract, submitted 27 Sep 2026). ThreaTrace's precision of 0.938 counts neighbours of attack nodes as hits; only 7 of its 994 alarms carry an attack label. Removing checkpoint selection that used test labels lowers attack detection precision by 0.16 to 0.33. Nine released implementations audited, four run.
- SPIDER, NeurIPS 2026 poster, https://neurips.cc/virtual/2026/poster/151915 (abstract). Bilot, Han, Pasquier. A 5.2M-parameter text-only encoder of OS entities (process, file names), distilled from provenance graphs; "a single checkpoint" used as a drop-in part inside four existing detectors. It is an embedding layer, not a detector, and the detector around it is still trained. Numbers not on the page.

Round 4 (licences opened through the GitHub API on 2026-12-01; critique full text):
- LICENSE files: FDUDSDE/MAGIC = MIT (LICENSE file read). threaTrace-detector/threaTrace = MIT (LICENSE read). jun-zeng/ShadeWatcher = GPL-3.0 (LICENSE.md read). ubc-provenance/PIDSMaker = Apache-2.0 (LICENSE read). ubc-provenance/orthrus = Apache-2.0 (API field only). Kairos (ProvenanceAnalytics/kairos now redirects to ubc-provenance/kairos) = NO licence file. crimson-unicorn/core = NO licence file; sibling repos crimson-unicorn/parsers and /modeler = GPL-2.0 (API field). DART-Laboratory/Flash-IDS = NO licence file. No licence means no permission to reuse.
- "Where the Numbers Come From" full text, https://arxiv.org/html/2609.33532v1 (first 100,000 characters). Per detector: ThreaTrace strict precision on CADETS 0.0070 (7 of 994) against 0.938 with neighbour credit. MAGIC: threshold taken from the test precision-recall curve; training data include events after the test window; released CADETS output scores precision 0.944 under ThreaTrace labels but below 0.001 under Orthrus labels. Flash: released CADETS weights give 0.928 native precision but 20 true positives in 19,774 alerts under strict scoring (0.0010). Kairos: hard-coded per-day cutoffs of undocumented origin ("opaque"). Orthrus and Velox: checkpoints chosen with test metrics; Orthrus CADETS E3 mean ADP falls from 0.526 to 0.280 without it. Six "STRICT" reporting rules proposed (strict labels, top-B budgets, replicated runs, independent selection, chronological splits, transparent scores). This is a 2026 preprint; peer review status not verified.
- ShadeWatcher numbers seen only in a search summary of the authors' slides (https://jun-zeng.github.io/file/shadewatcher_slide.pdf): NOT VERIFIED, not used.

Round 5 (Flash; first Q2/Q3 sources):
- Flash paper PDF, https://dartlab.org/assets/pdf/flash.pdf (text extracted locally; key lines read). Word2Vec semantic encoder + GNN + lightweight classifier that "learn[s] benign node behaviors"; datasets DARPA E3, DARPA OpTC, StreamSpot, Unicorn; node-level alerts joined into "Attack Evolution Graphs"; code https://github.com/DART-Laboratory/Flash-IDS (no licence file).
- "Talk like a Graph", Fatemi, Halcrow, Perozzi, https://arxiv.org/abs/2310.04560 (abstract). The right text encoding lifts graph-task accuracy by 4.8% to 61.8% depending on task.
- NLGraph, Wang et al., NeurIPS 2023 spotlight, https://arxiv.org/abs/2305.10037 (abstract). 29,370 problems, eight tasks; prompting gains shrink on harder problems; models "brittle" to spurious correlations.
- GrAlgoBench, Zhang et al., https://arxiv.org/html/2602.06319 (first 100,000 characters; Feb 2026 preprint). Graphs of 8 to 160 nodes given as text. "most models achieve less than 50% accuracy once the graph size surpasses 120 nodes". Qwen3-32B: 87.0% at 31-50 nodes, 59.0% at 81-120, 47.0% at 121-160. Edge list vs adjacency list vs table: performance "largely independent of input format". Models tested include GPT-OSS-20B and Qwen3 series. With code execution the tasks reach near 100% (authors' remark).
- GraphNIAH, Tran and Saparov, https://arxiv.org/abs/2610.41704 (abstract, 30 Oct 2026). Real citation subgraphs in a long context. At question depths 16 and 32, GPT-5.6 and Qwen3.5 models answer yes/no reachability about as well as chance, mostly by saying NO. Models stop searching although "every fact they need is in the context".
- MMGO-Bench, Samizadeh and Julius, NeurIPS 2026 page https://neurips.cc/virtual/2026/168490 (abstract). Weighted shortest path from graph images; Gemma 3 4B, Qwen2.5-VL 7B, LLaVA, MiniCPM-V, Claude Haiku. Path accuracy 38.3% on easy graphs, 12.8% on hard. Layout alone moves path accuracy by up to 16.9 points on the same graph. Adding a complete text edge list roughly doubles accuracy.
- GraphVista ("See or Say Graphs"), Han et al., https://arxiv.org/abs/2510.16769 (abstract). Routes a question to text or to a picture of a retrieved subgraph; claims graphs "up to 200x larger" than earlier benchmarks; training need not stated.

Round 6:
- Flash Table 2 (same PDF): Flash (GNN + XGBoost) precision/recall: Cadets E3 0.95/0.99, Trace E3 0.95/0.99, Theia E3 0.93/0.99, Fivedirections E3 0.70/0.93, OpTC attacks 0.90-0.94 / 0.92-0.93. Hardware: 8 vCPUs, 80 GB RAM, RTX2080 GPU. The E3 labels are ThreaTrace's (which the 2026 audit says credit neighbours).
- VisionGraph, Li et al., https://arxiv.org/html/2405.04950v1 (full text). Pictures drawn with NetworkX; connectivity graphs 5-10 / 11-25 / 26-35 nodes. GPT-4V zero-shot connectivity 69.64 / 42.86 / 17.65 %. Gemini zero-shot 69.64 / 56.63 / 47.06 %. Shortest path (5-20 nodes): GPT-4V zero-shot 6.90 / 0.00 %, most open models 0.00. Authors: all models have weak perception of edges. No same-graph text comparison in this paper. (Yes/no connectivity has a 50% chance level; that remark is ours.)
- VisGraphVar, Chacon Sartori et al., https://arxiv.org/html/2411.14832v1 (first 100,000 characters). 990 pictures, at most 30 nodes; six vision models incl. GPT-4o, Claude-3.5-Sonnet, Qwen-2-VL-72B. Layout changes scores (Claude spectral layout node/edge detection 48.82%). Conclusion: detection, reasoning and matching "need significant improvement".
- Search hits not yet opened: GITA (arXiv 2402.02130, NeurIPS 2024); ANANKE 2509.01271; SHIELD 2502.02342; OCR-APT 2510.15188; PROVSEEK 2508.21323; Auto-Prov 2603.17100; "Know the Normal, Track the Attack" 2609.36494; graph foundation models GraphBFF 2602.04768, 2604.06391, GraphPFN 2509.21489, GIT (ICML 2025), SCR.

Round 7:
- GITA / GVLQA, Wei et al., NeurIPS 2024, https://arxiv.org/html/2402.02130v5 (first 100,000 characters). Same graphs given as text, as picture, or both; average about 25 nodes for connectivity. Zero-shot, Table 1: text-only GPT-4 Turbo connectivity 76.70%, shortest path 35.35%; picture-only (GITA-ZS vision-only) connectivity 57.76%, shortest path 4.88%; picture + text 82.58% and 37.69%. Text-only 7B models (LLaMA2-7B, Vicuna-7B) score 50.06% on connectivity and 0.00 on shortest path. Picture-only beats text on 2 of 7 tasks (cycle, bipartite matching). Large real graphs had to be cut to 2-hop subgraphs.
- "Talk like a Graph" full text, https://arxiv.org/html/2310.04560 . PaLM models, graphs of 5 to 20 nodes only. Zero-shot PaLM 62B: edge existence 44.5%, connected nodes 14.7%, cycle check 76.0%. "Incident" encoding (each node followed by its neighbour list) is best for most prompts: connected nodes 53.8% against 19.8% for adjacency (edge-pair) encoding. No model beat the majority baseline on edge existence. Old models (2023); numbers do not transfer to current models.
- ANANKE, https://arxiv.org/abs/2509.01271 (abstract). LLM + retrieval over a threat knowledge base rebuilds attack stories from logs; 15 scenarios; TPR 97.1%, FPR 0.2% (abstract); LLM and input format not stated on the page.
- ANCHOR ("Know the Normal, Track the Attack"), https://arxiv.org/abs/2609.36494 (abstract, 29 Sep 2026). LLM investigator works on evidence queues produced by a trained detector, with a carried "Attack-Tracking Cache"; six DARPA TC datasets; "dollar-level API cost" per audit day; no exact figures on the page.
- PROVSEEK, https://arxiv.org/abs/2508.21323 (abstract). LLM agent that writes queries against a provenance database instead of reading the whole graph; "without task-specific training data"; 50x larger database costs 1.42x tokens.

Round 8:
- GrAlgoBench per-model table (same URL, second read; cons@k = majority-vote accuracy / pass@k, averaged over task categories). GPT-OSS-20B: 0.49/0.68 at 31-50 nodes; 0.38/0.49 at 51-80; 0.28/0.43 at 81-120; 0.14/0.24 at 121-160. Qwen3-8B: 0.63/0.87 at 31-50; 0.27/0.58 at 51-80 (not reported above 80). Gemini-2.5-pro: 0.45/0.61 at 81-120; 0.36/0.50 at 121-160. Tasks are algorithm problems (triangles, distance-k, MST, path sums), harder than a yes/no reachability question. With code execution, Table 4 shows 96.0-100.0 on several entries. The fetch tool noted the Qwen3-8B and Qwen3-32B rows at 31-50 nodes are identical in its reading: possible transcription error, treat as NOT VERIFIED.
- CaMeL, Debenedetti et al. (Google, Google DeepMind, ETH), https://arxiv.org/abs/2503.18813 (abstract). "explicitly extracts the control and data flows from the (trusted) query"; 77% of AgentDojo tasks solved with provable security against 84% undefended. Code: https://github.com/google-research/camel-prompt-injection
- FIDES, Costa et al. (Microsoft), https://arxiv.org/abs/2505.23643 (abstract). Tracks confidentiality and integrity labels; "deterministically enforces security policies"; no numbers in the abstract; tutorial at github.com/microsoft/fides.
- "Can CaMeLs Talk?", Peters-Gill et al., https://arxiv.org/abs/2610.05640 (abstract, 5 Oct 2026). CaMeL's guarantees do not compose when agents call agents; multi-CaMeL keeps provenance across agent boundaries with a separate data channel; attack success 0.0% (multi-CaMeL), 0.2% (per-agent CaMeL), 12.9% (none).
- Search hits not yet opened: SafeFlow 2607.25255; NeuroTaint 2604.23374; APPA 2607.24625; TaintCTL (github.com/jokfa/taintctl).

Round 9:
- CaMeL full text, https://arxiv.org/html/2503.18813 (first 100,000 characters). A privileged LLM writes Python-like code from the user's request only. A custom interpreter (code, not a model) runs it, keeps a dependency graph of variables and capability tags (provenance, allowed readers), and checks policies before each tool call. A quarantined LLM with no tools parses untrusted data into a fixed schema. Limits stated: side channels; tasks where untrusted data decides the action cannot be done; about 2.82x input tokens.
- SafeFlow, Dai et al., https://arxiv.org/abs/2607.25255 (abstract, Jul 2026). "structured semantic taints" on root requests, propagated "through a dynamic collaboration graph" of agents; no numbers in abstract; builder (model or code) not stated.
- NeuroTaint, Cai et al., https://arxiv.org/abs/2604.23374 (abstract, Apr 2026). Offline auditor; builds provenance using "semantic evidence, causal reasoning" (so partly model-based; not confirmed); own 400-scenario TaintBench; says it "substantially outperforms FIDES"; the F1 figures seen in a search summary are NOT VERIFIED.
- Licences opened (GitHub API, LICENSE file text read): google-research/camel-prompt-injection Apache-2.0; microsoft/fides MIT; DeepGraphLearning/ULTRA MIT; DeepGraphLearning/GraphAny MIT; microsoft/graphrag MIT; JoKFA/TaintCTL MIT; google-research/talk-like-a-graph Apache-2.0; Arthur-Heng/NLGraph MIT; HKUDS/OpenGraph Apache-2.0; XiaoxinHe/G-Retriever MIT. NO licence file: WEIYanbin1999/GITA, HKUDS/AnyGraph.

Round 10:
- ULTRA README, https://github.com/DeepGraphLearning/ULTRA (MIT). Pre-trained checkpoints in the repo (about 168k parameters, about 2 MB); zero-shot on a new graph with new relation types; runs on CPU incl. Apple M1/M2 (README). But its task is knowledge-graph link prediction: it scores which missing edge is likely. Output is scores and rankings, no paths or explanations.
- GraphAny README, https://github.com/DeepGraphLearning/GraphAny (MIT). Pre-trained checkpoints; task is node classification on any graph; tested on M1 CPU. Custom loader takes labels and train masks, so it appears to need some labelled nodes on the new graph (not stated outright).
- GraphBFF, https://arxiv.org/abs/2602.04768 (abstract). Billion-parameter graph transformer; node and link classification/regression; release of weights not stated.
- FIDES full text, https://arxiv.org/html/2505.23643 (first 100,000 characters). Labels = integrity (trusted/untrusted) x confidentiality (set of allowed readers), attached to tool results, messages and variables. Deterministic code assigns and joins labels; a policy engine checks each tool call. AgentDojo, gpt-4o, 949 attacks: basic planner 163 successful injections without policy checks; Fides with checks 1. Limits: only tool calls are checked; implicit leaks not covered; labels assumed reliable.
- Flowchart benchmarks seen in search only (FlowCE 2406.10057, FlowVQA 2406.19237, FlowLearn 2407.05183): NOT opened unless listed below.

Round 11:
- FlowVQA, https://arxiv.org/html/2406.19237v2 (full text). Best overall 68.42% (GPT-4V). Accuracy by flowchart size, averaged over models: 51.73% (0-8 nodes) down to 38.99% (35-44 nodes). Bottom-up drawings score lower than top-down.
- EstGraph, Maurya and Liu, ACL 2026, https://aclanthology.org/2026.acl-long.1846.pdf (PDF text extracted locally; introduction read). Edge list to neighbour list conversion: "all LLM models start to miss existing edges or hallucinate new edges" as size grows. Counts are in Figure 1 (plot), not read.
- Local check: `ollama list` and `sysctl` run (no model run). Apple M1 Max, 34359738368 bytes of memory; seven models installed (sizes in Q5).

---

## Spot-check by the main session (2026-12-01, pages re-opened independently)

- GITA (arXiv 2402.02130v5), Table 1, zero-shot, Connect: 57.76 (vision-only), 82.58 (vision + text) CONFIRMED. **Correction:** 76.70 is GPT-4 Turbo as a text-only baseline, not a GITA text-only variant. The "about 25 nodes" size was not confirmed (appendix read only as a summary).
- Bilot et al., USENIX Security 2025: "we show that these systems are not viable for practical deployment." CONFIRMED.
- arXiv 2609.33532, "Where the Numbers Come From: Auditing Evaluation in Provenance-Based Intrusion Detection": ThreaTrace 0.938 precision with neighbourhood credit, 7 of 994 alarms carrying its own attack label CONFIRMED. **Wording:** the abstract does not say "inflated"; it says the findings "qualify claims" of the inspected implementations. The Flash and MAGIC details were not re-checked.
- CaMeL (arXiv 2503.18813, title "Defeating Prompt Injections by Design"): flows extracted from the trusted query by a system layer around the LLM CONFIRMED; repo licence Apache-2.0 CONFIRMED.
- MMGO-Bench (NeurIPS 2026 MATH-AI workshop poster): 38.3% easy / 12.8% hard path accuracy, 16.9 points from layout, text edge list about doubles aggregate accuracy, models include Gemma 3 4B and Qwen2.5-VL 7B CONFIRMED (abstract only; a workshop poster).
- Not re-checked by us: GrAlgoBench per-size numbers, GraphNIAH, EstGraph, FlowVQA, FIDES, "Can CaMeLs Talk?", licences other than CaMeL.
