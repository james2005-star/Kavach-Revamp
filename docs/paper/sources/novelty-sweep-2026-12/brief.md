# Reading brief (related-work sweep; RESEARCH ONLY, no code or git changes)

You are one of several readers. Your job: open each paper in your list and write ONE accurate row per paper. Be sceptical: the goal is to find prior work that lets a reviewer say "this has been done". Never invent anything.

## The project being checked (Kavach)
A security system for teams of AI coding agents (main agent + sub-agents with shell, file, web, MCP tools). Parts: (1) an inline hook that holds every action before it runs; (2) rule-based "ministers", each judging one action, no model in the decision, every rule traced to a public source (MITRE ATT&CK, ATLAS, CWE, Sigma, gitleaks), each rule tested against its nearest harmless look-alike ("twin"); (3) a "Mapper" that builds a live session map (provenance-style graph) across all agents: agents and who spawned whom, files, hosts, commands; read/wrote/ran/sent/fetched/spawned edges; validated on ~9,900 real recorded coding-agent sessions; (4) a planned "context minister" matching a few MITRE-stated attack patterns on that map, including patterns whose steps are done by different agents; (5) a knowledge graph of MITRE techniques and attack chains.

## Claims to attack
- C1. Deterministic (no model in the decision), source-traced pattern matching on a provenance-style session graph for LLM agents, done INLINE (before the action runs), not after the fact.
- C2. Attack patterns whose steps span SEVERAL AGENTS (split/distributed attack), matched through shared files / content / spawn links on one map. (Also: "no published machine-readable multi-agent attack pattern exists".)
- C3. A session map (provenance graph) built for MULTI-AGENT CODING-agent sessions from hook events, validated at scale on real sessions, with measured egress-reading accuracy.
- C4. A rules-only agent guard whose every rule cites a public security source, with per-rule nearest-benign "twin" tests.
- C5. Negative results: per-action guards cannot separate split attacks from honest work; catalogue lookup fails; small local models cannot read the session map.
- C6. The combination: inline stopping + whole-team (multi-agent) context in one system for coding agents.

## How to read
- Load tools with ToolSearch: `select:mcp__ca5eba75-1e3a-4499-92e9-531ca25cfe5e__answer_pdf_queries,mcp__ca5eba75-1e3a-4499-92e9-531ca25cfe5e__get_paper_content,WebFetch`. `answer_pdf_queries` takes an arXiv id and questions and returns real page text (best; batch all questions for a paper in ONE call). `WebFetch https://arxiv.org/abs/<id>` gives title/authors/date/comments (it paraphrases abstracts).
- Papers marked * in your list: BODY READ required (use answer_pdf_queries with targeted questions). Others: abstract at minimum; read the body if the judgement on C2 or C6 depends on it.
- For every paper ask at least: Is the decision made before the action runs (inline block) or after (detect/audit)? Is a model (LLM/GNN/classifier) in the decision path, or rules only? Is there a cross-step graph / provenance / taint state? Is it multi-agent (do patterns or flows cross agent boundaries; sub-agents; shared files)? Is it about coding agents with real shell/file tools? What data was it evaluated on (names, sizes, benign false-positive rate)? Is code/data released and under what licence? Are rules tied to public sources (ATT&CK/ATLAS/CWE/Sigma)?

## Output: write to the file named in your task (markdown), appending after EVERY paper so nothing is lost. One block per paper, exactly:

### <arXiv id> <short name>
- Citation (as shown on the page): authors, title, arXiv id, date, venue/comments line if any.
- URL:
- Read level: "abstract only" or "body read"
- What it does (1-2 sentences):
- Inline block or after-the-fact? Model in decision path? Multi-agent? Coding agents / real tools?
- Evaluation data, benign FPR, code/data + licence (say "not stated" if not found):
- C1: does this / partly (say which part) / does not (say what differs) / not touched. Quote (UNDER 15 WORDS, copied exactly from the page text you saw) + section or page.
- C2: same format
- C3: same
- C4: same
- C5: same
- C6: same
- Threat level to Kavach novelty: high / medium / low, one sentence why.
- Baseline/benchmark value: is there a dataset, benchmark or tool here Kavach should compare against?

Rules: quotes must be exact text you actually saw in tool output, under 15 words; if you only have a paraphrase say "paraphrase". If a page will not open, write "COULD NOT OPEN" and move on; do not judge it. Do not use your memory of a paper instead of opening it. Do not search for additional papers unless a paper you read cites a clearly more threatening system by name; then list it under a final "## Leads (not opened)" heading. Do not write anything outside your output file. Your final message: 10 lines max naming the highest-threat papers and why.
