# COMPSAC 2027: which track, and which Kavach story

Written 7 December 2026. I read the call pages of all 64 COMPSAC 2027 tracks (official site, fetched the same day).
Nothing in the paper was changed. The pick is yours; my recommendation is in section 4.

## 1. Rules that apply to every track

| What | Fact |
|---|---|
| Conference | Tokyo, 13–16 July 2027. Theme: "Trusted Agentic Ecosystems Engineering for Autonomous Intelligence". |
| Main-track papers (symposia) | due **31 Jan 2027**, decision 7 Apr. Full 10 pp, short 6 pp, both including references (+2 paid pages at $125 each). |
| Workshop papers | due **15 Apr 2027**, decision 1 May. 6 pp. |
| Camera-ready | 1 Jun 2027. At least one author registers and presents in person. |
| Review | Double-blind: no names, no repo links, own earlier work cited in the third person. |
| AI use | Must be disclosed in the acknowledgments: which tool, which sections, how much. |
| Parallel submission | Not allowed. So: main track first, and a workshop only after a "no" on 7 April. |

## 2. Tracks that fit Kavach (read in full)

| Track | Type, pages, due | What it asks for, in its own words | Fit for Kavach |
|---|---|---|---|
| **SEPT**: Security, Privacy & Trust symposium | full 10 / short 6, 31 Jan | "original research papers and industrial experience reports", naming "autonomous AI agents" and "innovative defense mechanisms" | **Best topical fit.** In 2026 it took measurement papers ("we measured X and here is where it breaks") as full papers. Reviewers are security people, so they will judge the catch rates as a defence. |
| **ITiP**: IT in Practice symposium | regular / short, 31 Jan | "AI coding assistants", "human oversight and escalation", "prompt injection"; "negative results and deployments that fell short, are particularly encouraged" | **Best fit for an honest lessons-learned story.** Small track (4 full + 5 short in 2026). Good papers are recommended to *IEEE IT Professional*. |
| **AAI**: Applied AI symposium | full / short, 31 Jan | "Generative AI, Chatbots, and Guardrails", "AI Security, Safety, and Robustness", "Case Studies, Lessons Learned" | Possible, with a "rules vs LLM judges" story. Kavach uses no AI, so it would be an outlier here. Also feeds *IT Professional*. |
| **SETA**: Software Engineering symposium | full 10, 31 Jan | "break new ground", "substantial support for their results" | Weak: only if framed as an empirical SE study of coding-agent tooling. |
| **Industry** symposium | 31 Jan | industry adoption of agentic AI, "Operational and Security Risks" | Weak: we have no company deployment. |
| **STPSA** workshop (21st) | 6 pp, 15 Apr | "Agentic AI for secure ... software applications", "Experience Reports and Case Studies" | **Best workshop fallback.** |
| **NETSAP** workshop (17th, Japanese organisers) | 6 pp, 15 Apr | lists "Prompt Injection, Tool Abuse and Agent Sandboxing" and "Accountability, Auditing and Human Oversight of Autonomous Systems" as topics | **Strong workshop fallback.** Its 2027 call now covers agents directly (our 6 Dec notes said "partial fit"; that is out of date). |
| **AIML** workshop (10th) | 6 pp, 15 Apr | "AI agent security", "AI red teaming", "Runtime monitoring, continuous assurance" | Good workshop fallback. |
| **SRS**: Student Research Symposium | 4 pp, main deadline | work in progress; the first author must be a student; it must cover topic, current approaches, method, evaluation plan, results so far, contributions | Open to us (first author a student). Low bar, small paper. The page asks for author names but also says double-blind; ask the chairs which applies. |

## 3. Tracks ruled out

- **STC** (thesis in 4 minutes): only for Master's or PhD students who have submitted a thesis. We are undergraduates.
- **RPE** (projects exhibition): needs a project funded through a competitive call.
- **JC/CJ**: needs a paper already published in a journal.
- **Fast Abstracts** (2 pp): eligible, but too small to carry the results.
- **AIFC**: AI for forensics and threat detection, not guarding agents.
- **SAPSE, SDIM, TrustDIA, BEST, BlockDLT**: processes, identity and blockchain.
- **TA²-IoT, RAISCity, SESS, ASYS, Q-TRUST**: IoT, smart cities, robots and quantum.
- **Off topic**: CAP, CELT, DGH, DMA, DSAT, EATA, HCSC, NCIW, QSA, ADMNET, AVKMT, CDS, DADA, DBDM, DDS-BDAF, DIGI-HEALTH, Doc2KG, eHealth-IoT, ESAS, ICT4SMARTGRID, ISHSW, ITA, LArc, MediComp, MET, MVDA, OER, QUORS, SCA, STA, TADM, TSMT, TrustGen-Vision and IMUSAP. They cover health, grid, music, agriculture, chips, education, data and testing.
- **Hackathon, Mentorium, and the keynote pages** are not paper tracks.

## 4. Three ways to tell the Kavach story

Every story uses only results we already have or can measure before 31 Jan. The frozen locked-half run is still `\final{}` in the current draft. Stories A and C need it; story B needs it least.

**A. SEPT, full paper: a measurement study.** Working title: "What Do Public Detection Rules See at an AI Agent's Tool Hook?"
- What rules taken from gitleaks, Sigma and ATT&CK catch at the hook, and what they cost honest work.
- Evidence: Atomic Red Team (155/477 caught, nearly all as asks), honest-block rates, 13 AI monitors and a sandbox as baselines.
- Strongest topical fit, and the shape SEPT accepted in 2026.
- Risk: security reviewers may read 32.5%, mostly asks, as a weak defence unless the measurement framing is strict.

**B. ITiP, regular paper: lessons from building a rules-only guard.** Working title: "Guarding AI Coding Agents with Rules: Lessons from Building and Breaking One".
- The story runs prototype → audit → rebuild → what failed. Each lesson is backed by one number:
  - session memory is both the main source of catches and of false alarms (8.2% → 1.8% honest blocks, catches lost);
  - a shared map hid 129 target calls;
  - job cards, rule-made or AI-written, do not separate honest from attack runs;
  - asks cost the person, not the attacker.
- The track asks for exactly these negative results. It depends least on the frozen run.
- Risk: a small track with few slots.

**C. AAI, full paper: rules vs LLM judges.** Working title: "Deterministic Guardrails for Coding Agents: Where Rules Beat and Lose to AI Monitors".
- Head to head on the same data: our rules vs 13 AI monitors, plus cost, explainability and steerability.
- Fits the "Guardrails" topic.
- Risk: it needs a clean comparison on the frozen run, and the audience prefers AI-based methods.

**Fallback for any story:** after a "no" on 7 April, cut it to 6 pages for STPSA or NETSAP (15 April). SRS is a 4-page option on its own if we want a safe first publication instead.

**My recommendation: A (SEPT).** It is the strongest fit in topic, and the earlier draft already shows the evidence carries a 10-page measurement paper. Choose **B (ITiP)** instead if the frozen run cannot be finished and checked by mid-January, or if you want the honest failures to be the headline rather than a section.
