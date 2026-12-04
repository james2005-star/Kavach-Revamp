# Design analysis versus measurement: what the evidence says

**Checked on:** 2026-12-04. **For:** the COMPSAC 2027 paper (due 31 Jan 2027).
**Why this exists:** the guide says papers built mainly on design analysis are a weak way to do research. The owner disagrees. This file collects real, checked evidence on both sides, so the two can talk it through.

How things were checked:
- Every paper below was looked up in OpenAlex (title, authors, year, venue) and, for preprints, on the arXiv listing. Where we also opened the paper itself, the row says "read at source".
- **Citation counts are OpenAlex counts on 2026-12-04.** Google Scholar counts are usually higher, and were not checked. OpenAlex is known to undercount old papers (for example, Thompson 1984 shows 855).
- Quotes are short and copied from the source we opened. Anything we could not check is marked **UNVERIFIED**.
- No public peer reviews were found for any paper below. Where the brief asked "why was it accepted", we give what we could check instead: awards, the venue's own call text and how widely the paper is cited.

---

## Short summary

1. **Design analysis is an accepted, respected kind of security research.** Some of the most cited security papers ever contain no measurements at all: Saltzer & Schroeder (1975), Lampson's confinement note (1973), Thompson's Turing lecture (1984), Clark & Wilson (1987), Hardy's "Confused Deputy" (1988), Abadi & Needham (1996). Clark & Wilson won an IEEE S&P **Test of Time award in 2026**. Bonneau et al. (S&P 2012) evaluated 35 password schemes by expert rating, not experiment, and also won a 2026 S&P Test of Time award. The newer agent-security work that shapes our field (Beurer-Kellner et al. 2025; Christodorescu et al. 2025) is also design analysis.
2. **The big venues say so in writing.** The IEEE S&P 2027 call accepts papers on "theory, design, implementation, analysis, verification, or empirical evaluation". S&P and USENIX Security both accept SoK papers judged on insight, not on new results. NSPW exists for new ideas whose results "should not be the focus".
3. **But the guide has a real point for one kind of claim.** When a paper says a defence *works* (it blocks attacks, it has few false alarms), the security-methods literature says only measurement can back that. This literature includes Herley & van Oorschot (S&P 2017), Arp et al. (USENIX Security 2022), van der Kouwe et al. (EuroS&P 2019), Carlini et al. (2019) and Nasr et al. (2025). Herley & van Oorschot put the balance best: "Both theory and measurement are needed" (Takeaway T7). They add that untested theory is currently the bigger problem in security.
4. **COMPSAC 2027 publishes no rule about evaluation.** Its official pages give paper types and page limits (full paper 10 pages including references, short 6, fast abstract 2, industrial practice report 10). They give no review criteria for full papers. The closest software-engineering standard is the ACM SIGSOFT "Engineering Research" standard. It asks for **both** a conceptual evaluation and an empirical one. It also tells reviewers not to demand a large experiment from a very new design with a strong conceptual argument.
5. **What this means for Kavach:** we do not have to pick a side. Kavach has both kinds of evidence. Strong papers (CaMeL, Capsicum, seL4) keep the two kinds apart and label each claim with the kind of evidence behind it. They state their assumptions, and they measure only what can be measured. Section 5 gives a concrete plan.

**Five strongest examples for the discussion with the guide:**
1. Saltzer & Schroeder 1975: design principles with no measurement. They say themselves the principles are "warnings", not rules. 3,170 citations.
2. Clark & Wilson, IEEE S&P 1987: a pure design argument. It won the S&P Test of Time award in 2026.
3. Bonneau, Herley, van Oorschot & Stajano, IEEE S&P 2012: a qualitative, expert-rated evaluation framework, with its limits stated honestly. It won the S&P Test of Time award in 2026.
4. Beurer-Kellner et al. 2025: the closest thing to our own field. It gives six design patterns and ten case studies, with no experiments, and has 200 citations in 18 months.
5. Herley & van Oorschot, IEEE S&P 2017: the fairest single source on the debate. It warns against untested claims. It also warns against forcing numbers where no meaningful metric exists.

---

## 1. Respected papers whose main contribution is design analysis

Kinds of evidence used below: **design argument** (reasoning from principles), **case study** (one or more real incidents or systems, described rather than measured), **formal reasoning** (a model or proof), **worked example** (a small illustrative scenario).

### 1.1 Classic papers

| # | Paper | Venue, year | Citations (OpenAlex, 2026-12-04) | Kind of evidence | How it states its limits | Why respected (checked) |
|---|---|---|---|---|---|---|
| 1 | J. H. Saltzer, M. D. Schroeder, "The Protection of Information in Computer Systems", *Proc. IEEE* 63(9):1278–1308. doi:10.1109/PROC.1975.9939 | Proceedings of the IEEE, 1975 | 3,170 | Design argument and worked examples. Eight design principles (fail-safe defaults, least privilege, complete mediation and others). No measurement. | Right after the eight principles: "these principles do not represent absolute rules--they serve best as warnings." It also says no complete method for building large secure systems exists yet. (Read at source: MIT web copy.) | One of the most cited papers in security. It is still the standard source for "least privilege" and "fail-safe defaults". |
| 2 | B. W. Lampson, "A Note on the Confinement Problem", *CACM* 16(10):613–615. doi:10.1145/362375.362389 | Communications of the ACM, 1973 | 1,702 | Worked examples and informal reasoning. It defines the confinement problem and covert channels. | Abstract: necessary conditions for a solution "are stated and informally justified". The paper is open that its examples only "attempt" to mark out the problem. (Abstract via OpenAlex.) | It introduced the idea of covert channels. Three pages long. |
| 3 | D. E. Denning, "A Lattice Model of Secure Information Flow", *CACM*. doi:10.1145/360051.360056 | Communications of the ACM, 1976 | 2,336 | Formal reasoning: a mathematical model. No experiments. | Limits not checked at source (abstract only). | The basis for information-flow control. CaMeL and FIDES-style agent defences build on this line of work. |
| 4 | J. H. Saltzer, D. P. Reed, D. D. Clark, "End-to-End Arguments in System Design", *ACM TOCS* 2(4):277–288. doi:10.1145/357401.357402 | ACM Transactions on Computer Systems, 1984 | 1,865 | Design argument with worked examples ("careful file transfer", encryption, duplicate messages). | It treats the argument as a judgement call. Where to put reliability is "an engineering tradeoff based on performance". Using the argument "sometimes requires subtlety of analysis". (Read at source: MIT copy.) | It shaped how the Internet was designed. It is often cited as a model of a pure design paper. |
| 5 | K. Thompson, "Reflections on Trusting Trust", *CACM* 27(8):761–763. doi:10.1145/358198.358210 | Communications of the ACM, 1984 (Turing Award lecture) | 855 | One worked example: a compiler Trojan horse, presented "in three stages". | It draws the lesson as a moral rather than a measured result: "You can't trust code that you did not totally create yourself." (Read at source: scanned copy; the header says "Turing Award Lecture".) | Turing Award lecture. It is the founding text on supply-chain trust. |
| 6 | D. D. Clark, D. R. Wilson, "A Comparison of Commercial and Military Computer Security Policies", IEEE S&P 1987, p. 184. doi:10.1109/SP.1987.10001 | IEEE S&P, 1987 | 1,345 | Design argument. It compares two policy models and argues that a lattice model is not enough for integrity. | Limits not checked at source (abstract only). | **IEEE S&P Test of Time award (listed on the S&P 2026 awards page), "for its fundamental and lasting impact in the area of security policies".** Read at source: sp2026.ieee-security.org/awards_tot.html. |
| 7 | N. Hardy, "The Confused Deputy (or why capabilities might have been invented)", *ACM SIGOPS Operating Systems Review* 22(4):36–38. doi:10.1145/54289.871709 | ACM SIGOPS OSR, 1988 | 562 | One real case study, which it calls a "nearly true story" from Tymshare: a compiler that held two authorities overwrote the billing file. No measurement. | It openly says inessential details were changed. It argues from one incident to a general lesson about ambient authority. (Read at source: author's web copy.) | It is the standard name for this whole class of bug. **It is directly relevant to Kavach**, because an agent that acts on injected text is a confused deputy. |
| 8 | R. Anderson, "Why Cryptosystems Fail", ACM CCS 1993, pp. 215–227. doi:10.1145/168588.168615 | ACM CCS (1st), 1993 | 268 | Qualitative case studies of bank ATM fraud. Sources: interviews with former bank staff and criminals, victim statements and court cases, gathered while advising plaintiffs. No statistics. | It is open about where the evidence came from: work as expert advisers to plaintiffs in a 1992 class action. Its claim is a "paradigm shift" argument, not a measured rate. (Read at source: author's PDF.) | Widely cited for showing that real failures came from implementation and management, not from broken cryptography. |
| 9 | M. Abadi, R. Needham, "Prudent Engineering Practice for Cryptographic Protocols", *IEEE TSE* 22(1):6–15. doi:10.1109/32.481513 | IEEE Transactions on Software Engineering, 1996 | 507 | Design principles, each backed by "instructive examples from the literature" (published protocol flaws). | Its abstract states its limits plainly: the principles are "neither necessary nor sufficient for correctness", and they are "informal guidelines". (Abstract via OpenAlex.) | A model of how to argue for design rules from known failures. **It is the closest classic analogue to Kavach's rule derivations.** |
| 10 | J. Bonneau, C. Herley, P. C. van Oorschot, F. Stajano, "The Quest to Replace Passwords: A Framework for Comparative Evaluation of Web Authentication Schemes", IEEE S&P 2012. doi:10.1109/SP.2012.44 | IEEE S&P, 2012 | 1,447 | Qualitative evaluation: experts rated 35 schemes against 25 benefits. No user study and no experiment. | It is unusually honest. It warns there "will no doubt be errors in judgement in scoring". It describes its cross-checking method and refuses to give an overall score. It says the method, not the raw data, is the lasting value. (Read at source: Cambridge PDF.) | **IEEE S&P Test of Time award (S&P 2026 awards page), "for its lasting influence on research and systematization of knowledge in web authentication".** |

### 1.2 Recent papers, including agent security

| # | Paper | Venue, year | Citations (OpenAlex, 2026-12-04) | Kind of evidence | How it states its limits | Why respected (checked) |
|---|---|---|---|---|---|---|
| 11 | C. Herley, P. C. van Oorschot, "SoK: Science, Security and the Elusive Goal of Security as a Scientific Pursuit", IEEE S&P 2017, pp. 99–120. doi:10.1109/SP.2017.38 | IEEE S&P, 2017 | 128 | Reasoning from the history and philosophy of science. No experiments. | See Section 3. It is itself a design-analysis paper that argues for more testing. | Accepted as an SoK at S&P. It is the most cited methods essay on this exact question. |
| 12 | K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz, "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection", AISec 2023, pp. 79–90. doi:10.1145/3605764.3623985 ; arXiv:2302.12173 | ACM AISec workshop (at CCS), 2023 | 3,740 | Taxonomy plus demonstrations (case studies) on Bing Chat, code-completion engines and synthetic GPT-4 apps. The abstract gives no rates or numbers. | Limits not quoted (abstract only). | It founded the "indirect prompt injection" research line. It is by far the most cited paper here. Note: a search snippet says the ACM proceedings list Abdelnabi first; arXiv lists Greshake first. **UNVERIFIED** which order the ACM version uses (dblp blocked automated access). |
| 13 | L. Beurer-Kellner, B. Buesser, A.-M. Creţu, E. Debenedetti, D. Dobos, D. Fabian, M. Fischer, D. Froelicher, K. Grosse, D. Naeff, E. Ozoani, A. Paverd, et al., "Design Patterns for Securing LLM Agents against Prompt Injections", arXiv:2506.08837 (v3, 27 Jun 2025) | arXiv preprint (no venue line on arXiv) | 200 | Design argument. Six design patterns and ten case studies (for example an SQL agent, an email assistant and a software-engineering agent), each argued in words. No measurements. | It states that "securing general-purpose agents remains out of reach with current capabilities". It notes that some patterns do not stop injection in the user prompt, and it frames every pattern as a utility-versus-security trade-off. (Read at source: arXiv HTML. Two of these quotes came through the fetch tool's reading.) | Written by authors from several industry and academic labs. It received 200 citations in about 18 months, although it is only a preprint. |
| 14 | M. Christodorescu, E. Fernandes, A. Hooda, S. Jha, J. Rehberger, K. Chaudhuri, et al., "Systems Security Foundations for Agentic Computing", arXiv:2512.01295 (v2, 19 Feb 2026) | arXiv preprint | 41 | Analysis through classic systems-security principles, plus 11 case studies of real attacks reported by others. No experiments of its own. | No explicit "we do not claim" sentence was found in the first 100k characters we read. | Senior systems-security authors. It argues that agent security needs the systems view that AI-only work lacks. |
| — | Zhang et al., "AGATE: Provenance-Based Runtime Defense Against Compositional Attacks on LLM Agents", arXiv:2609.30830 | arXiv preprint, 2026 | (already in register as `zhang2026agate`) | A mix of design analysis and evaluation. | Its Figure 2 caption reads: "They present design analysis rather than an instrumented blocking result." (Quoted in docs/agate-for-context-minister-research.md:220.) | It is the owner's own example of honest labelling. |

**Notes on the brief's examples:**
- Agent-security SoK papers at S&P or USENIX could not be confirmed. OpenAlex shows several arXiv-only "SoK" preprints on agent security, for example arXiv:2512.06914 and arXiv:2609.00595. We did not open them, and none showed a peer-reviewed venue. **UNVERIFIED** as venue papers, so they are not used.
- The USENIX Security '27 call points to a list of example SoK papers at oaklandsok.github.io. We did not open it.

---

## 2. What venues officially accept

### 2.1 IEEE S&P 2027 (Montreal, 17–20 May 2027). Read at source: sp2027.ieee-security.org/cfpapers.html
- Scope: papers "may present advances in the theory, design, implementation, analysis, verification, or empirical evaluation and measurement of secure systems."
- Theory: theoretical papers "must make a convincing case for the relevance of their results to practice."
- SoK: it solicits SoK papers that "evaluate, systematize, and contextualize existing knowledge". Suitable SoKs give a new viewpoint, "support or challenge long-held beliefs ... with compelling evidence", or give a new taxonomy. SoKs are judged on "their treatment of existing work and value to the community, and not based on any new research results".
- Position or vision papers: not mentioned.
- Length: 13 pages of text plus up to 5 pages of references and appendices.

### 2.2 USENIX Security 2027 (Denver, 11–13 Aug 2027). Read at source: usenix.org/conference/usenixsecurity27/call-for-papers
- SoK: SoK papers must go "beyond simply summarizing previous research". They should examine existing approaches, "identify gaps and limitations, and offer insights".
- Evaluation: the call sets no rule that a paper must have experiments. Its open-science policy says "if possible, empirical studies should be reproducible". Every paper needs an Open Science appendix that lists its artifacts or explains why they cannot be shared.
- Position papers: not mentioned. Length: 13 pages of body text.

### 2.3 ACM CCS 2026 (the current published call). Read at source: sigsac.org/ccs/CCS2026/call-for/call-for-papers.html
- "CCS does not accept SoK or survey papers."
- Papers are judged on "importance to practical aspects ..., novelty, quality of execution, and presentation".
- Theory: same rule as S&P (it must show relevance to practice).
- Artifacts are **required** when a paper's contribution relies on "an implementation, experimental evaluation, system, tool, or dataset".
- ML-security track (this is the side the guide is on): "Papers that present collections of examples or trial-and-error probes, or approaches lacking methodical rigor, will be considered out of scope." The same paragraph also welcomes "principled defenses with clear justification", so a principled design argument is fine but loose examples are not.

### 2.4 NSPW 2026 (New Security Paradigms Workshop). Read at source: nspw.org/2026/cfp
- It exists for "work that challenges the dominant approaches". Regular papers "present a new approach (paradigm) to a security problem or critique existing approaches".
- On evidence, results are allowed, but "these results should not be the focus of the submission; instead, the change in approach should be the focus."

### 2.5 COMPSAC 2027: the venue that matters for us
Official pages read on 2026-12-04: the call for papers, the information-for-authors page and the SEPT symposium page. Also the COMPSAC wiki and the 2026 Fast Abstracts page. See also our earlier notes in docs/paper/compsac2027-call.md.

**Paper types and page limits (2027, official, information-for-authors page). All limits include figures, tables, appendices and references:**

| Type | Pages |
|---|---|
| Full conference paper | 10 (up to 2 more at $125 USD per page) |
| Journal-then-Conference (J/C) | 2 |
| Industrial Practice Report | 10 |
| Short paper | 6 |
| Workshop paper | 6 (up to 2 more paid) |
| Fast Abstract | 2 |
| Student Research Symposium | 4 |
| Research Projects Exhibition | 4 |

- Who may submit: "original, unpublished research work, as well as industrial practice reports". Formats: "long or short papers, posters, abstracts, and the unique J/C format".
- SEPT symposium (our best fit): it invites "original research papers and industrial experience reports". Its scope names "generative AI, large language models, autonomous AI agents".
- **On evaluation: none of the 2027 pages says anything about how full papers are judged.** They do not mention experiments, validation, empirical results or review criteria. The 2027 call page covers only format, plagiarism screening (IEEE CrossCheck) and IEEE publishing policy. Review is double-blind.
- The COMPSAC wiki (year not stated) says only the top 25–30% of submissions become full papers. It adds: "Good papers but slightly below the full-paper borderline may be accepted as short papers."
- Fast Abstracts (2026 page; no 2027 page was found): for "new ideas, work in progress, or opinions", "supported by initial results or proof of concept". They are judged on "creativity, importance in the field, technical skill, presentation quality".
- **Our reading (labelled as judgement):** because COMPSAC publishes no evaluation rule, reviewers will use their own field's norms. Most SEPT reviewers are likely from security and software engineering. The software-engineering norm is the SIGSOFT standard in Section 3.6.

---

## 3. The other side: when measurement is needed

### 3.1 Herley & van Oorschot, IEEE S&P 2017 (read at source: Carleton PDF)
This is the fairest single source on the debate, because it argues for both sides:
- **T2:** do not mix up deductive claims (true by design or proof) with inductive claims (true in the real world). Whether a real system meets a design's assumptions "is an empirical claim".
- **T3:** many defences are justified by claims that cannot be tested or that argue in a circle, "in place of evidence of efficacy". Claims about improved outcomes *can* be tested, but reliable measurement is rare.
- **T5:** take care that a wish for numbers does not hurt systems research. Do not "impose mandatory quantitative metrics where no such meaningful metrics are known".
- **T7 (the balance):** "Both theory and measurement are needed". Yet "theory that has not been tested by observation is currently a greater problem in security than measurement that fails to test theory".

### 3.2 Arp et al., "Dos and Don'ts of Machine Learning in Computer Security", USENIX Security 2022 (read at source: USENIX PDF)
- It lists ten pitfalls in how learning-based security systems are designed and evaluated. These include sampling bias, data snooping and the base-rate fallacy.
- In a study of 30 top-tier papers, "each paper suffers from at least three pitfalls".
- Relevance: it applies to Kavach's measured claims, not to its design. Kavach is rule-based, but its false-alarm and detection numbers still face base-rate and sampling-bias pitfalls. (This source is already in the register as `arp2022dosdonts`.)

### 3.3 van der Kouwe, Heiser, Andriesse, Bos, Giuffrida, "SoK: Benchmarking Flaws in Systems Security", IEEE EuroS&P 2019, pp. 310–325. doi:10.1109/EuroSP.2019.00031
- It names 22 benchmarking flaws and surveys 50 defence papers from top venues. Tier-1 papers had five flaws on average. Only one paper in the sample had none. (Abstract via OpenAlex.)
- Relevance: when a paper *does* measure, the measurement must be done well. A flawed benchmark is not automatically better than an honest design argument.

### 3.4 Defences must be tested against adaptive attackers
- **Carlini et al., "On Evaluating Adversarial Robustness", arXiv:1902.06705 (2019), 1,209 citations.** Most defence papers "are quickly shown to be incorrect". The authors blame weak security evaluations. (Abstract via OpenAlex. This is a living document, not a peer-reviewed paper.)
- **Nasr, Carlini, et al., "The Attacker Moves Second", arXiv:2510.09023 (2025), 252 citations.** Adaptive attacks bypassed 12 recent jailbreak and prompt-injection defences, with success rates above 90% for most, although "the majority of defenses originally reported near-zero attack success rates". (Read at source: arXiv PDF. The paper says "Preprint. Under review.")
- Relevance: this is the strongest point on the guide's side for our field. A low miss rate on a fixed attack set does not show robustness, and the design argument is what tells a reader *why* an adaptive attacker should still fail.

### 3.5 Other measurement-methods papers
- **Rossow et al., "Prudent Practices for Designing Malware Experiments", IEEE S&P 2012, pp. 65–79. doi:10.1109/SP.2012.14. 319 citations.** It studied 36 papers and found frequent shortcomings. For example, 71% did not describe the safety precautions they took. (Abstract via OpenAlex.)
- **Klees et al., "Evaluating Fuzz Testing", ACM CCS 2018, pp. 2123–2138. doi:10.1145/3243734.3243804. 957 citations.** It found problems in the evaluations of all 32 fuzzing papers it studied. (Abstract via OpenAlex.)

### 3.6 Reviewer guidelines
- **ACM SIGSOFT Empirical Standards, "Engineering Research (AKA Design Science)"** (Ralph et al., arXiv:2010.03525. Standard text read at source: github.com/acmsigsoft/EmpiricalStandards, docs/standards/EngineeringResearch.md, commit a207141). This is the most useful source for COMPSAC, because COMPSAC is a software-engineering conference.
  - **Essential (both kinds):**
    - The paper "conceptually evaluates the proposed artifact; discusses its strengths, weaknesses and limitations".
    - It also "empirically evaluates" the artifact. Allowed methods include case study, benchmarking and simulation, "or another method for which a clear and convincing rationale is provided".
    - It either compares against state-of-the-art alternatives or explains why that comparison is impractical.
  - **Antipattern (on the guide's side):** "evaluation using toy examples (sometimes misrepresented as 'case studies')".
  - **Invalid criticism (on the owner's side):** criticising a paper because it "does not report as ambitious an empirical study as other predominately empirical papers". The standard adds: "The more innovative the artifact and more comprehensive the conceptual evaluation, the less we should expect from the empirical study."
  - **Quality criterion:** "less innovative artifacts require more rigorous evaluations".
- **SIGPLAN Empirical Evaluation Checklist** (ad hoc committee: Blackburn, Hauswirth, Berger, Hicks). Read at source: sigplan.org/Resources/EmpiricalEvaluation. It is for both authors and reviewers. Its boxes "are not intended to require a binary 'yes/no' decision".
- No reviewer guideline from S&P, USENIX Security or COMPSAC itself was found.

### 3.7 A fair verdict: when design analysis is enough, and when it is not

**Design analysis is enough (and is the right evidence) when the claim is:**
- a principle, pattern or taxonomy (Saltzer & Schroeder, Abadi & Needham, Beurer-Kellner);
- that a class of attack is *structurally* impossible under stated assumptions. This is a deductive claim, and stating the assumptions is the honest part (Herley & van Oorschot T2);
- that a real problem exists, shown by a well-documented case (Hardy, Anderson, Greshake);
- a comparison along named criteria where no meaningful metric exists (Bonneau et al.; Herley & van Oorschot T5);
- made at a venue or in a paper type built for it (SoK, NSPW, fast abstract, position paper).

**Design analysis is not enough when the claim is:**
- that a defence *works* in practice: it blocks a stated share of attacks or has a low false-alarm rate. This is inductive and must be measured (Herley & van Oorschot T3 and T7);
- that the defence survives attackers who know the design. Only adaptive testing backs this (Carlini et al.; Nasr et al.);
- about cost or speed: overhead and latency;
- that it beats existing systems. This needs a comparison, or a stated reason why a comparison is impractical (SIGSOFT).

**Both sides agree on one thing:** say which kind of evidence backs each claim. AGATE's caption does exactly this. So do Bonneau et al. and CaMeL.

---

## 4. How strong papers combine design analysis and measurement

### 4.1 CaMeL: Debenedetti et al., "Defeating Prompt Injections by Design", arXiv:2503.18813 (v2, 24 Jun 2025), 786 citations
- **Design half:** motivation (§2), threat model *and non-goals* (§3), a formal security game (§4), and the components, policies, capabilities and interpreter (§5).
- **Measurement half:** AgentDojo utility and security results, case studies, baselines and overheads (§6). Abstract: it solves "77% of tasks with provable security", against 84% for an undefended system.
- **Limits stated plainly:**
  - It says it does not aim to stop attacks that change neither control flow nor data flow.
  - It explicitly acknowledges side channels (§7).
  - It says "prompt injection attacks are not fully solved" (§9.3).
  - (Read at source: arXiv HTML. The section map and the limits came through the fetch tool's reading.)
- **Venue:** the arXiv page shows no venue. OpenAlex lists it under IEEE SaTML 2026. We could not confirm that on a SaTML page, so the venue is **UNVERIFIED**.
- **Lesson for Kavach:** the "provable" claims come from the design, and the utility cost comes from measurement. Each claim is backed by the right kind of evidence.

### 4.2 Capsicum: Watson, Anderson, Laurie, Kennaway, "Capsicum: practical capabilities for UNIX", USENIX Security 2010 (read at source: USENIX PDF, 17 pages)
- **Design half:** new kernel primitives, argued from capability-system principles.
- **Case-study half:** it adapts real programs. tcpdump is sandboxed "in around ten lines of code" and Chromium in about 100 lines.
- **Measurement half:** micro-benchmarks. System calls are "a few percent slower", and gzip pays a fixed 2.4 ms.
- **Lesson for Kavach:** security is argued, ease of adoption is shown with real case studies, and cost is measured. Each claim gets the evidence that fits it.
- OpenAlex has no clean venue record for this paper. The venue was confirmed on the USENIX Security '10 page. Award status was not checked.

### 4.3 seL4: Klein et al., "seL4: Formal Verification of an OS Kernel", ACM SOSP 2009, pp. 207–220. doi:10.1145/1629575.1629596, 2,317 citations
- **Design and proof half:** a machine-checked proof that the C code matches its specification.
- **Measurement half:** performance "comparable to other high-performance L4 kernels".
- **Limits stated up front:** "We assume correctness of compiler, assembly code, and hardware." (Abstract via OpenAlex.)
- **Lesson for Kavach:** even the strongest possible design evidence (a proof) names its assumptions, and still measures what a proof cannot cover. This matches Herley & van Oorschot T2.

(Also worth noting: Progent, Shi et al., arXiv:2504.11703, pairs a policy language with AgentDojo and ASB numbers. It is already in the register as `shi2025progent`.)

---

## 5. Practical advice for Kavach's paper

These steps follow from the sources above. They are our reading, not rules from COMPSAC.

1. **Make a claim–evidence table.** Each row is one claim, with its kind of evidence: *by design*, *measured on real data*, or *design analysis only*. This is the AGATE, Bonneau and CaMeL habit. It answers the guide's worry directly, because no design claim is presented as a measured one.
2. **State design claims as conditional, deductive claims.** For example: "if the hook sees every tool call, then X cannot happen". List the assumptions in one place, as seL4 does. Herley & van Oorschot (T2) explain why this is the honest form.
3. **Measure what can be measured, on real data, and do it carefully.** Report precision at a realistic attack rate (Arp et al., base-rate fallacy), and avoid benchmark flaws (van der Kouwe et al.). Say how the data was sampled. Our integrity rules already require frozen baselines and no tuning to a benchmark.
4. **Add an adaptive-attacker section,** even a small one. For each rule family, ask what an attacker who has read the paper would try, and test some of those attacks. Report misses honestly. This is the one area where the guide's side is strongest (Carlini et al.; Nasr et al.).
5. **Meet the SIGSOFT "Engineering Research" essentials,** because COMPSAC reviewers may use them:
   - a conceptual evaluation with strengths, weaknesses and limits;
   - an empirical evaluation that names its method;
   - a comparison with alternatives, or a stated reason why direct comparison is impractical.
6. **Use the case studies as illustrations, not as proof.** SIGSOFT names "toy examples ... misrepresented as case studies" as an antipattern. Real incidents (as in Hardy, Anderson and Christodorescu et al.) carry more weight than made-up scenarios.
7. **Budget the space.** A COMPSAC full paper is 10 pages *including references*, 12 at most with paid pages. A rough split could be design about 40%, measurement about 35% and limits plus related work about 25%. This is our suggestion, not a COMPSAC rule.
8. **For the conversation with the guide:**
   - Point to S&P's own call ("theory, design, ... analysis") and to Clark & Wilson's 2026 Test of Time award.
   - Point to SIGSOFT's "invalid criticism" line.
   - Agree with the guide that *effectiveness* claims need measurement, and show that Kavach has it.

---

## Sources opened on 2026-12-04
- IEEE S&P 2027 call: https://sp2027.ieee-security.org/cfpapers.html
- IEEE S&P 2026 Test of Time awards: https://sp2026.ieee-security.org/awards_tot.html
- USENIX Security '27 call: https://www.usenix.org/conference/usenixsecurity27/call-for-papers
- ACM CCS 2026 call: https://www.sigsac.org/ccs/CCS2026/call-for/call-for-papers.html
- NSPW 2026 call: https://www.nspw.org/2026/cfp
- COMPSAC 2027: https://ieeecompsac.computer.org/2027/call-for-papers/ ; https://ieeecompsac.computer.org/2027/information-for-authors/ ; https://ieeecompsac.computer.org/2027/compsac-2027-symposium-on-security-privacy-trust-in-computing-sept/
- COMPSAC wiki: https://rm.compsac.net/projects/public/wiki/Wiki ; COMPSAC 2026 Fast Abstracts: https://ieeecompsac.computer.org/2026/fast-abstracts/
- SIGSOFT Engineering Research standard: https://github.com/acmsigsoft/EmpiricalStandards/blob/master/docs/standards/EngineeringResearch.md
- SIGPLAN checklist: https://www.sigplan.org/Resources/EmpiricalEvaluation/
- Papers: the DOI and arXiv links in the tables. Metadata and citation counts come from api.openalex.org, and arXiv metadata from export.arxiv.org.
