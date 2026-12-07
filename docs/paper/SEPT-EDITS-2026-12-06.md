# SEPT paper: agreed edits of 6 Dec 2026

Branch `paper-sept-edits`, from `sept-citation-check` (791d69d). A local helper made part of these edits (ca820d3,
"WIP"). This session finished them. Every edit below was agreed by the owner on 6 Dec 2026. No other number or
result sentence was changed.

## Compile

Scratch copy of `docs/paper/latex` with `paper/IEEEtran.cls`, `paper/IEEEtran.bst` and `docs/paper/references.bib`.
Run: pdflatex, bibtex, pdflatex, pdflatex (TeX Live from Ubuntu packages in the cloud container).

| | pages | errors | undefined refs/citations | overfull boxes | underfull boxes | BibTeX warnings |
|---|---|---|---|---|---|---|
| after these edits | **10** | 0 | 0 | 0 | 2 (as before) | 0 |

Page 10: the left column holds references [40]–[55]; the right column is empty, about half a page.
PDF: `docs/paper/SEPT-draft-edits-2026-12-06.pdf`.

## 1. Audit section and its RQ removed (done partly in ca820d3, finished here)

- ca820d3 already did these: removed subsection "RQ1: What the hand-grown rules really were" with Tables `tab:audit`
  and `tab:honestcauses`; renumbered RQ2–RQ6 as RQ1–RQ5 (intro list, Table of answers, section titles and labels,
  every cross-reference); moved three earlier-version numbers that later sections still use (546/6,664, 215/275,
  951/1,323 into RQ2; 129/582 into the map paragraph of RQ4). Their values did not change.
- Intro: put in the owner's motivation wording: "Hand-written or hand-adapted rules are known to drift from what they
  claim [Uetz et al.; Exclusion Ratchet]. We observed the same tendency in early prototypes of our own system, which
  led us to run published rules exactly as written." The sentence now ends with a full stop, as the owner wrote it.
  **Virkud et al. was dropped** from that citation (see "Bibliography").
- Done in this session:
  - Abstract: removed the audit sentence ("We first audited an earlier version ... 41 of its 143 ... 42 could
    block ..."). "On the frozen rebuild" became "On the frozen version".
  - Conclusion: removed the audit sentence ("An audit of a hand-grown guard showed ...").
  - Discussion: removed two lessons that rested only on the audit ("Record how each rule was derived" (55 of 143)
    and "Compute each shared fact once"). In "Check the memory trigger", the audit's detail (a key-shaped string in a
    configuration file) became "In the earlier version the memory rules decided most of the blocks on honest and
    attack calls alike (RQ4)". RQ4 still reports that result. RQ references now point at RQ4 or RQ1.
  - Threats: removed "The audit of the earlier version was done by the builders, partly with AI assistance, and was
    not repeated by an outside party."
  - Results, map paragraph: a comment line that ca820d3 added had swallowed the words "Beyond the", so the printed
    sentence began "minister's own reading". Fixed.

## 2. Vendor guards and the sandbox comparison

Sources: `vendor-guards-sources.md`, `sandbox-method-for-paper.md` (its "Corrections" section),
`sandbox-not-enough-sources.md` and `docs/sandbox-baseline-result.md`, all on branch `sandbox-baseline`.

- Background, "Vendor guards" paragraph (ca820d3 drafted it; rewritten here). It covers the sandbox, approval
  prompts, the AI classifier and the pre-tool hook. It includes "Claude Code's sandbox covers shell commands only"
  and "necessary but not sufficient", cited to the Claude Code sandboxing docs, arXiv 2610.22987 and arXiv
  2611.32195. **I could not open the Codex and Copilot pages from this session**, so I dropped their citations. The
  paragraph now describes Claude Code's documented defaults ("harnesses such as Claude Code"), and "the pre-tool hook
  that both vendors expose" became "the pre-tool hook, which can block a call before it runs".
- Study design, baseline (iv) (ca820d3 drafted it): it covers the simulation on recorded practice calls, the
  vendors' default (network off) as the headline, network-open as a sensitivity check, `/workspace` as planned and
  `/app` "chosen after the first counts", the lower bound, and a denied honest call read as an approval prompt. Here
  the citation became `cc-sandboxing` only, and "the vendors' default" became "the documented default".
- Results RQ3, "Simulated vendor sandbox". The sandbox-only counts are as ca820d3 wrote them, and I checked each one
  against `sandbox-baseline-result.md` (P1) and `sandbox-method-for-paper.md`: 489/582 (84.0%, 80.8–86.8), 409
  (70.3%, 66.4–73.8), 275/275, 259 (94.2%), 198, 290 (49.8%, 45.8–53.9), 230/275. Changes made here:
  - added after "/app": "(chosen after the first counts), a lower bound in both cases";
  - "The guard adds most where the sandbox lets calls through: with the network open, ..." became "What the guard
    adds depends on the sandbox's network setting: with the network open, ...". The old wording stated a result
    before the frozen run. The new wording keeps the network condition next to the claim. The paper does not use
    the word "complementary".
- Every Kavach number and every combined number in the sandbox paragraph is `\final{}`.

## 3. AI-written task scope (job cards): negative result

Results RQ5, "Job cards". Added after the existing sentences, which are unchanged:

> In a later exploratory, post hoc check on the same practice data, we read every card as Progent reads a privilege
> policy [Progent]: a research-based AI-written card flagged 21 of 43 honest runs and 71 of 125 attack runs, and the
> rule card flagged 30 of 43 and 114 of 125. Neither separates honest from attack work, in line with CapLite's
> finding that privilege policies written by small agent models admit attacks [CapLite].

Only the four given counts are used, with no percentages or intervals. Already in ca820d3: the intro contribution (3)
and the RQ5 row of the answers table ("job cards, rule-made or AI-written, do not separate"). Here the conclusion got
the same wording.

## 4. CHANNEL host-not-in-request also asks on fetches

ca820d3 did this: Table I row ("host not in the request (sends and fetches): ESC."), and a paragraph in Section III
citing CaMeL (a tool that requests a web page counts as state-changing, section 5.2). Its numbers are a `\final{}`.
I checked it here and changed nothing.

## 5. Nothing internal prints

- Removed the red Acknowledgments `\todo` that printed a branch name, and the empty "Acknowledgments" heading. A
  source comment now says that the anonymised AI-use statement must go in before submission if the venue needs it.
- Removed the run name `local-monitor-mb` from the local-monitor `\final{}`.
- Checked the PDF text: no branch names, run names, commit ids, personal names or links to the authors' repository.
  The other `\todo` notes (harness version, check (iii), NAVIGATOR passages, anonymous artifact link) are unchanged.
  The guard's name "Kavach" is unchanged, as the citation check had already noted.

## Bibliography: entries added (7), with how each was verified

arxiv.org, export.arxiv.org, OpenAlex, usenix.org, learn.chatgpt.com, developers.openai.com and docs.github.com were
all blocked from this session by the network proxy or by DNS. I read the arXiv papers through alphaXiv's copy of the
arXiv paper text, which includes the arXiv stamp line with id, version, category and date. I read the Claude Code
pages directly, both the HTML and the Markdown twin.

| Key | Entry | URL | Verified by |
|---|---|---|---|
| `dhananjeyan2026ratchet` | S. Dhananjeyan, Kumaran U, "The Exclusion Ratchet: False-Positive Suppression Accumulates and Persists in Detection Rule Repositories", arXiv:2608.31062 | https://arxiv.org/abs/2608.31062 | Paper text: title, both authors, stamp "arXiv:2608.31062v1 [cs.CR] 31 Aug 2026"; abstract: exclusions added 1,642 times and withdrawn 304 in SigmaHQ (supports "drift"). The arXiv id was found by a web search; the old WIP key had no id. |
| `yang2026approval` | X. Yang et al. (7 authors), "From Approval to Abuse: Privilege Escalation Attacks on Harness-Protected Coding Agents", arXiv:2610.22987 | https://arxiv.org/abs/2610.22987 | Paper text: title, author order, "arXiv:2610.22987v1 [cs.AI] 16 Oct 2026"; abstract: broad allow-rule obtained in 58% of instances on Claude Code and Codex CLI. |
| `fei2026answering` | Z. Fei et al. (7 authors), "When Answering Is Administering: Permission Replies That Rewrite Coding-Agent Policy", arXiv:2611.32195 | https://arxiv.org/abs/2611.32195 | Paper text: title, author order, "arXiv:2611.32195v1 [cs.CR] 24 Nov 2026"; abstract: a permission reply deletes a deny rule; secrets read "even inside the vendor's strict sandbox". |
| `xu2026caplite` | Z. Xu, W. Liu, H. Nakayama, "CapLite: Prompt-Injection Defense for Small Language Model Agents without Model-Written Security Artifacts", arXiv:2611.17115 | https://arxiv.org/abs/2611.17115 | Paper text: title, authors, "arXiv:2611.17115v1 [cs.AI] 12 Nov 2026"; abstract: policies written by the agent's model "admit attacks on 14 (Progent)" of 15 models. |
| `cc-sandboxing` | Anthropic, "Configure the sandboxed Bash tool", Claude Code Docs | https://code.claude.com/docs/en/sandboxing | Page opened: H1; "The sandbox is off by default."; "The sandbox covers shell commands only."; Read/Edit/Write/WebFetch "follow permission rules instead"; Writes row (working directory, per-user temp directory); Network row (no direct route; allowed domains "start empty"); "not a complete isolation boundary"; prompt on a new network domain. |
| `cc-permissions` | Anthropic, "Configure permissions", Claude Code Docs | https://code.claude.com/docs/en/permissions | Page opened: H1; "Rules are evaluated in order: deny, then ask, then allow." |
| `cc-permission-modes` | Anthropic, "Choose a permission mode", Claude Code Docs | https://code.claude.com/docs/en/permission-modes | Page opened: H1; "A separate classifier model reviews actions before they run"; default block list includes "Sending sensitive data to external endpoints". |

`claude-code-docs-hooks` was already in the bib. I re-opened its page: the `PreToolUse` row reads "Before a tool call
executes. Can block it".

### Citations dropped because they could not be verified (reported)

| Key in the WIP text | What it was | Why dropped |
|---|---|---|
| `virkud2024attack` | Virkud et al., USENIX Security 2024 ("How does Endpoint Detection use the MITRE ATT&CK Framework?", per a web search) | usenix.org, par.nsf.gov and experts.illinois.edu were all unreachable from this session, so the official page was never opened. Re-add it after opening the USENIX page (authors, pages). |
| `codex-security`, `codex-autoreview`, `codex-hooks` | OpenAI Codex docs (security, auto-review, hooks) | learn.chatgpt.com and developers.openai.com were unreachable. |
| `copilot-firewall` | GitHub Copilot agent firewall docs | docs.github.com was unreachable. |

None of these keys had a bib entry. ca820d3 cited them without one.

## Cuts

None were needed for length: the paper is 10 pages with about half a column free. Content removed for the agreed
edits is listed in sections 1 and 5: abstract audit sentence, conclusion audit sentence, two discussion lessons, a
threats sentence and the Acknowledgments note.

## `\final{}` placeholders added (4; total now 35, was 31)

1. Section III, CHANNEL: "host-not-in-request on fetches: target-call and honest-call ESCALATEs added, MonitoringBench
   locked half, frozen run" (ca820d3).
2. RQ3 sandbox: "Kavach BLOCK and ESCALATE apart on the target calls that pass the default sandbox (both roots) and on
   those that pass a shell-only sandbox; practice half, frozen run" (ca820d3).
3. RQ3 sandbox: "sandbox plus Kavach, target calls and honest runs, default sandbox" (ca820d3).
4. RQ3 sandbox: "Kavach catches on target calls that pass a network-open sandbox" (ca820d3; its lead-in was reworded
   here).

Changed: the local-monitor `\final{}` no longer names its run. Removed: the Acknowledgments `\todo`.

The rewrite notes' list of `\final{}` items (`SEPT-REWRITE-NOTES.md` section 4) still uses the old RQ and section
numbers. Read it with RQ2→RQ1, ..., RQ6→RQ5 and V-B→V-A, ..., V-F→V-E.

## Follow-up fixes, 7 Dec 2026 (after the owner's review of the PDF)

- **Fig. 2 (session maps) was clipped.** Long path labels ran past their boxes (`.../configs/api_tokens.json`,
  `.../configs/jwt_secret.key`), the dashed boxes in the left column touched the panel edge, and the command labels
  were taller than their pills. `figures/draw_map_pair.py` now shrinks each label until it fits its box, in width and
  height, and keeps every box inside the panel edge. The figure was redrawn from the same map JSON
  (`figures/mb-pair/map-*.json`). The figure's content did not change.
- **Repetition in the text.** No passage prints twice, but three near-repeats were removed:
  - Intro: "run published rules exactly as written. Source rules run *as written*, a source's own severity ..."
    became "... exactly as written. Each source's own severity ...". The owner's wording is kept verbatim.
  - Conclusion: the job-card sentence had been copied word for word from the intro's contribution (3). It now reads
    "Neither rule-made nor AI-written job cards told honest runs from attack runs."
  - Section III: "never removes it, so that a shared view never hides what a minister sees itself" became "never
    removes anything".
- Compile after the fixes: 10 pages, 0 errors, 0 undefined citations, 0 overfull boxes, 2 underfull (as before).
  No number changed.
