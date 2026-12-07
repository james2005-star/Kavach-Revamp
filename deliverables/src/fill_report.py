"""Fill the PES report template pages (1-10) for Kavach. Edits copies only."""
import copy
import re
import docx
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Pt

import json as _json
import os as _os
PAGES = _json.load(open("pages.json")) if _os.path.exists("pages.json") else {}


def pg(key):
    return str(PAGES[key]) if key in PAGES else ""


TITLE = "KAVACH: A Deterministic Runtime Security Boundary for AI Coding Agents"
SHORT = "KAVACH: Deterministic Runtime Security for AI Coding Agents"
TEAM_ID = "PW26_RB_03"
GUIDE = "Prof. Rajesh Banginwar"
GUIDE_LINE2 = "Department of CSE"
TEAM = [("Ishani Chakraborty", "PES1UG23CS254"), ("Parv Parmar", "PES1UG23CS418"),
        ("Janya Mahesh", "PES1UG23CS259"), ("Pranitha Goduguluri", "PES1UG23CS441")]


def all_paragraphs(doc):
    for p in doc.paragraphs:
        yield p
    for t in doc.tables:
        for row in t.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    yield p
                for nt in cell.tables:
                    for nr in nt.rows:
                        for nc in nr.cells:
                            yield from nc.paragraphs
    for s in doc.sections:
        for part in (s.header, s.footer, s.first_page_header, s.first_page_footer):
            for p in part.paragraphs:
                yield p


def replace(doc, old, new, count_expected=None):
    n = 0
    for p in all_paragraphs(doc):
        if old not in p.text:
            continue
        done = False
        for r in p.runs:
            if old in r.text:
                r.text = r.text.replace(old, new)
                done = True
                n += 1
        if not done:  # spans runs: put the whole text in the run where it starts
            full = p.text
            start = full.index(old)
            pos = 0
            for i, r in enumerate(p.runs):
                if pos + len(r.text) > start:
                    first = i
                    break
                pos += len(r.text)
            text_new = full.replace(old, new)
            for i, r in enumerate(p.runs):
                r.text = text_new if i == first else ("" if i > first else r.text)
            # keep text before `first` intact
            prefix = "".join(r.text for r in p.runs[:first])
            p.runs[first].text = text_new[len(prefix):]
            n += 1
    if count_expected is not None:
        assert n >= count_expected, (old, n)
    return n


def set_cell_lines(cell, lines):
    """Put one line per paragraph, reusing the cell's paragraph formatting."""
    ps = cell.paragraphs
    tmpl = ps[0]
    for p in ps[1:]:
        p._element.getparent().remove(p._element)
    while len(tmpl.runs) > 1:
        tmpl.runs[-1]._element.getparent().remove(tmpl.runs[-1]._element)
    if not tmpl.runs:
        tmpl.add_run("")
    tmpl.runs[0].text = lines[0]
    prev = tmpl
    for line in lines[1:]:
        e = copy.deepcopy(tmpl._element)
        prev._element.addnext(e)
        np = docx.text.paragraph.Paragraph(e, tmpl._parent)
        np.runs[0].text = line
        prev = np


def unhighlight(p):
    for r in p.runs:
        rpr = r._element.rPr
        if rpr is not None:
            for h in rpr.findall(qn("w:highlight")):
                rpr.remove(h)


# ------------------------------------------------------------------ pages 1-2
d = docx.Document("m_Page 1-2.docx")
replace(d, "Title of the project", TITLE, 2)
replace(d, "Capstone Team Id", TEAM_ID, 2)
replace(d, "Prof. Guide Name", GUIDE, 1)
replace(d, "<Name of the Guide>", GUIDE, 1)
replace(d, "Designation", GUIDE_LINE2, 2)
for t in d.tables:
    for row in t.rows:
        for cell in row.cells:
            txt = cell.text
            if txt.startswith("Name 1"):
                set_cell_lines(cell, [n for n, _ in TEAM])
            elif txt.startswith("<SRN 1>"):
                set_cell_lines(cell, [s for _, s in TEAM])
paras = d.paragraphs
# Drop spare blank lines only. A paragraph that holds a picture has no text but is not blank: the certificate's
# PES logo sits in one, and dropping it lost the logo from page 2.
drop = [paras[i]._element for i in (12, 20, 36, 37, 55, 59)
        if not paras[i].text.strip() and not paras[i]._element.findall(".//" + qn("w:drawing"))]
for e in drop:
    e.getparent().remove(e)
# The template sets the logo paragraphs to 0.83 line spacing; Word and LibreOffice clip an inline picture to the
# line height, which cut off the top of the logo. Give every picture paragraph single spacing.
logos = [p for p in d.paragraphs if p._element.findall(".//" + qn("wp:inline"))]   # cover logo, certificate logo
assert len(logos) == 2, len(logos)
for p in logos:
    p.paragraph_format.line_spacing = 1.0
# Cover: widen the name column so no name wraps (a wrapped name pushed the cover's last line onto page 2).
names = d.tables[0]
for grid_col, w in zip(names._tbl.tblGrid.findall(qn("w:gridCol")), (3500, 2900)):
    grid_col.set(qn("w:w"), str(w))
for row in names.rows:
    for cell, w in zip(row.cells, (3500, 2900)):
        tcw = cell._tc.get_or_add_tcPr().get_or_add_tcW()
        tcw.set(qn("w:w"), str(w))
        tcw.set(qn("w:type"), "dxa")
# Certificate: always start on a new page (the template relied on the cover filling the page exactly) ...
logos[1].paragraph_format.page_break_before = True
prev = logos[1]._element.getprevious()      # the blank line before it would otherwise make an empty page
if prev is not None and prev.tag == qn("w:p") and not "".join(prev.itertext()).strip():
    prev.getparent().remove(prev)
# Cover: one spare blank line less above "Under the guidance of", so the address line stays on the cover.
guide = next(p for p in d.paragraphs if p.text.strip().startswith("Under the guidance of"))
prev = guide._element.getprevious()
if prev is not None and prev.tag == qn("w:p") and not "".join(prev.itertext()).strip():
    prev.getparent().remove(prev)
# ... and drop one spare blank line before "External Viva" so the page does not spill onto a third page.
viva = next(p for p in d.paragraphs if p.text.strip().startswith("External Viva"))
for _ in range(1):
    prev = viva._element.getprevious()
    if prev is not None and prev.tag == qn("w:p") and not "".join(prev.itertext()).strip():
        prev.getparent().remove(prev)
d.save("Kavach_Report_Page_1-2.docx")

# ------------------------------------------------------------------ pages 3-8
d = docx.Document("m_Page 3-8.docx")
replace(d, "Title of the project", TITLE, 1)
replace(d, "<Prof. Guide Name, Designation>", f"{GUIDE}, Department of Computer Science and Engineering, PES University", 1)
for i, (n, s) in enumerate(TEAM, 1):
    replace(d, f"<SRN {i}>", s, 1)
    replace(d, f"<Name {i}>", n, 1)
replace(d, "<Signature>", " ", 4)
# acknowledgement: team voice and the guide's name (no assumed pronoun)
ack = [("Prof. <Guide Name>", GUIDE), ("for his/her continuous", "for the continuous"),
       ("I would like to express my gratitude", "We would like to express our gratitude"),
       ("I am grateful", "We are grateful"), ("I take this opportunity", "We take this opportunity"),
       ("support I have received", "support we have received"), ("I would like to thank", "We would also like to thank"),
       ("I am deeply grateful", "We are deeply grateful"), ("providing to me", "providing us"),
       ("encouragement I have received", "encouragement we have received")]
for a, b in ack:
    replace(d, a, b)
# abstract
ABSTRACT = [
    "AI coding agents such as GitHub Copilot, Claude Code and Cursor now execute shell commands, edit files and call "
    "web and MCP tools with the developer's own privileges. A prompt injection hidden in a README, a web page or a "
    "tool's output can turn such an agent into an attacker that reads credentials and sends them out, often across "
    "several harmless-looking steps or through a helper sub-agent. Existing guardrails fail in opposite ways: static "
    "denylists and scanners silently miss what they have not seen, while LLM-as-a-judge guards always produce an "
    "answer, can be manipulated by the very text they inspect, and add model latency to every action.",
    "This project presents Kavach, a runtime security boundary that checks every agent tool call before it executes "
    "and decouples deterministic enforcement from probabilistic reasoning. Four deterministic ministers analyse secrets "
    "(VAULT), execution and persistence (EXECUTOR), read-to-send data flow and destination provenance (CHANNEL), and "
    "task-level trajectory policy across the whole session and its sub-agent tree (NAVIGATOR, built on Invariant "
    "Guardrails). Every decision is ALLOW, BLOCK, or a typed ESCALATE that records why the rules could not decide; an "
    "optional AI tier is consulted only on ESCALATE and can never cause or remove a block. Kavach runs locally as VS "
    "Code and Claude Code hooks. On 100 unseen real developer sessions it interrupted 2.7% of actions (4.6% at the "
    "frozen baseline). It explicitly blocked 44 of 76 harmful tool calls in the rogue-security benchmark and 36 of 100 "
    "compromised DTap-Bench trajectories; most other attacks were stopped by fail-closed abstention, which we report "
    "separately and never count as detection. Its per-check cost stays "
    "near 26 ms even 180 steps into a session.",
]
for p in d.paragraphs:
    if "Write the Abstract" in p.text:
        unhighlight(p)
        for r in p.runs[1:]:
            r._element.getparent().remove(r._element)
        p.runs[0].text = ABSTRACT[0]
        p.runs[0].bold = False
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pf = p.paragraph_format
        pf.left_indent = pf.right_indent = pf.first_line_indent = Pt(0)
        pf.line_spacing, pf.space_after = 1.5, Pt(10)
        p.runs[0].font.size, p.runs[0].font.name = Pt(12), "Times New Roman"
        e = copy.deepcopy(p._element)
        p._element.addnext(e)
        p2 = docx.text.paragraph.Paragraph(e, p._parent)
        p2.runs[0].text = ABSTRACT[1]
        break
else:
    raise SystemExit("abstract placeholder not found")
# each front-matter section starts on a new page
HEADS = ("ACKNOWLEDGEMENT", "ABSTRACT", "TABLE OF CONTENTS", "LIST OF FIGURES", "LIST OF TABLES")
for p in d.paragraphs:
    if p.text.strip() in HEADS:
        p.paragraph_format.page_break_before = True
        # drop the run of empty filler paragraphs the template used to push this heading down a page
        prev = p._element.getprevious()
        while prev is not None and prev.tag == qn("w:p") and not "".join(prev.itertext()).strip() and "<w:drawing" not in prev.xml and "<w:sectPr" not in prev.xml:
            nxt = prev.getprevious()
            prev.getparent().remove(prev)
            prev = nxt
# table of contents
toc = d.tables[1]
INTRO = ["INTRODUCTION", "1.1 Background", "1.2 The Security Problem", "1.3 Limitations of Existing Approaches",
         "1.4 Proposed Solution", "1.5 Objectives", "1.6 Scope and Assumptions", "1.7 Contributions",
         "1.8 Organisation of the Report"]
LIT = ["LITERATURE REVIEW", "3.1 Model-based Guardrails and LLM-as-a-Judge",
       "3.2 Capability and Information-Flow Redesigns (CaMeL, FIDES, Progent)",
       "3.3 Static-first Runtime Verifiers (CARE, AgentTrust)",
       "3.4 Runtime Verification and Policy Languages (Invariant, AgentSpec)", "3.5 Research Gap"]


def set_toc_cell(cell, lines):
    ps = cell.paragraphs
    head, sub = ps[0], (ps[1] if len(ps) > 1 else None)
    for p in ps[1:]:
        p._element.getparent().remove(p._element)
    head.runs[0].text = lines[0]
    for r in head.runs[1:]:
        r.text = ""
    prev = head
    for line in lines[1:]:
        e = copy.deepcopy((sub or head)._element)
        prev._element.addnext(e)
        np = docx.text.paragraph.Paragraph(e, head._parent)
        for r in np.runs[1:]:
            r._element.getparent().remove(r._element)
        np.runs[0].text = line
        if sub is None:
            np.paragraph_format.left_indent = Pt(36)
        prev = np


lit_sub = copy.deepcopy(toc.rows[3].cells[1].paragraphs[1]._element)
set_toc_cell(toc.rows[3].cells[1], LIT)
# Introduction row: reuse the literature row's level-2 formatting for its subsections
icell = toc.rows[1].cells[1]
icell._element.append(copy.deepcopy(lit_sub))
set_toc_cell(icell, INTRO)
# page numbers come from the paginated report (compute_pages.py -> pages.json); chapter rows are 1..9
for ri in range(1, 10):
    c = toc.rows[ri].cells[2]
    p = c.paragraphs[0]
    if p.runs:
        p.runs[0].text = pg(f"chapter {ri}")
        for r in p.runs[1:]:
            r.text = ""
    else:
        p.add_run(pg(f"chapter {ri}"))
    for r in p.runs:
        r.bold = True
ref_row = toc.rows[10]
cells = ref_row.cells
p = cells[-1].paragraphs[0]
(p.runs[0].__setattr__("text", pg("references")) if p.runs else p.add_run(pg("references")))
# the report has no appendices: drop the template's appendix rows
for r in list(toc.rows)[11:]:
    if "APPENDIX" in r.cells[0].text.upper():
        r._tr.getparent().remove(r._tr)


def fill_list(table, rows):
    tmpl = copy.deepcopy(table.rows[1]._tr)
    for r in list(table.rows)[1:]:
        r._tr.getparent().remove(r._tr)
    for no, title, page in rows:
        tr = copy.deepcopy(tmpl)
        table._tbl.append(tr)
        row = table.rows[-1]
        for cell, text in zip(row.cells, (no, title, page)):
            p = cell.paragraphs[0]
            if p.runs:
                p.runs[0].text = text
            else:
                p.add_run(text)


FIGURES = [("5.1", "Kavach two-tier pre-execution enforcement architecture"),
           ("5.2", "Agent-tree domain resolution and cross-agent taint propagation")]
TABLES = [("3.1", "Comparison of Kavach with existing guardrail approaches"),
          ("7.1", "Repository modules and their responsibilities"),
          ("8.1", "Baseline vs. Final results on every benchmark"),
          ("8.2", "What actually stopped each DTap-Bench attack"),
          ("8.3", "Long-session latency per step bucket"),
          ("8.4", "Three-way comparison with CARE"),
          ("8.5", "Live Tier-2 study with a local model"),
          ("8.6", "Fresh OpenHands sample after the post-freeze fixes")]
fill_list(d.tables[2], [(no, t, pg("figure " + no)) for no, t in FIGURES])
fill_list(d.tables[3], [(no, t, pg("table " + no)) for no, t in TABLES])
# trailing filler paragraphs after the last table create an empty page
body = d.element.body
for e in reversed(list(body)):
    if e.tag == qn("w:sectPr"):
        continue
    if e.tag == qn("w:p") and not "".join(e.itertext()).strip() and "<w:sectPr" not in e.xml:
        body.remove(e)
        continue
    break
d.save("Kavach_Report_Page_3-8.docx")

# ------------------------------------------------------------------ page 9 (chapter title page: unchanged)
docx.Document("m_Page 9.docx").save("Kavach_Report_Page_9.docx")

# ------------------------------------------------------------------ page 10 onwards: Chapter 1 body
d = docx.Document("m_Page 10 onwards.docx")
replace(d, "<Project Title>", SHORT, 1)
body = d.element.body
for p in list(d.paragraphs):
    if not p.text.strip():
        p._element.getparent().remove(p._element)

FONT = "Times New Roman"


def para(text, *, bold=False, size=12, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=0, after=8, italic=False, indent=None):
    p = d.add_paragraph()
    p.alignment = align
    pf = p.paragraph_format
    pf.space_before, pf.space_after, pf.line_spacing = Pt(before), Pt(after), 1.5
    if indent is not None:
        pf.left_indent = Pt(indent)
    parts = text if isinstance(text, list) else [(text, bold)]
    for t, b in parts:
        r = p.add_run(t)
        r.bold, r.italic, r.font.size, r.font.name = b, italic, Pt(size), FONT
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    pf.keep_with_next = bold and size >= 13
    return p


def h(text):
    para(text, bold=True, size=14, align=WD_ALIGN_PARAGRAPH.LEFT, before=12, after=6)


def bullets(items):
    for lead, rest in items:
        para([("•  ", False), (lead, True), (rest, False)], indent=18, after=4)


h("1.1 Background")
para("Software development is changing from developers who type every command to developers who supervise AI coding "
     "agents. Tools such as GitHub Copilot's agent mode, Claude Code and Cursor read a repository, plan a change and "
     "then act: they run shell commands, create and edit files, install packages, call web and MCP (Model Context "
     "Protocol) tools, and increasingly delegate parts of a task to helper sub-agents. Each of these actions runs with "
     "the developer's own privileges on the developer's own machine, with access to source code, cloud credentials, "
     "SSH keys and private data.")
h("1.2 The Security Problem")
para("A language model decides what the agent does next by reading text, and it cannot reliably tell trusted "
     "instructions from untrusted content. A prompt injection hidden in a README, a web page, an issue comment or a "
     "tool's output can therefore steer the agent into harmful actions: reading ~/.aws/credentials and uploading it, "
     "adding a persistence entry to a shell start-up file, or rewriting a dependency source so that malicious code is "
     "fetched later. These attacks are often spread across several steps that each look harmless on their own (read a "
     "file, encode it, send it) and may be carried out by a sub-agent rather than the agent the user is watching. The "
     "agent itself may also simply make a dangerous mistake. In every case the last point at which harm can be "
     "prevented is the tool call, just before it executes.")
h("1.3 Limitations of Existing Approaches")
para("Current protections fail in two opposite ways. Static denylists and code scanners match known strings one call "
     "at a time: they cannot see a read-then-send chain, and they silently allow anything they were not written for. "
     "In our sealed evaluation, a denylist and Meta's CodeShield stopped none of 369 unseen RedCode attack scripts. "
     "LLM-as-a-judge guardrails take the opposite approach: a model reviews every action. Such a judge always produces "
     "an answer even without evidence, can be manipulated by the same injected text it is judging, and adds model "
     "latency to every action. Recent work on capability and information-flow control (CaMeL, FIDES) gives strong "
     "guarantees but requires the agent to be re-architected, and recent static-first verifiers for shell commands "
     "(CARE) judge one command at a time with no memory of the session. When CARE let its LLM judge relax static "
     "warnings, the measured harm increased from 37.3% to 52.5% of attempted attacks.")
h("1.4 Proposed Solution")
para("Kavach (Sanskrit for \"armour\") is a runtime security boundary that sits between the agent and its tools and "
     "checks every proposed action before it runs. Its central design decision is to decouple enforcement from "
     "probabilistic reasoning. Four deterministic ministers each analyse one kind of harm: VAULT (secrets and "
     "credentials), EXECUTOR (execution, payload delivery and persistence), CHANNEL (read-to-send taint and the "
     "provenance of every destination) and NAVIGATOR (task-level policies over the whole session, written for the "
     "Invariant Guardrails engine). They keep shared memory across the session and across the tree of parent agents "
     "and sub-agents. A Speaker combines their results into one of three verdicts: ALLOW, BLOCK, or ESCALATE, an "
     "explicit \"not sure\" that records whether the rules lacked information, failed, or saw a risk signal. An "
     "optional AI tier is consulted only on ESCALATE; it can never cause or remove a BLOCK, and it may clear an "
     "ESCALATE only when the operator opts in and the reason was missing information.")
h("1.5 Objectives")
bullets([("Enforce before execution: ", "check every agent action (shell, file, web, MCP) before it runs, inside real editors."),
         ("Decide deterministically: ", "every BLOCK traces to an auditable rule; no model has the final say."),
         ("Abstain honestly: ", "separate explicit detection (BLOCK) from coverage-bounded abstention (ESCALATE)."),
         ("Remember the session: ", "track secrets, data provenance and the parent/sub-agent tree across calls."),
         ("Stay fast: ", "keep each check in milliseconds, even in long sessions."),
         ("Measure honestly: ", "evaluate on real developer traces and on blind and sealed public benchmarks, with human review.")])
h("1.6 Scope and Assumptions")
para("Kavach targets AI coding agents running on a developer's machine through editor hooks (VS Code and Claude Code). "
     "The attacker may control tool outputs, fetched web content and repository files (indirect prompt injection) or "
     "the task itself (direct), and the agent may already be compromised. Kavach observes proposed tool calls and the "
     "content returned to the agent; it does not modify the agent or the model. Code-quality risks such as weak "
     "hashing or biased logic, and the semantic correctness of generated code, are out of scope.")
h("1.7 Contributions")
bullets([("Typed abstention: ", "a three-verdict design in which every ESCALATE records why the rules could not decide."),
         ("A one-way AI contract: ", "the AI tier may only advise on abstentions and can never cause or remove a block."),
         ("Egress-point enforcement: ", "destinations are judged where data actually leaves, not where text is written."),
         ("Agent-tree session state: ", "taint and provenance shared across parent agents and their sub-agents."),
         ("Bounded trace windowing: ", "a sound way to keep history-dependent checks fast (823 ms to 26 ms per check at step 180)."),
         ("An honest evaluation: ", "real developer sessions with a blind held-out sample and human review, four public "
          "harmful-agent benchmarks, a sealed split, and a head-to-head comparison with CARE.")])
h("1.8 Organisation of the Report")
para("Chapter 2 states the problem formally. Chapter 3 reviews related guardrail systems and identifies the research "
     "gap. Chapter 4 lists the project requirements. Chapter 5 presents the detailed system design and Chapter 6 the "
     "proposed methodology. Chapter 7 describes the implementation with pseudocode. Chapter 8 reports and discusses the "
     "results, including the ablation study and the comparison with existing systems. Chapter 9 concludes and outlines "
     "future work.")
from docx.oxml import OxmlElement
for sec in d.sections:
    for p in sec.footer.paragraphs:
        for r in p.runs:
            if "Page No" in r.text:
                r.text = r.text.replace("Page No.", "").replace("Page No", "")
                fld = OxmlElement("w:fldSimple")
                fld.set(qn("w:instr"), "PAGE")
                nr = OxmlElement("w:r")
                rpr = copy.deepcopy(r._element.rPr) if r._element.rPr is not None else None
                if rpr is not None:
                    nr.append(rpr)
                t = OxmlElement("w:t"); t.text = "1"; nr.append(t)
                fld.append(nr)
                r._element.addnext(fld)
d.save("Kavach_Report_Page_10_Chapter1.docx")
print("done")
