"""Build the report body (Chapters 1-9) in the PES template.

Input:  Kavach_Report_Page_10_Chapter1.docx (template page 10 onwards, already filled with Chapter 1
        by fill_report.py) and docs/report/chapters-2-9-final.md.
Output: Kavach_Report_Chapters_1-9.docx
Usage:  python build_chapters.py <chapter1.docx> <chapters-2-9-final.md> <out.docx>
"""
import re
import sys

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

FONT, MONO = "Times New Roman", "Courier New"
src, md_path, out = sys.argv[1:4]
d = docx.Document(src)
body = d.element.body


def _font(r, name, size):
    r.font.name, r.font.size = name, Pt(size)
    rpr = r._element.get_or_add_rPr()
    rpr.get_or_add_rFonts().set(qn("w:eastAsia"), name)


INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*\s][^*]*\*)")


def runs(p, text, size=12, bold=False):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            runs(p, part[2:-2], size, bold=True)
        elif part.startswith("`") and part.endswith("`"):
            r = p.add_run(part[1:-1]); _font(r, MONO, size - 1.5); r.bold = bold
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            r = p.add_run(part[1:-1]); _font(r, FONT, size); r.italic = True; r.bold = bold
        else:
            r = p.add_run(part); _font(r, FONT, size); r.bold = bold


def para(text, *, size=12, bold=False, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=0, after=8, indent=None,
         spacing=1.5, keep=False):
    p = d.add_paragraph()
    p.alignment = align
    pf = p.paragraph_format
    pf.space_before, pf.space_after, pf.line_spacing = Pt(before), Pt(after), spacing
    if indent is not None:
        pf.left_indent = Pt(indent)
        pf.first_line_indent = Pt(-12)
    pf.keep_with_next = keep
    runs(p, text, size, bold)
    return p


def page_break():
    p = d.add_paragraph()
    p.add_run().add_break(WD_BREAK.PAGE)


def chapter_title(num, name, first=False):
    if not first:
        page_break()
    para(f"CHAPTER {num}", size=16, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, before=0, after=4, keep=True)
    para(name.upper(), size=16, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, before=0, after=18, keep=True)


def shade(cell, hex_fill):
    tcpr = cell._element.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear"); sh.set(qn("w:color"), "auto"); sh.set(qn("w:fill"), hex_fill)
    tcpr.append(sh)


TABLE_TITLES = [
    "Table 3.1: Comparison of Kavach with existing guardrail approaches",
    "Table 7.1: Repository modules and their responsibilities",
    "Table 8.1: Baseline vs. Final results on every benchmark",
    "Table 8.2: What actually stopped each DTap-Bench attack",
    "Table 8.3: Long-session latency per step bucket",
    "Table 8.4: Three-way comparison with CARE",
    "Table 8.5: Live Tier-2 study with a local model",
    "Table 8.6: Fresh OpenHands sample after the post-freeze fixes",
]
_tcount = [0]


def table(rows):
    title = TABLE_TITLES[_tcount[0]]
    _tcount[0] += 1
    para(title, size=11, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, before=6, after=4, keep=True)
    ncol = len(rows[0])
    t = d.add_table(rows=len(rows), cols=ncol)
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "single"); e.set(qn("w:sz"), "4"); e.set(qn("w:space"), "0"); e.set(qn("w:color"), "808080")
        borders.append(e)
    t._element.tblPr.append(borders)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    size = 10 if ncol <= 4 else 9
    for i, row in enumerate(rows):
        for j, text in enumerate(row):
            c = t.cell(i, j)
            c.text = ""
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            runs(p, text.strip(), size, bold=(i == 0))
            if i == 0:
                shade(c, "D9E2F3")
    d.add_paragraph().paragraph_format.space_after = Pt(4)


def code(lines):
    for ln in lines:
        p = d.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = pf.space_after = Pt(0)
        pf.line_spacing = 1.0
        pf.left_indent = Pt(12)
        r = p.add_run(ln.rstrip("\n") or " ")
        _font(r, MONO, 8.5)
    d.add_paragraph().paragraph_format.space_after = Pt(4)


# --- Chapter 1 title at the very top of the existing Chapter 1 body ---
first_p = d.paragraphs[0]
for txt, after in (("CHAPTER 1", 4), ("INTRODUCTION", 18)):
    np_ = first_p.insert_paragraph_before()
    np_.alignment = WD_ALIGN_PARAGRAPH.CENTER
    np_.paragraph_format.space_after = Pt(after)
    np_.paragraph_format.keep_with_next = True
    r = np_.add_run(txt); _font(r, FONT, 16); r.bold = True

# --- Chapters 2-9 from markdown ---
lines = open(md_path, encoding="utf-8").read().splitlines()
i, n = 0, len(lines)
in_refs = False
while i < n:
    ln = lines[i]
    s = ln.strip()
    if not s or s == "---":
        i += 1; continue
    m = re.match(r"^## Chapter (\d+): (.+)$", s)
    if m:
        chapter_title(m.group(1), m.group(2)); i += 1; continue
    if s == "## References":
        page_break()
        para("REFERENCES", size=16, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, after=18, keep=True)
        in_refs = True; i += 1; continue
    if s.startswith("#### "):
        para(s[5:], size=12, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, before=8, after=4, keep=True); i += 1; continue
    if s.startswith("### "):
        para(s[4:], size=14, bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, before=12, after=6, keep=True); i += 1; continue
    if s.startswith("```"):
        j = i + 1
        block = []
        while j < n and not lines[j].strip().startswith("```"):
            block.append(lines[j]); j += 1
        if block and block[0].strip().startswith("[Figure"):
            cap = block[0].strip().strip("[]").replace(" — ", ": ")
            fig = block[1:]
            while fig and not fig[0].strip():
                fig = fig[1:]
            code(fig)
            para(cap, size=11, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, after=10)
        else:
            code(block)
        i = j + 1; continue
    if s.startswith("|"):
        rows = []
        while i < n and lines[i].strip().startswith("|"):
            cells = [c for c in re.split(r"(?<!\\)\|", lines[i].strip())[1:-1]]
            cells = [c.replace("\\|", "|") for c in cells]
            if not all(re.fullmatch(r"\s*:?-{3,}:?\s*", c) for c in cells):
                rows.append(cells)
            i += 1
        table(rows); continue
    mb = re.match(r"^(\s*)[-*] (.+)$", ln)
    if mb:
        lvl = len(mb.group(1)) // 2
        para("•  " + mb.group(2), indent=18 + 18 * lvl, after=4); i += 1; continue
    mn = re.match(r"^(\s*)(\d+)\. (.+)$", ln)
    if mn:
        lvl = len(mn.group(1)) // 2
        para(f"{mn.group(2)}.  " + mn.group(3), indent=18 + 18 * lvl, after=4); i += 1; continue
    if in_refs:
        para(s, size=11, align=WD_ALIGN_PARAGRAPH.LEFT, after=6, spacing=1.15); i += 1; continue
    para(s); i += 1

# footer: the template's "Page No." placeholder (inside a footer table) becomes a PAGE field
for sec in d.sections:
    for ft in (sec.footer, sec.first_page_footer, sec.even_page_footer):
        for t in list(ft._element.iter(qn("w:t"))):
            if t.text and "Page No" in t.text:
                t.text = t.text.replace("Page No.", "").replace("Page No", "").rstrip() + " "
                run = t.getparent()
                fld = OxmlElement("w:fldSimple"); fld.set(qn("w:instr"), "PAGE")
                nr = OxmlElement("w:r")
                if run.find(qn("w:rPr")) is not None:
                    import copy as _c; nr.append(_c.deepcopy(run.find(qn("w:rPr"))))
                nt = OxmlElement("w:t"); nt.text = "1"; nr.append(nt); fld.append(nr)
                run.addnext(fld)
assert _tcount[0] == len(TABLE_TITLES), (_tcount[0], len(TABLE_TITLES))
d.save(out)
print("saved", out)
