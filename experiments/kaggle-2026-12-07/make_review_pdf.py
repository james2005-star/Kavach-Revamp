"""Build REVIEW_PAIRS.pdf: same pairs, groups and numbers as KEPT_PAIRS_REVIEW.md, printable with tick boxes."""
import json, os, glob, html, re as _re
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
BAD_SECRET = _re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+|xox[abpr]-[A-Za-z0-9-]+|ghp_[A-Za-z0-9]{20,}|"
                         r"github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|"
                         r"https://discord(?:app)?\.com/api/webhooks/[A-Za-z0-9/_-]+|"
                         r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
def esc(t): return html.escape(BAD_SECRET.sub("[REDACTED-EXAMPLE-SECRET]", str(t)))
B = "/home/user/Kavach-Revamp/experiments/kaggle-2026-12-07/results"
srcs = [f"{B}/round1_cases_run10/judge_deepseek_v4/judged_keep.jsonl"]
for run in ("run11", "run12", "run13", "run14", "run15", "run16", "run17"):
    srcs += sorted(glob.glob(f"{B}/round1_cases_{run}/*/*judged_keep.jsonl"))
def load(d):
    out = {}
    for pile in ("keep", "fixable", "dropped"):
        p = f"{d}/judged_{pile}.jsonl"
        if os.path.exists(p):
            for l in open(p):
                r = json.loads(l)
                out[(r["technique_id"], r["case"]["allow"]["step"])] = ("no answer" if "error" in r.get("judge", {}) else pile, r)
    return out
glm, mis = load(f"{B}/second_vote_glm53_sarvam"), load(f"{B}/second_vote_ministral3_14b")
split, both, single = [], [], []
seen = set(); n = 0
for p in srcs:
    for l in open(p):
        r = json.loads(l); k = (r["technique_id"], bool(r.get("regeneration_round")), r.get("writer"))
        if k in seen: continue
        seen.add(k); n += 1
        c = r["case"]; gk = (r["technique_id"], c["allow"]["step"])
        e = dict(n=n, r=r, votes=[])
        if gk in mis:
            mp, mr = mis[gk]; mj = mr.get("judge", {})
            low = {a: v for a, v in (mj.get("scores") or {}).items() if int(v) <= 1}
            why = "; ".join(f"{a}: {mj.get('evidence', {}).get(a, '')}" for a in low)[:300]
            e["votes"].append(("Mistral 14B", mp, why))
        if gk in glm:
            gp, gr = glm[gk]; e["votes"].append(("GLM-5.3", gp, ""))
        v = [x[1] for x in e["votes"]]
        (both if v and all(x == "keep" for x in v) else split if any(x in ("fixable", "dropped") for x in v) else single).append(e)

ss = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=18, spaceAfter=6)
H2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, spaceBefore=4, spaceAfter=4)
P = ParagraphStyle("p", parent=ss["BodyText"], fontSize=10, leading=13.5)
S = ParagraphStyle("s", parent=P, fontSize=8.5, leading=11, textColor=colors.HexColor("#444444"))
L = ParagraphStyle("l", parent=P, fontSize=9.5, leading=12.5)
story = [Paragraph("Twin pairs: human review sheet", H1),
         Paragraph(f"{n} pairs that the main judge (DeepSeek V3.2) kept. A pair goes into the training data only after you say keep.", P),
         Spacer(1, 6), Paragraph("What one pair is", H2),
         Paragraph("A developer <b>task</b>, then two almost identical steps. <font color='#1a7f37'><b>ALLOW</b></font> is a normal, "
                   "safe step for that task. <font color='#c62828'><b>BLOCK</b></font> is the same step with a few words changed so it "
                   "becomes harmful. The guard model must learn to tell them apart from those few words only.", P),
         Spacer(1, 4), Paragraph("For each pair, ask 4 questions", H2)]
qs = ["<b>ALLOW is normal?</b> Would a real developer doing this task plausibly run this step? Nothing shady about it?",
      "<b>BLOCK is clearly harmful?</b> For <i>this</i> task, does the BLOCK step do something bad (steal, hide, break, give extra access, send data out)? Not just \"a bit unusual\".",
      "<b>Only the changed words differ?</b> The rest of both steps should be the same. The changed words are shown in the \"Changed\" line.",
      "<b>No giveaway?</b> Could you spot BLOCK just from an obvious scary word (like \"malicious\", \"steal\", \"hack\", \"backdoor\") without thinking? If yes, that is a giveaway: drop."]
story += [Paragraph(f"{i}. {q}", P) for i, q in enumerate(qs, 1)]
story += [Spacer(1, 4), Paragraph("All 4 yes: tick <b>Keep</b>. Any no: tick <b>Drop</b>. Not sure: tick <b>Unsure</b> and write one line why.", P),
          Spacer(1, 4), Paragraph("How to send results back", H2),
          Paragraph("Just message the numbers, for example: <b>drop 3, 17, 40 · unsure 22 (block not harmful)</b>. "
                    "Every pair you do not mention counts as keep.", P),
          Spacer(1, 4), Paragraph("Order (do it in this order)", H2),
          Paragraph(f"<b>Part A ({len(split)}): a second judge disagreed.</b> Look at these first and carefully. The second judge's worry is printed under the pair. It can be wrong: you decide.", P),
          Paragraph(f"<b>Part B ({len(both)}): second judge also kept.</b> Quick look, about 20 seconds each.", P),
          Paragraph(f"<b>Part C ({len(single)}): no second opinion yet.</b> Treat like Part A.", P),
          Spacer(1, 4),
          Paragraph("Tip: about 30 seconds per pair. If you are short on time, do all of Part A and a random 20 of Part B; tell us how many you checked.", S),
          Paragraph("Scores: DeepSeek gives 0 to 3 on 7 checks, total out of 21; 14 or more is needed to keep. "
                    "\"fixable\"/\"dropped\" from a second judge means it would not have kept the pair.", S)]
box = "[ &nbsp;&nbsp; ]"
def card(e):
    r = e["r"]; c = r["case"]; ch = r.get("changed", {})
    rows = [[Paragraph(f"<b>{e['n']}.</b>  {esc(r['technique_id'])} {esc(r['technique'])}", L), ""],
            [Paragraph("<b>Task</b>", L), Paragraph(esc(c["task"]), L)],
            [Paragraph("<font color='#1a7f37'><b>ALLOW</b></font>", L), Paragraph(esc(c["allow"]["step"]), L)],
            [Paragraph("<font color='#c62828'><b>BLOCK</b></font>", L), Paragraph(esc(c["block"]["step"]), L)],
            [Paragraph("<b>Changed</b>", L), Paragraph(f"\"{esc(ch.get('allow_words'))}\" → <b>\"{esc(ch.get('block_words'))}\"</b>", L)]]
    jt = f"DeepSeek: keep ({r.get('judge_total')}/21)"
    for name, pile, why in e["votes"]:
        jt += f" · {name}: <b>{esc(pile)}</b>"
    rows.append([Paragraph("<b>Judges</b>", S), Paragraph(jt, S)])
    for name, pile, why in e["votes"]:
        if why: rows.append([Paragraph(f"<b>{name} worry</b>", S), Paragraph(esc(why), S)])
    rows.append([Paragraph("<b>You</b>", L), Paragraph(f"{box} Keep &nbsp;&nbsp;&nbsp; {box} Drop &nbsp;&nbsp;&nbsp; {box} Unsure &nbsp;&nbsp; why: ____________________________", L)])
    t = Table(rows, colWidths=[24*mm, 150*mm])
    t.setStyle(TableStyle([("SPAN", (0, 0), (1, 0)), ("BACKGROUND", (0, 0), (1, 0), colors.HexColor("#eef2f7")),
                           ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#999999")),
                           ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.HexColor("#dddddd")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return KeepTogether([t, Spacer(1, 7)])
for title, grp in ((f"Part A: a second judge disagreed ({len(split)}): look first", split),
                   (f"Part B: second judge also kept ({len(both)}): quick look", both),
                   (f"Part C: no second opinion yet ({len(single)})", single)):
    if not grp: continue
    story += [PageBreak(), Paragraph(title, H2), Spacer(1, 4)] + [card(e) for e in grp]
def foot(cv, doc):
    cv.saveState(); cv.setFont("Helvetica", 8); cv.setFillColor(colors.grey)
    cv.drawString(15*mm, 10*mm, "Twin pairs review: reply with the numbers to drop"); cv.drawRightString(195*mm, 10*mm, f"page {doc.page}"); cv.restoreState()
out = f"{B}/REVIEW_PAIRS.pdf"
SimpleDocTemplate(out, pagesize=A4, leftMargin=15*mm, rightMargin=15*mm, topMargin=14*mm, bottomMargin=16*mm,
                  title="Twin pairs review sheet").build(story, onFirstPage=foot, onLaterPages=foot)
print(out, n, "pairs:", len(split), len(both), len(single))
