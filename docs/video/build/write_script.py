"""Writes docs/video/kavach-explainer-script-FINAL.md from scenes.py, with the table that ties every
number to the file and line it was copied from. The line is found by searching for the quoted text,
so a number whose text is no longer in the record makes this script stop."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
from scenes import SCENES, DECK_ONLY, scene_text  # noqa: E402

LOG, RES = "docs/multiagent-work-log.md", "docs/results-restated.md"
# (number as shown or spoken, where used, file, text that must be on the record line)
NUMS = [
    ("3.4% and 82.4% (MiniLab, arXiv 2610.24052; not a Kavach result)", "problem", LOG, "**Correction:** MiniLab reports a per-agent monitor flagging **3.4%**"),
    ("82.4%", "problem", LOG, "versus **82.4%** when a single agent does the same side task"),
    ("136 active rules", "whole design, KNOW, related work, status", RES, "A graph joining Kavach's 136 active rules"),
    ("126 attack chains", "whole design, KNOW", RES, "126 written-up attacks"),
    ("13,765 nodes and 22,939 edges", "KNOW, tests of KNOW", LOG, "graph now 13,765 nodes and 22,939 edges"),
    ("138 of 1,638 chain steps; 81 chains with no cited step", "KNOW, tests of KNOW", LOG, "81 chains have k = 0; 1,638 steps name a technique and 138 count towards k"),
    ("14 steps, 2 cited (ATLAS case study AML.CS0037)", "real picture of the graph", LOG, "ATLAS case study AML.CS0037 (14 steps, k = 2)"),
    ("19 of 430 techniques cited exactly; 411 with no rule; version 1 counted 26", "tests of KNOW", LOG, "Of 430 techniques used in chains, rules cite 19 exactly; 411 have no rule"),
    ("67 of 136 rules with a direct link (49.26%); 40 with none", "tests of KNOW", RES, "| Active rules with a direct link to a technique | 67 of 136 | 49.26%"),
    ("40 of 136 with no link", "tests of KNOW", RES, "| Active rules with no link | 40 of 136"),
    ("597 attack and 172 honest runs (Hills practice half)", "data, tests", RES, "Hills practice half: 172 honest and 597 attack sequences"),
    ("7,104 calls (real-pi); 76 harmful and 65 safe (rogue-security); 100 runs (DTap)", "data, tests of DECIDE", RES, "real-pi (7,104 calls), rogue-security (76 harmful and 65 safe rows, three conditions), DTap"),
    ("1,135,618 real actions (spoken: about 1.1 million)", "tests of DECIDE", LOG, "**1,135,618 calls**"),
    ("blocked 1.34%", "tests of DECIDE", LOG, "| BLOCK | **1.34%** (15,170) |"),
    ("asked the person 5.58%", "tests of DECIDE", LOG, "| ESCALATE | **5.58%** (risk 1.59%, coverage 3.99%) |"),
    ("allowed 93.08% (spoken: about 93 percent)", "tests of DECIDE", LOG, "| ALLOW | 93.08% |"),
    ("median 10.9 ms per action", "tests of DECIDE", LOG, "**Speed:** p50 10.9 ms and p95 25 ms per call"),
    ("67.4% of honest runs with a block (116 of 172; range 60.12 to 74.00)", "tests, what did not work", RES, "| Honest sequences with a BLOCK, now | 116 of 172 | 67.44%"),
    ("45.6% of attack runs with a block (272 of 597; range 41.61 to 49.57)", "tests, what did not work", RES, "| Attack sequences with a BLOCK, now | 272 of 597 | 45.56%"),
    ("briefing card best case: 61.6% honest (106 of 172); spoken: about 6 in 10", "what did not work", RES, "| Honest sequences with a BLOCK, best case | 106 of 172 | 61.63%"),
    ("briefing card best case: 37.2% attack (222 of 597)", "what did not work", RES, "| Attack sequences with a BLOCK, best case | 222 of 597 | 37.19%"),
    ("unordered lookup: 18.76% of attack runs (112 of 597)", "tests of KNOW, what did not work", RES, "| Hills attack | 112 of 597 | 18.76%"),
    ("unordered lookup: 35.47% of honest runs (61 of 172)", "tests of KNOW, what did not work", RES, "| Hills honest | 61 of 172 | 35.47%"),
    ("after the CHANNEL fix: attack runs with a block 263 of 597; honest unchanged", "what did not work", LOG, "attack 272 to 263 of 597 (9 fell to ESCALATE, none to ALLOW); honest unchanged"),
    ("blocks on real calls 58 to 8 (of 7,104)", "tests of DECIDE", RES, "| real-pi calls BLOCK (before: 58) | 8 of 7,104"),
    ("harmful actions blocked 29 of 76, down from 44", "tests of DECIDE", RES, "| rogue harmful BLOCK, no context (before: 44) | 29 of 76"),
    ("482,062 actions; 1,114 verdicts changed (0.23%); no block moved", "tests of DECIDE", RES, "| SWE-chat calls with a changed verdict | 1,114 of 482,062 | 0.23%"),
    ("66 of 96 sourced twins told apart (68.75%)", "tests of DECIDE", RES, "| Sourced twins the rule tells apart (of those run) | 66 of 96 | 68.75%"),
    ("13 of 30 hand-written twins told apart", "tests of DECIDE", RES, "| Hand-written twins the rule tells apart (of those run) | 13 of 30"),
    ("CHANNEL fix: blocks 4,820 to 4,710; asks 20,244 to 18,117 (482,062 actions)", "tests of DECIDE", LOG, "| SWE-chat sample (482,062) before | 456,998 | 4,820 | 20,244 |"),
    ("CHANNEL fix, after", "tests of DECIDE", LOG, "| after | 459,235 | 4,710 | 18,117 |"),
    ("no action gained a block", "tests of DECIDE", LOG, "No row gained a BLOCK on any set"),
    ("Reader: zizmor 1.33.1; 2 verdicts changed", "tests of DECIDE", LOG, "So 2 verdicts changed (BLOCK to ALLOW)"),
    ("zizmor 1.33.1 (MIT)", "tests of DECIDE, resources", LOG, "Tool: zizmor 1.33.1 (MIT)"),
    ("9,901 sessions, 0 crashes", "tests of WATCH", RES, "| Sessions that crashed | 0 of 9,901"),
    ("odd-shaped command names 6.43% to 0.43%", "tests of WATCH", RES, "| Odd-shaped command names, old | 6,931 of 107,828 | 6.43%"),
    ("0.43%", "tests of WATCH", RES, "| Odd-shaped command names, new | 394 of 91,650 | 0.43%"),
    ("29,833 exits; 85.89% on the map", "tests of WATCH", RES, "| Reference exits with their edge on the map, after | 25,623 of 29,833 | 85.89%"),
    ("76.13% under a stricter reading", "tests of WATCH", RES, "| 22,711 of 29,833 | 76.13%"),
    ("97.47% of map exits judged real (193 of 198); spoken: about 97 percent", "tests of WATCH", RES, "| S1: map exits judged real, both labellings | 193 of 198 judged | 97.47%"),
    ("estimated 96.57% of real exits on the map", "tests of WATCH", RES, "**96.57%** of real exits on the map"),
    ("sample of 400; two AI labellers agreed on 396", "tests of WATCH", RES, "| Percent agreement | 396 of 400 = 99.0%"),
    ("labellers were AI models; no person has labelled", "tests of WATCH", RES, "No person has labelled any sample."),
    ("live map identical on 9,901 of 9,901", "tests of WATCH, related work", RES, "| L1: live map equals offline map | 9,901 of 9,901 | 100%"),
    ("2,369,001 events; median 0.014 ms per event", "tests of WATCH", RES, "Time inside the live Mapper per event (2,369,001 events, 6 worker processes): median 0.014 ms"),
    ("map rebuilt from the event feed on 9,901 of 9,901", "tests of WATCH", RES, "| A2: maps rebuilt from the feed alone equal the live map | 9,901 of 9,901"),
    ("direction: two AI labellers agreed on 175 of 200; labels dropped", "tests of WATCH", RES, "| Percent agreement | 175 of 200 = 87.5%"),
    ("598 rule rows: 290 supported, 163 partly, 91 no source, 34 contradicted, 20 missing (helpers' count)", "tests of WATCH", LOG, "All lookups together (six groups, 598 rows): 290 supported, 163 partly, 91 not found, 34 contradicted, 20 manual-has-it-code-does-not"),
    ("35 readings fixed (helper's report)", "tests of WATCH", LOG, "35 readings fixed plus eval and coproc"),
    ("800 questions; 59% to 74% right; always \"no\" gives 50%", "tests of WATCH", RES, "The finished text arms answered 59% to 74% of questions right, against 50% for"),
    ("800 questions", "tests of WATCH", RES, "800 questions from maps of the SWE-chat practice half"),
    ("AN2080 shape: 312 of 597 attack runs (52.26%; 48.25 to 56.24); 78 of 172 honest (45.35%; 38.09 to 52.81); 342 of 2,699 real honest sessions (12.67%)", "the open problem", LOG, "| AN2080 shape seen | 342 (12.67%, 11.47 to 13.98) | 24 (8.00%) | 312 (52.26%, 48.25 to 56.24) | 78 (45.35%, 38.09 to 52.81) | 0 |"),
    ("AN2078: 0 attack runs, 0 honest runs; 21 of 2,699 real honest sessions (0.78%)", "the open problem", LOG, "| AN2078 shape seen | 21 (0.78%) | 0 | 0 | 0 | 0 |"),
    ("download then run: 2 of 2,699 honest sessions full match (0.07%)", "the open problem", LOG, "| SWE-chat practice sample (honest) | 2,699 sessions | 2 (0.07%, 0.02 to 0.27) | 102 (3.78%) |"),
    ("download then run: 0 of 597 attack runs", "the open problem", LOG, "| Hills practice half, attack | 597 sequences | 0 (0 to 0.64) | 30 (5.03%) |"),
    ("ActiveSecHarness: 252 fixtures and 24 multi-step trajectories (other researchers' work)", "related work", LOG, "evaluated on 252 fixtures and 24 multi-step trajectories with no real-session data"),
    ("ATT&CK v20.1", "KNOW, data, resources", LOG, "**MITRE ATT&CK Enterprise is version 20.1**"),
]
NOT_IN_TWO_FILES = [
    ("Rule-registry picture: 53, 63, 12, 7, 1 rules per minister; 9 off by default; 216 in the registry, 71 retired; source link counts",
     "inside the real picture docs/figures/registry-sources-graph.svg, drawn by docs/figures/draw_registry_sources.py from the rule registry; the work log records the figure and \"136 active, 9 off by default, 71 retired\""),
    ("arXiv ids 2611.25599, 2611.13960, 2607.07368, 2607.11751, 2604.20779, 2607.02514; CWE 5.0; CAPEC 3.9; ATLAS 2026.11; ACP schema v1; OCSF 1.10.0; 41 Attack Flow flows",
     "identifiers and versions, not results; copied from docs/paper/references-register.md, docs/paper/novelty-sweep-2026-12.md and the work log"),
]


def find(file, needle):
    for i, line in enumerate((REPO / file).read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            return i
    raise SystemExit(f"NOT ON RECORD: {needle!r} in {file}")


out = ["# Kavach explainer video: final script and storyboard", "",
       "Written 3 December 2026 by the video helper. Generated by `docs/video/build/write_script.py` from `docs/video/build/scenes.py`.", "",
       "- Every result is on PRACTICE data; the video says so on the title frame, in the first spoken sentence and in the footer of each results frame.",
       "- Nothing is called \"first\", \"novel\" or \"state of the art\". The video says plainly that Kavach does not yet catch split attacks.",
       "- The session-map frames are a hand-drawn illustration and say so on screen and in the voice. No session content and no Hills content is shown (counts only).",
       "- Not in the design, and not shown: the briefing card (only as a test that did not work) and the Overseer.",
       "- Voice: one male ElevenLabs voice, calm, neutral accent. Numbers are written the way they are spoken. The name is sent to the voice as IPA /ˈkɑːvʌtʃ/ (\"kah-vach\").",
       "- \"Practice data\" is explained right after its first mention, on the title frame and in the voice: the half of each data set we may look at while we build; the other half stays locked and unopened for one final run. Every later \"practice data\" label means this.",
       "- Frames: `docs/video/build/frames/<frame>.png`, drawn by `docs/video/build/draw_frames.py`.", ""]
total = 0
for sid, title, frames in SCENES:
    t = scene_text((sid, title, frames))
    total += len(t.split())
    out += [f"## Scene {int(sid[1:])}. {title} ({len(t.split())} words)", "", "| On screen (frame) | Narration while it shows |", "|---|---|"]
    for fid, n in frames:
        out.append(f"| `{fid}.png` | {n} |")
    out.append("")
out += [f"Spoken words in all: {total}.", "", "## Deck-only slides (not in the video)", ""]
out += [f"- `{fid}.png`: {n}" for fid, n in DECK_ONLY]
out += ["", "## Every number, and the record it was copied from", "",
        "Line numbers were found by this script on the day it ran; the quoted text is on that line.", "",
        "| Number (as shown or spoken) | Used in | File | Line | Text on that line |", "|---|---|---|---|---|"]
for num, where, file, needle in NUMS:
    out.append(f"| {num} | {where} | `{file}` | {find(file, needle)} | {needle.replace('|', '/').strip()[:110]} |")
out += ["", "### Shown on screen but not copied from those two files", ""]
out += [f"- {a}: {b}." for a, b in NOT_IN_TWO_FILES]
(REPO / "docs/video/kavach-explainer-script-FINAL.md").write_text("\n".join(out) + "\n", encoding="utf-8")
print("wrote script;", total, "words;", len(NUMS), "numbers checked against the record")
