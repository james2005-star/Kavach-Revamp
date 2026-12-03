"""The one place that holds the narration and the frame order of the Kavach explainer.

Each scene has one audio file. A scene is a list of (frame id, narration spoken while that frame shows).
A frame with "zoom" moves slowly in on that part of the whole-design frame before the next frame.
`python3 scenes.py` writes scenes.json (used by the deck builder) and prints the word and character counts.
In the text sent to the voice, "Kavach" is given as IPA (see SPOKEN_NAME); the script shows the plain word.
"""
import json
from pathlib import Path

SPOKEN_NAME = "/ˈkɑːvʌtʃ/"   # "kah-vach": long "ah" as in "car", then "a" as in "much" (Hindi कवच)

SCENES = [
    ("s01", "Title", [
        ("01-title", "Kavach is a security system for teams of AI coding agents. Every result in this video is on practice data. "
                     "Practice data means the half of each data set we are allowed to look at while we build. "
                     "The other half stays locked and unopened, for one final run, so the final numbers are not tuned to data we have already seen."),
    ]),
    ("s02", "The problem", [
        ("02a-problem-team", "AI coding agents run commands, edit files and reach the internet with the developer's permissions. "
                             "In a team, that allows a split attack: one agent reads a private file, another copies it, a third sends it out."),
        ("02b-problem-chain", "Each step looks normal. Only the chain is harmful. In the MiniLab study, a monitor reading each agent separately "
                              "flagged three point four percent of successful distributed attacks, against eighty-two point four percent "
                              "when a single agent did the same task."),
    ]),
    ("s03", "The idea", [
        ("03-idea-os", "Operating systems have met this before. A kernel hook can pause one call before it runs, but sees only that call. "
                       "Provenance graphs, as in SLEUTH and HOLMES, see the whole machine, but only from logs, afterwards. "
                       "Kavach brings both ideas to agent teams."),
    ]),
    ("s04", "The whole design", [
        ("04-whole", "The design has three parts. Watch: the Mapper draws every action of every agent onto one live session map. "
                     "Decide: a door guard holds each action, and a Parliament of five ministers judges it. "
                     "Know: public sources feed a rule registry and a knowledge graph."),
    ]),
    ("s05", "Decide", [
        ("05a-whole-decide", "First, decide."),
        ("05b-parliament", "The Clerk names the kind of action. The Reader looks inside the file. "
                           "Four ministers judge the single action: secrets, dangerous commands, data leaving, and fit to the task. "
                           "The context minister judges the whole session. The Speaker answers: allow, block, or ask the person. "
                           "Rules decide. No AI model does."),
    ]),
    ("s06", "Watch", [
        ("06a-whole-watch", "Next, watch."),
        ("06b-map-1", "Each action is drawn onto the map as it happens:"),
        ("06c-map-2", "which agent started which, the files it touched,"),
        ("06d-map-3", "the programs it ran,"),
        ("06e-map-4", "the hosts it reached. The ministers read this live map, Channel first."),
        ("06f-map-read", "The context minister reads it for attack patterns that MITRE has published. This picture is an illustration, not a real session."),
    ]),
    ("s07", "Know", [
        ("07a-whole-know", "Then, know."),
        ("07b-know", "Every rule cites a public source."),
        ("07c-real-registry", "The registry holds one hundred and thirty-six active rules."),
        ("07d-real-kg", "The knowledge graph, built only from published data, holds one hundred and twenty-six written-up attack chains. "
                        "Of the one thousand six hundred and thirty-eight chain steps that name a technique, our rules cite one hundred and thirty-eight. "
                        "That counts citations, not attacks caught."),
    ]),
    ("s08", "The data", [
        ("08-data", "Honest work comes from SWE-chat, a public set of real coding-agent sessions. "
                    "Split attacks come from Hills and colleagues; we show only counts. Both were cut in two before we read them."),
    ]),
    ("s09", "The tests", [
        ("09a-tests-decide", "Now the tests. Decide: on about one point one million real developer actions, Kavach allowed about ninety-three percent, "
                             "blocked one point three four percent, and asked the person on five point five eight percent."),
        ("09b-tests-watch", "Watch: on nine thousand nine hundred and one sessions, the live map equalled the map drawn afterwards, every time. "
                            "Two AI labellers judged about ninety-seven percent of the map's exits to be real. No person has checked that yet."),
        ("09c-tests-know", "Know: the tests are the counts you just saw."),
        ("09d-not-work", "Three ideas did not work. Checking one action at a time put a block in sixty-seven point four percent of honest runs, "
                         "against forty-five point six percent of attack runs. A briefing card left about six in ten honest runs blocked "
                         "even in its best case. And an unordered knowledge-graph lookup matched honest runs more often than attacks."),
        ("09e-open-problem", "The open problem is the split attack itself. The context minister's patterns, built exactly as MITRE states them, "
                             "do not yet tell attack from honest work: one shape appeared in about half of the attack runs, "
                             "and about half of the honest runs. Kavach does not yet catch split attacks. This is under research."),
    ]),
    ("s10", "Related work", [
        ("10-related", "Kavach is not the only guard. Inline guards with rules and memory already exist, and other studies already show "
                       "that per-agent monitors miss split attacks. What Kavach adds is measurement: a session map checked on thousands of real sessions, "
                       "rules that each cite a public source, and results with error ranges, failures included."),
    ]),
    ("s11", "Status", [
        ("11-status", "Built: the door guard, the Clerk, four ministers, the Speaker, the Mapper, the live map and the rule registry. "
                      "Being built: the Reader, the context minister, and ministers that read the map. "
                      "Planned: labels from the team, and one final run on the locked data. Thank you."),
    ]),
]
ZOOM = {"05a-whole-decide": "DECIDE", "06a-whole-watch": "WATCH", "07a-whole-know": "KNOW"}
DECK_ONLY = [("12a-resources", "Resources, part 1: the public security data, tools and standards used. Not in the video."),
             ("12b-resources", "Resources, part 2: the papers and data sets named. Not in the video.")]


def scene_text(scene, spoken=False):
    t = " ".join(n for _, n in scene[2])
    return t.replace("Kavach", SPOKEN_NAME) if spoken else t


if __name__ == "__main__":
    words = chars = 0
    out = []
    for sid, title, frames in SCENES:
        t = scene_text((sid, title, frames))
        words += len(t.split())
        chars += len(t)
        print(f"{sid} {title:18s} {len(t.split()):4d} words {len(t):5d} chars")
        for fid, n in frames:
            out.append({"scene": sid, "title": title, "frame": fid, "narration": n})
    for fid, n in DECK_ONLY:
        out.append({"scene": "deck", "title": "Resources", "frame": fid, "narration": n})
    print("total", words, "words", chars, "chars; about", round(chars / 15), "s at 15 characters a second")
    (Path(__file__).parent / "scenes.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
