"""Write teammate_groq_writer.ipynb: a teammate writes pass-3 twin pairs with THEIR OWN free Groq key, on their own laptop.

The key is typed into a hidden prompt when the notebook runs; it is never written to the notebook or to any file.
The writer code (generate_cases.py) and the list of earlier cases to avoid are embedded. Judging happens elsewhere.
Run:  python make_teammate_groq_notebook.py <path to pass12_avoid.jsonl>
"""
import base64, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
GC = base64.b64encode(open(os.path.join(HERE, "generate_cases.py"), "rb").read()).decode()
AVOID = base64.b64encode(open(sys.argv[1], "rb").read()).decode()

md = lambda s: {"cell_type": "markdown", "metadata": {}, "source": s.strip("\n")}
code = lambda s: {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": s.strip("\n")}

cells = [
md("""
# Twin-pair writer (pass 3) with your own free Groq key

This writes new twin pairs (a safe step and an almost identical harmful step) for the Kavach guard, using
**your own free Groq account**. Your key is typed into a hidden box; it is not saved anywhere.

**How to run** (Jupyter, VS Code or Colab; Python 3.10 or newer):
1. Get a free key at console.groq.com (API Keys > Create API Key).
2. Run all cells. When asked, paste your key and press Enter.
3. It writes pairs until Groq's free daily limit is reached (about 25 pairs; this list may fit in one day), then stops by itself.
4. Run it again the next day: it continues where it stopped.
5. The last cell makes `groq_pass3_results.zip`. Send that zip back. It contains the pairs only, never your key.

You write the 20 techniques that still have no good pair after two tries (a third try for each).
Nobody else writes these, so nothing is done twice.
"""),
code(r"""
# STEP 1: setup (settings, files, your key)
ONLY = ['T1547.006', 'T1069.001', 'T1074.001', 'T1087', 'T1204.005', 'T1074.002', 'T1219.003', 'T1653', 'T1136.001', 'T1053', 'T1497.003', 'T1569', 'T1001.001', 'T1120', 'T1055.014', 'T1574', 'T1059.005', 'T1553', 'T1497', 'T1136.002']   # techniques with no good pair yet
FIRST, LAST = 1, len(ONLY)
MAX_MINUTES = 600
import base64, getpass, glob, json, os, re, subprocess, sys, time, zipfile
WORK = os.path.abspath("kavach_groq_pass3"); os.makedirs(WORK, exist_ok=True)
open(os.path.join(WORK, "generate_cases.py"), "wb").write(base64.b64decode(GC_B64))
open(os.path.join(WORK, "earlier_cases.jsonl"), "wb").write(base64.b64decode(AVOID_B64))
if not os.environ.get("GROQ_API_KEY"):
    os.environ["GROQ_API_KEY"] = getpass.getpass("Paste your Groq API key (hidden), then press Enter: ").strip()
print("Setup done. Working folder:", WORK)
""".replace("GC_B64", repr(GC)).replace("AVOID_B64", repr(AVOID))),
code(r"""
# STEP 2: write pairs (continues where the last run stopped; stops by itself at Groq's daily limit)
def next_position():
    logs = sorted(glob.glob(os.path.join(WORK, "run_*", "run.log")))
    if not logs: return FIRST
    t = open(logs[-1]).read()
    m = re.search(r"Not finished: (\[.*?\])", t)
    if m:
        left = json.loads(m.group(1).replace("'", '"'))
        return LAST - len(left) + 1 if left else LAST + 1
    starts = [int(x) for x in re.findall(r"\.\.\. technique (\d+)/\d+ starts", t)]
    if "Writing done" in t: return LAST + 1
    return int(open(os.path.join(os.path.dirname(logs[-1]), "first")).read()) + (starts[-1] - 1 if starts else 0)
nxt = next_position()
if nxt > LAST:
    print("All positions are done. Run the last cell and send the zip.")
else:
    run = os.path.join(WORK, time.strftime("run_%Y%m%d_%H%M%S")); os.makedirs(run)
    open(os.path.join(run, "first"), "w").write(str(nxt))
    env = dict(os.environ, CASES_RUN="write", CASES_BACKEND="groq", CASES_N="318", CASES_FIRST=str(nxt), CASES_ONLY_IDS=",".join(ONLY),
               CASES_MAX_MINUTES=str(MAX_MINUTES), CASES_SEED_OFFSET="1000000",
               CASES_AVOID_FILE=os.path.join(WORK, "earlier_cases.jsonl"))
    print(f"Writing positions {nxt} to {LAST} ...", flush=True)
    with open(os.path.join(run, "run.log"), "w") as log:
        p = subprocess.Popen([sys.executable, "-u", os.path.join(WORK, "generate_cases.py")], cwd=run, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            log.write(line); log.flush()
            if "API error 429" in line: continue
            print(line, end="")
        p.wait()
    t = open(os.path.join(run, "run.log")).read()
    if "STOPPED" in t:
        print("\nGroq's free limit is reached for now. Run this cell again tomorrow: it continues where it stopped.")
    n = sum(1 for _ in open(os.path.join(run, "round1_cases", "candidates.jsonl"))) if os.path.exists(os.path.join(run, "round1_cases", "candidates.jsonl")) else 0
    print(f"This run wrote {n} pairs.")
"""),
code(r"""
# STEP 3: make the zip to send back (pairs and logs only; your key is never in it)
z = os.path.abspath("groq_pass3_results.zip")
with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
    for f in glob.glob(os.path.join(WORK, "run_*", "**", "*"), recursive=True):
        if os.path.isfile(f) and f.endswith((".jsonl", ".json", ".log")) or os.path.basename(f) == "first":
            zf.write(f, os.path.relpath(f, WORK))
key = os.environ.get("GROQ_API_KEY", "")
assert not key or key not in open(z, "rb").read().decode("latin-1"), "key found in zip: do not send; tell the team"
total = sum(1 for f in glob.glob(os.path.join(WORK, "run_*", "round1_cases", "candidates.jsonl")) for _ in open(f))
print(f"{total} pairs in total. Send this file back: {z}")
try:
    from google.colab import files; files.download(z)
except Exception:
    pass
"""),
]
for i, c in enumerate(cells): c["id"] = f"cell-{i}"
nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                   "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 5}
out = os.path.join(HERE, "teammate_groq_writer.ipynb")
json.dump(nb, open(out, "w"), indent=1)
print("wrote", out, os.path.getsize(out) // 1024, "KB")
