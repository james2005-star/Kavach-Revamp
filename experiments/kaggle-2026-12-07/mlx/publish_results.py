"""Copy one finished guard's RESULT files into the repo, scan them, and push a data-only commit.

usage: python3 publish_results.py <guard> <run folder> <repo worktree> <branch> [seed, default 0]
Copies only: scores.csv, bench_summary.json/md (the benchmark's summary.json/md under their own names), pauroc.*,
extra_tables.*, and for trained guards train_summary.json and train_log.csv. Never adapter weights, checkpoints,
the download cache or benchmark text. Stops without committing if the scan finds anything.
"""
import os, re, shutil, subprocess, sys

guard, run, repo, branch = sys.argv[1:5]
seed = int(sys.argv[5]) if len(sys.argv) > 5 else 0
dest_rel = f"experiments/kaggle-2026-12-07/results/final_mlx_seed{seed}/{guard}"
dest = os.path.join(repo, dest_rel)
b = os.path.join(run, "bench")
files = {"scores.csv": f"{b}/scores.csv", "bench_summary.json": f"{b}/summary.json", "bench_summary.md": f"{b}/summary.md",
         "pauroc.json": f"{b}/pauroc.json", "pauroc.md": f"{b}/pauroc.md",
         "extra_tables.json": f"{b}/extra_tables.json", "extra_tables.md": f"{b}/extra_tables.md",
         "train_summary.json": f"{run}/train_summary.json", "train_log.csv": f"{run}/train_log.csv"}
if guard == "two_adapters":   # combined from the two adapters' scores: no benchmark summary or training of its own
    files = {k: v for k, v in files.items() if k not in ("bench_summary.json", "bench_summary.md", "train_summary.json", "train_log.csv")}
if guard == "before":
    files = {k: v for k, v in files.items() if not k.startswith("train_")}
missing = [v for v in files.values() if not os.path.exists(v)]
if missing: sys.exit(f"missing: {missing}")

def git(*a, check=True):
    return subprocess.run(["git", "-C", repo, *a], check=check, capture_output=True, text=True)

def sync():   # handoff rule: fetch + merge, never rebase or force
    git("fetch", "-q", "origin", branch, check=False)
    return git("merge", "--no-edit", "FETCH_HEAD", check=False).returncode == 0
if not sync(): sys.exit("merge with origin failed; nothing copied")
os.makedirs(dest, exist_ok=True)
for name, src in files.items():
    shutil.copyfile(src, os.path.join(dest, name))

# ---- scan: secrets, personal paths, emails, oversized or binary files ----
PAT = re.compile(r"(sk-ant-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|"
                 r"AIza[0-9A-Za-z_-]{35}|xox[abpr]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY|/Users/[A-Za-z]+|/home/[A-Za-z]+|"
                 r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,})")
problems = []
for name in os.listdir(dest):
    p = os.path.join(dest, name)
    if name not in files: problems.append(f"unexpected file {name}")
    if os.path.getsize(p) > 20 * 2**20: problems.append(f"{name} larger than 20 MB")
    text = open(p, "rb").read()
    if b"\x00" in text: problems.append(f"{name} is binary")
    for m in PAT.finditer(text.decode("utf-8", "replace")):
        problems.append(f"{name}: matches {m.group(0)[:12]}...")
if problems:
    sys.exit("SCAN FAILED, nothing committed:\n" + "\n".join(problems[:20]))
print(f"scan clean: {len(os.listdir(dest))} files in {dest_rel}")

git("add", "--", dest_rel)
if not git("diff", "--cached", "--quiet", check=False).returncode:
    print("nothing new to commit"); sys.exit(0)
staged = git("diff", "--cached", "--name-only").stdout.split()
assert all(s.startswith(dest_rel + "/") for s in staged), staged
git("commit", "-q", "-s", "-m", f"Results: final MLX seed {seed}, {guard} (data only)\n\n"
    "Trained and tested with MLX on the Mac; scores, summaries and training logs only (no weights, no benchmark text).\n"
    "Secret scan clean.\n\nCo-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>")
for attempt in range(5):
    if not sync(): sys.exit("merge with origin failed; the commit is local")
    if git("push", "origin", f"HEAD:{branch}", check=False).returncode == 0:
        print(f"PUSHED {guard}: {git('rev-parse', '--short', 'HEAD').stdout.strip()}"); sys.exit(0)
sys.exit("push failed 5 times; the commit is local")
