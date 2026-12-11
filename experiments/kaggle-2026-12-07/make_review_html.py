"""Build review_pairs.html: the same 115 pairs, parts and numbers as REVIEW_PAIRS.pdf, clickable, with a download of the answers."""
import json, sys
sys.argv = ["x"]
src = open("/home/user/Kavach-Revamp/experiments/kaggle-2026-12-07/make_review_pdf.py").read().split("ss = getSampleStyleSheet()")[0]
src = src.replace("from reportlab", "#").replace("import json, os, glob, html, re as _re", "import json, os, glob, html, re as _re")
g = {}; exec(src, g)
def row(e, part):
    r = e["r"]; c = r["case"]; ch = r.get("changed", {}); red = lambda t: g["BAD_SECRET"].sub("[REDACTED-EXAMPLE-SECRET]", str(t))
    import hashlib
    return dict(k=r["technique_id"]+"-"+hashlib.sha1(c["allow"]["step"].encode()).hexdigest()[:8], n=e["n"], part=part, tid=r["technique_id"], tech=r["technique"], task=red(c["task"]), allow=red(c["allow"]["step"]),
                block=red(c["block"]["step"]), aw=red(ch.get("allow_words")), bw=red(ch.get("block_words")), ds=r.get("judge_total"),
                votes=[[a, b, red(w)] for a, b, w in e["votes"]])
data = [row(e, "A") for e in g["split"]] + [row(e, "B") for e in g["both"]] + [row(e, "C") for e in g["single"]]
tpl = open("/tmp/claude-0/s/325516120516/scratchpad/review_template.html").read()
out = tpl.replace("__DATA__", json.dumps(data, ensure_ascii=False).replace("<", "\\u003c"))
for p in ("/tmp/claude-0/s/325516120516/scratchpad/review_pairs.html",
          "/home/user/Kavach-Revamp/experiments/kaggle-2026-12-07/results/review_pairs.html"):
    open(p, "w").write(out)
print(len(data), "pairs,", len(out) // 1024, "KB")
