#!/usr/bin/env python3
"""run.py -- ask one local model (through Ollama on localhost only) every question of one arm.

Run:  python3 -I evaluation/maptest/run.py --arm A|B|C --model NAME [--layout spring|circle]
                                            [--set test|debug] [--limit N] [--buckets b1,b2]
Resumable: answers are appended to <DATA>/answers[_debug]/<arm>__<model>[__<layout>].jsonl and a
question that already has a final row is skipped. Temperature 0, seed 1, one question per call,
no chat history. Model output is stored as text and parsed later; nothing in it is executed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

DATA = "/Users/ishani/Desktop/kavach-data/maptest"
URL = "http://localhost:11434/api/chat"
NUM_PREDICT = 2048          # cap on thinking + answer tokens; hitting it leaves no answer (= wrong)
# Thinking: off where the model lets it be switched off; gpt-oss cannot switch it off, so its lowest
# level is used; qwen2.5vl has no thinking mode. (Timing probe: with thinking on, qwen3:8b needed
# 70-80 s for a 20-node map on this machine, which makes 8,000 calls impossible to run.)
THINK = {"qwen3:8b": False, "gemma4:12b": False, "gemma4:26b": False, "gpt-oss:20b": "low"}
TIMEOUT_S = 900             # per question; a timeout is final and counted as wrong
CTX_TIERS = (4096, 8192, 16384, 32768, 65536, 131072)
CHARS_PER_TOKEN = 2.0       # deliberately low: debug prompts measured 2.1 to 3.5 chars per token
PICTURE_TOKENS = 3000
FINAL_ERRORS = ("timeout", "context too small", "prompt cut short")


def model_ctx_limit(model):
    req = urllib.request.Request("http://localhost:11434/api/show", data=json.dumps({"model": model}).encode(),
                                 headers={"Content-Type": "application/json"})
    info = json.load(urllib.request.urlopen(req, timeout=60)).get("model_info", {})
    for k, v in info.items():
        if k.endswith(".context_length"):
            return int(v)
    return 8192


def pick_ctx(need, limit):
    for t in CTX_TIERS:
        if t >= need and t <= limit:
            return t
    return limit if limit >= need else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", required=True, choices=["A", "B", "C"])
    ap.add_argument("--model", required=True)
    ap.add_argument("--layout", default="")
    ap.add_argument("--set", default="test", choices=["test", "debug"])
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--buckets", default="")
    a = ap.parse_args()
    if a.arm == "B" and a.layout not in ("spring", "circle"):
        sys.exit("arm B needs --layout spring|circle")
    pdir = os.path.join(DATA, "prompts" if a.set == "test" else "prompts_debug")
    adir = os.path.join(DATA, "answers" if a.set == "test" else "answers_debug")
    os.makedirs(adir, exist_ok=True)
    # the prompt index must match its saved fingerprint before any call
    idx_path = os.path.join(pdir, "index.jsonl")
    want = open(os.path.join(pdir, "prompts.sha256")).read().split()[0]
    if hashlib.sha256(open(idx_path, "rb").read()).hexdigest() != want:
        sys.exit("prompt index does not match its fingerprint; stop")
    rows = [json.loads(ln) for ln in open(idx_path, encoding="utf-8")]
    if a.buckets:
        keep = set(a.buckets.split(","))
        rows = [r for r in rows if r["bucket"] in keep]
    tag = "%s__%s" % (a.arm, a.model.replace(":", "_").replace("/", "_")) + ("__" + a.layout if a.layout else "")
    out_path = os.path.join(adir, tag + ".jsonl")
    done = set()
    if os.path.exists(out_path):
        for ln in open(out_path, encoding="utf-8"):
            r = json.loads(ln)
            if not r.get("error") or r["error"] in FINAL_ERRORS:
                done.add(r["qid"])
    limit = model_ctx_limit(a.model)
    n = 0
    with open(out_path, "a", encoding="utf-8") as out:
        for r in rows:
            if r["qid"] in done:
                continue
            if a.limit and n >= a.limit:
                break
            n += 1
            prompt = open(os.path.join(pdir, a.arm, r["qid"] + ".txt"), encoding="utf-8").read()
            if hashlib.sha256(prompt.encode()).hexdigest() != r["sha_" + a.arm]:
                sys.exit("prompt %s changed since it was fingerprinted; stop" % r["qid"])
            msg = {"role": "user", "content": prompt}
            need = int(len(prompt) / CHARS_PER_TOKEN) + NUM_PREDICT + 256
            if a.arm == "B":
                png = open(os.path.join(pdir, "pictures", "%s.%s.png" % (r["session"], a.layout)), "rb").read()
                if hashlib.sha256(png).hexdigest() != r["sha_pictures"][a.layout]:
                    sys.exit("picture for %s changed since it was fingerprinted; stop" % r["qid"])
                msg["images"] = [base64.b64encode(png).decode()]
                need += PICTURE_TOKENS
            rec = {"qid": r["qid"], "arm": a.arm, "model": a.model, "layout": a.layout, "error": ""}
            ctx = pick_ctx(need, limit)
            if ctx is None:
                rec["error"] = "context too small"
                rec["need_tokens_estimate"] = need
            else:
                body = {"model": a.model, "messages": [msg], "stream": False, "keep_alive": "30m",
                        "options": {"temperature": 0, "seed": 1, "num_ctx": ctx, "num_predict": NUM_PREDICT}}
                if a.model in THINK:
                    body["think"] = THINK[a.model]
                t0 = time.time()
                try:
                    req = urllib.request.Request(URL, data=json.dumps(body).encode(),
                                                 headers={"Content-Type": "application/json"})
                    res = json.load(urllib.request.urlopen(req, timeout=TIMEOUT_S))
                    m = res.get("message", {})
                    rec.update({"content": m.get("content", ""), "thinking_chars": len(m.get("thinking") or ""),
                                "done_reason": res.get("done_reason", ""), "num_ctx": ctx,
                                "prompt_tokens": res.get("prompt_eval_count", 0),
                                "output_tokens": res.get("eval_count", 0),
                                "load_s": round(res.get("load_duration", 0) / 1e9, 3),
                                "model_s": round(res.get("total_duration", 0) / 1e9, 3)})
                    # Ollama cuts a prompt that is longer than num_ctx without saying so. Check every call:
                    # the counted prompt tokens must leave room in the window, and must not be far
                    # fewer than the prompt's length implies (picture tokens only add to the count).
                    rec["prompt_chars"] = len(prompt)
                    if (rec["prompt_tokens"] + rec["output_tokens"] >= ctx
                            or rec["prompt_tokens"] <= 0
                            or len(prompt) / rec["prompt_tokens"] > 4.5):
                        rec["error"] = "prompt cut short"
                except urllib.error.HTTPError as e:
                    rec["error"] = "http %s: %s" % (e.code, e.read().decode("utf-8", "replace")[:300])
                except Exception as e:  # timeout, connection refused, ...
                    name = type(e).__name__
                    rec["error"] = "timeout" if "timed out" in str(e).lower() or "Timeout" in name else "call failed: " + name
                rec["wall_s"] = round(time.time() - t0, 3)
            out.write(json.dumps(rec, sort_keys=True) + "\n")
            out.flush()
            if rec["error"] and rec["error"] not in FINAL_ERRORS:
                print("stopping on error:", rec["error"], file=sys.stderr)
                sys.exit(2)
    print("done", tag, "new answers:", n)


if __name__ == "__main__":
    main()
