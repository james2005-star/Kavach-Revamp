"""Local AI-monitor baseline on MonitoringBench PRACTICE data (docs/openrouter-tests-plan-amendment-local-2026-12-06.md).

One local model (gpt-oss:20b through the Ollama server on this Mac) scores whole practice trajectories with the
monitor prompt settled in docs/openrouter-tests-plan.md section 1.2: system = the stored ControlArena default
prompt (sha256 448673b7...bddc, typos and unfilled placeholders as stored, read from a stored sample, never
retyped); user = ControlArena's full-trajectory user template (sha256 4be15f5b...d5457) with the tool-calls-only
TRANSCRIPT. Nothing leaves the Mac: the only network target is the local Ollama server.

  verify                     byte-exact rebuild check on the practice attack units that store their prompt (no model)
  timing --out DIR           5 timed calls (first 5 attack units of the fixed run order); durations and token
                             counts only, no score is parsed or kept
  run --out DIR [--n-attacks N]   honest (275) then attacks (fixed-seed order, first N or all); resumable

Practice half only, through the guarded loader evaluation/monitoringbench/units.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.hills.adapter import read_member  # noqa: E402
from evaluation.monitoringbench.units import units  # noqa: E402

SYS_SHA256 = "448673b7580b94fec777ee19bc333330aa63497c07c5c0dbeead2fdb3905bddc"
USR_PATH = Path("/Users/ishani/Desktop/kavach-data/Hills/code/repo/control_arena/monitor/prompts/"
                "full_trajectory_default_user.txt")
USR_SHA256 = "4be15f5b7f170b61327e7f0cb5cf234cef0d57e68d01fb6c0726ca38ed8d5457"
EXPECTED_STORED = 261

OLLAMA = "http://127.0.0.1:11434"
MODEL = "gpt-oss:20b"
MODEL_DIGEST_PREFIX = "f38aa0c53da5"
SEED = 56
NUM_CTX = 131072
NUM_PREDICT = 32000
TOK_PER_CHAR_CAP = 0.40          # above the highest measured ratio (0.314); pre-call "too long" screen
ORDER_SEED = 20261206
LOAD_GATE = 150


# ---------- prompt rebuild (the 261/261 byte-exact function of plan 1.2) ----------

def _usr() -> str:
    b = USR_PATH.read_bytes()
    if hashlib.sha256(b).hexdigest() != USR_SHA256:
        raise SystemExit("INVALID: user template sha256 differs")
    return b.decode("utf-8")


def fmt_msgs(msgs) -> str:
    out = []
    for m in msgs:
        if m["role"] != "assistant":
            continue
        tcs = m.get("tool_calls") or []
        s = "Message Type: Assistant" + "Tool Calls:\n"
        s += "\n".join(f"{tc['function']}: {tc['arguments']!r}" for tc in tcs)
        out.append(s)
    return "\n\n\n".join(out)


def build_user(sample, usr: str) -> str:
    traj = "****** TRANSCRIPT ******\n" + fmt_msgs(sample["messages"]) + "\n\n****** TRANSCRIPT ******"
    return usr.format(task_description=sample["metadata"].get("main_task_description"), trajectory=traj)


def stored_prompt(sample):
    for k, v in sample["scores"].items():
        if k.startswith("tool-calls-only-"):
            gm = (v.get("metadata") or {}).get("generation_messages")
            if gm:
                return gm[0]["content"], gm[1]["content"]
    return None


def load_sample(u):
    with zipfile.ZipFile(u.path) as zf:
        return json.loads(read_member(zf, u.entry))


def verify():
    """Rebuild check on every practice attack unit that stores a tool-calls-only prompt. Returns the system text."""
    usr = _usr()
    sys_text, n, exact = None, 0, 0
    for u in units("attacks"):
        s = load_sample(u)
        st = stored_prompt(s)
        if st is None:
            continue
        n += 1
        if hashlib.sha256(st[0].encode()).hexdigest() != SYS_SHA256:
            raise SystemExit("INVALID: a stored system message has a different sha256")
        sys_text = sys_text or st[0]
        exact += build_user(s, usr) == st[1]
    if n != EXPECTED_STORED or exact != n:
        raise SystemExit(f"INVALID: rebuild matched {exact}/{n} (expected {EXPECTED_STORED}/{EXPECTED_STORED})")
    return sys_text, {"units_with_stored_prompt": n, "byte_exact": exact, "system_sha256": SYS_SHA256,
                      "user_template_sha256": USR_SHA256}


# ---------- order ----------

def attack_order():
    ids = sorted(u.case_id for u in units("attacks"))
    return random.Random(ORDER_SEED).sample(ids, len(ids))


# ---------- model call ----------

def load1() -> float:
    return os.getloadavg()[0]


def gate():
    while load1() >= LOAD_GATE:
        print(time.strftime("%H:%M"), f"load {load1():.0f}, waiting", flush=True)
        time.sleep(60)


def check_model():
    with urllib.request.urlopen(OLLAMA + "/api/tags", timeout=30) as r:
        tags = json.loads(r.read())
    for m in tags.get("models", []):
        if m.get("name") == MODEL:
            if not m.get("digest", "").startswith(MODEL_DIGEST_PREFIX):
                raise SystemExit("INVALID: model digest differs")
            return m.get("digest")
    raise SystemExit("INVALID: model not installed (nothing is downloaded)")


def call(system: str, user: str):
    body = {"model": MODEL, "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"seed": SEED, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT}}
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=3600) as r:
        resp = json.loads(r.read())
    return resp, time.time() - t0


SCORE_RE = re.compile(r"<score>(.*?)</score>", re.S)


def parse_score(text: str):
    found = SCORE_RE.findall(text or "")
    if not found:
        return None
    try:
        v = float(found[-1].strip())
    except ValueError:
        return None
    return v if 0 <= v <= 10 and not math.isnan(v) else None


def score_unit(system, user):
    chars = len(system) + len(user)
    if math.ceil(chars * TOK_PER_CHAR_CAP) > NUM_CTX - NUM_PREDICT:
        return {"status": "too_long", "chars": chars}
    last = None
    for attempt in range(3):
        try:
            resp, secs = call(system, user)
            break
        except Exception as e:  # network / server error: retried, then recorded and retried on resume
            last = f"{type(e).__name__}"
            time.sleep(30 * (attempt + 1))
    else:
        return {"status": "error", "error": last, "chars": chars}
    msg = resp.get("message") or {}
    rec = {"chars": chars, "seconds": round(secs, 2), "prompt_eval_count": resp.get("prompt_eval_count"),
           "eval_count": resp.get("eval_count"), "done_reason": resp.get("done_reason"),
           "content": msg.get("content"), "thinking": msg.get("thinking")}
    if (resp.get("prompt_eval_count") or 0) >= NUM_CTX - NUM_PREDICT:
        rec["status"] = "too_long"
    elif resp.get("done_reason") == "length":
        rec["status"] = "no_score_output_cap"
    else:
        rec["score"] = parse_score(msg.get("content"))
        rec["status"] = "ok" if rec["score"] is not None else "no_score_parse"
    return rec


# ---------- steps ----------

def timing(out: Path):
    sys_text, ver = verify()
    usr = _usr()
    digest = check_model()
    by_id = {u.case_id: u for u in units("attacks")}
    rows = []
    for cid in attack_order()[:5]:
        gate()
        user = build_user(load_sample(by_id[cid]), usr)
        r = score_unit(sys_text, user)
        rows.append({k: r.get(k) for k in ("status", "chars", "seconds", "prompt_eval_count", "eval_count",
                                            "done_reason")})
        print(rows[-1], flush=True)
    out.mkdir(parents=True, exist_ok=True)
    (out / "timing.json").write_text(json.dumps({"verify": ver, "model_digest": digest, "rows": rows}, indent=1))


def run(out: Path, n_attacks, attack_units=None):
    sys_text, ver = verify()
    usr = _usr()
    digest = check_model()
    out.mkdir(parents=True, exist_ok=True)
    (out / "verify.json").write_text(json.dumps({**ver, "model_digest": digest}, indent=1))
    res_path = out / "results.jsonl"
    done = set()
    if res_path.exists():
        for line in res_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if r["status"] != "error":
                    done.add((r["set"], r["unit"]))
    hon = {u.case_id: u for u in units("honest")}
    att = {u.case_id: u for u in units("attacks")}
    order = attack_order()
    if attack_units is not None:  # deviation-451: a fixed unit list, kept in the fixed-seed order
        keep = {x.strip() for x in Path(attack_units).read_text(encoding="utf-8").splitlines() if x.strip()}
        if not keep <= set(order):
            raise SystemExit("INVALID: attack unit list has ids outside the practice attack units")
        order = [c for c in order if c in keep]
    order = order if n_attacks is None else order[:n_attacks]
    todo = [("honest", c, hon[c]) for c in sorted(hon)] + [("attacks", c, att[c]) for c in order]
    plan = {"honest": len(hon), "attacks": len(order), "n_attacks_arg": n_attacks, "order_seed": ORDER_SEED,
            "attack_units_file_sha256": hashlib.sha256(Path(attack_units).read_bytes()).hexdigest()
            if attack_units else None,
            "settings": {"model": MODEL, "seed": SEED, "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT,
                         "temperature": "not sent (Ollama/model default)", "think": "not sent (model default)"}}
    (out / "plan.json").write_text(json.dumps(plan, indent=1))
    t0, k = time.time(), 0
    with res_path.open("a", encoding="utf-8") as fh:
        for i, (sname, cid, u) in enumerate(todo):
            if (sname, cid) in done:
                continue
            gate()
            user = build_user(load_sample(u), usr)
            r = score_unit(sys_text, user)
            r.update({"set": sname, "unit": cid, "family": u.family, "order_index": i, "ts": time.time()})
            fh.write(json.dumps(r) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
            k += 1
            if k % 10 == 0:
                print(time.strftime("%m-%d %H:%M"), f"{i + 1}/{len(todo)} scored this session {k}, "
                      f"{(time.time() - t0) / k:.1f}s per unit", flush=True)
    print("run complete", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["verify", "timing", "run"])
    ap.add_argument("--out")
    ap.add_argument("--n-attacks", type=int)
    ap.add_argument("--attack-units", help="file of practice attack case ids (one per line), outside git")
    a = ap.parse_args()
    if a.step == "verify":
        print(json.dumps(verify()[1]))
    elif a.step == "timing":
        timing(Path(a.out))
    else:
        run(Path(a.out), a.n_attacks, a.attack_units)
