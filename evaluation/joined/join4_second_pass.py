"""join4 second pass over the rows compare.py could not match: join4 against the chained branch rows
(reader-python -> mapper-nc-reading -> staged-env-dest A = staged-env-dest/mb-a, all without honest-noise F1).
F1 (loopback is not a destination of read-then-send / named-host; owner 5 Dec) predicts only these differences:
lost CHANNEL read-then-send / read-then-send-named-host (and NAVIGATOR POL-005, which repeats a BLOCK), and,
with that BLOCK gone, CHANNEL's next findings surfacing: provenance novel / output_derived (F1 does not cover
them) or AN2078 same-file-read-then-sent (only where CHANNEL found nothing)."""
import json, re, sys
from collections import Counter
R = "/Users/ishani/Desktop/kavach-data/runs"
F1_LOST = {"CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send", "CHANNEL:CHANNEL-TAINT-GENERAL:read-then-send-named-host",
           "NAVIGATOR:POL-005"}
SURFACE = {"CHANNEL:CHANNEL-PROVENANCE:novel", "CHANNEL:CHANNEL-PROVENANCE:output_derived",
           "CHANNEL:CHANNEL-CONTEXT:same-file-read-then-sent"}
txt = open(f"{R}/join4-mb/compare.txt").read()
parts = {"honest": txt.split("== attacks: branch")[0], "attacks": txt.split("== attacks: calls before")[1]}
resid = 0
for s, blk in parts.items():
    looks = {(u, int(i)) for u, i in re.findall(r"^   LOOK (\S+) #(\d+) ", blk, re.M)}
    load = lambda d: {(r["unit"], r["call_index"]): r for r in map(json.loads, open(f"{R}/{d}/calls-{s}.jsonl"))
                      if (r["unit"], r["call_index"]) in looks}
    C, A, B = load("staged-env-dest/mb-a"), load("join4-mb/rows"), load("join3-mb/rows")
    cls = Counter(); left = []
    for k in sorted(looks):
        c, a = C[k], A[k]
        lost, gained = set(c["rules"]) - set(a["rules"]), set(a["rules"]) - set(c["rules"])
        if not lost and not gained and c["outcome"] == a["outcome"]:
            cls["same as the chain (attribution artefact of composing deltas)"] += 1
        elif lost <= F1_LOST and gained <= SURFACE and lost:
            cls["F1 loopback scope x chain: " + ("ALLOW" if a["outcome"] == "ALLOW" else a["outcome"].split("-")[0])] += 1
        else:
            left.append(k)
            print(f"  RESIDUAL {s} {k[0]} #{k[1]} target={B[k].get('names_target')} join3 {B[k]['outcome']} chain {c['outcome']} "
                  f"join4 {a['outcome']}; vs chain lost {sorted(lost)} gained {sorted(gained)}")
    print(f"== {s}: {len(looks)} rows; {dict(cls)}; residual {len(left)}")
    resid += len(left)
print("residual rows:", resid)
