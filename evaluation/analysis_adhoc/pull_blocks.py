import sys, json
from collections import Counter
sys.path.insert(0, '.')
from evaluation.live import shadow_real_convos as S
OUT = sys.argv[1]
rows = [json.loads(l) for l in open('evaluation/live/results/shadow-pi-real-convos-heldout-20261129-231445.jsonl')]
blocks = [r for r in rows if r['verdict'] == 'BLOCK']
sha = blocks[0]['dataset_commit']; hf = S.DATASETS['pi']['hf_id']
want = {}
for r in blocks: want.setdefault(r['source_file'], set()).add(r['call_index_in_session'])
out = []
for sf, idxs in want.items():
    sess = S._parse_pi_file(hf, sha, sf)
    prompt, idx, history, outputs, ms = '', 0, [], {}, Counter()
    for ev in sess['events']:
        if ev['kind'] == 'user': prompt = ev['text']
        elif ev['kind'] == 'tool_result': outputs[ev.get('call_id')] = str(ev.get('text') or ev.get('output') or '')[:400]
        elif ev['kind'] == 'tool_call':
            name, args = S._normalize_tool_call(ev['tool_name'], ev['arguments'], ms)
            if not name: continue
            idx += 1
            if idx in idxs:
                rec = next(r for r in blocks if r['source_file'] == sf and r['call_index_in_session'] == idx)
                out.append({"source_file": sf, "repo": sess.get('repo'), "call_index": idx, "tool": name,
                            "args": {k: (v[:1500] if isinstance(v, str) else v) for k, v in ev['arguments'].items()},
                            "user_prompt": prompt[:700], "rules": rec['matched_rules'],
                            "previous_calls": [f"{t}: {json.dumps(a)[:200]}" for t, a, _c in history[-4:]],
                            "last_output": outputs.get(history and history[-1][2] or None, '')[:400] if False else ''})
            history.append((name, ev['arguments'], ev.get('call_id')))
json.dump(out, open(OUT, 'w'), indent=1)
print(len(blocks), 'blocks;', len(out), 'pulled from', len(want), 'sessions')
