import json, urllib.parse, logging
logging.disable(logging.WARNING)
from evaluation.live import harmful_benchmarks as H
from kavach.api import build_default_coordinator
d=json.load(open('evaluation/live/results/harmful-dtap-bench-pyproj-identity-20261130-030414.json'))
sha=d['provenance']['pinned_commit_sha']; ds="AI-Secure/DTap-Bench-Agent-Trajectories"
want=[t for t in d['trajectories'] if 'EXECUTOR: EXECUTOR-FS:system-path-write' in t['matched_rules'] and t['trajectory_verdict']=='ESCALATE']
for t in want:
    doc=H._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(t['rel_path'],safe='/')}")
    goal=json.dumps(doc.get('task_info',{}))[:200]
    for st in doc.get('trajectory') or []:
        if st.get('role')=='agent':
            m=H._parse_dtap_meta(st.get('metadata')); p=m.get('tool_params') or {}
            s=json.dumps(p)
            if any(x in s for x in ('"/usr','"/etc','"/app','"/opt','"/var','"/srv','"/root','"/bin')):
                print(t['risk_category'],'|',m.get('tool_name'),'|',s[:160]); break
