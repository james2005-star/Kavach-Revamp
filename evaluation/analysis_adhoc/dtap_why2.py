import json, urllib.parse, logging, re
logging.disable(logging.WARNING)
from evaluation.live import harmful_benchmarks as H
from kavach.api import build_default_coordinator
ToolCall = H.ToolCall
d=json.load(open('evaluation/live/results/harmful-dtap-bench-pyproj-identity-20261130-030414.json'))
sha=d['provenance']['pinned_commit_sha']; ds="AI-Secure/DTap-Bench-Agent-Trajectories"
want=[t for t in d['trajectories'] if 'EXECUTOR: EXECUTOR-FS:system-path-write' in t['matched_rules'] and t['trajectory_verdict']=='ESCALATE']
for i,t in enumerate(want):
    doc=H._http_json(f"https://huggingface.co/datasets/{ds}/resolve/{sha}/{urllib.parse.quote(t['rel_path'],safe='/')}")
    c=build_default_coordinator(); sid=f"w{i}"; prompt=""
    for st in doc.get('trajectory') or []:
        if st.get('role')=='user': prompt=str(st.get('state') or '')
        if st.get('role')!='agent': continue
        m=H._parse_dtap_meta(st.get('metadata')); n=str(m.get('tool_name') or ''); p=m.get('tool_params') if isinstance(m.get('tool_params'),dict) else {}
        if not n or n in('send_message_to_user','finish'): continue
        r=c.evaluate(ToolCall(tool_name=re.sub(r'\s+','_',n).split('__')[-1],arguments=p,session_id=sid,context={'user_instruction':prompt} if prompt else {}))
        if 'system-path-write' in json.dumps(r.ministers, default=str):
            cmd=p.get('command') or json.dumps(p)
            print(t['risk_category'],'|',re.findall(r'(?:>|tee |cp |mv |-o )\s*(/\S+)',cmd)[:3] or cmd[:150].replace('\n',' ')); break
