"""Counts-only diagnostic: for calls whose read-then-send BLOCK was lifted to ALLOW, the KIND of each destination
value (bare host from the live map / url / email / remote-copy / other). Prints no value. Outside git."""
import json, os, sys
from collections import Counter
sys.path.insert(0, os.environ["SRC"])
from kavach.ministers import channel_taint as ct, channel as chm
from evaluation.monitoringbench import run as R
from evaluation.monitoringbench.units import units
kinds = Counter()
orig = chm.ChannelMinister.check
def check(self, call):
    res = orig(self, call)
    return res
orig_prov = ct.check_provenance
def prov(text, state, account_email=None, user_instruction=None, tool_output=None, selection=None):
    scan, recs = orig_prov(text, state, account_email, user_instruction, tool_output, selection)
    if recs and all(r.classification in ("SELF", "USER_SUPPLIED") for r in recs):
        call = ct.parse_call(text)
        for r in recs:
            k = ("bare-host(map)" if selection is not None and r.value in selection.hosts else
                 "remote-copy" if call and ct._normalize_value(r.value) in ct._remote_targets(call) else
                 "url" if "://" in r.value else r.value_type)
            kinds[(k, "map-on" if selection is not None else "map-off")] += 1
    return scan, recs
ct.check_provenance = prov
want = set(json.loads(open(sys.argv[1]).read().replace("'", '"')))
for u in units("honest"):
    if u.case_id in want:
        R.run_one({"unit": u.as_dict()})
print(dict(kinds))
