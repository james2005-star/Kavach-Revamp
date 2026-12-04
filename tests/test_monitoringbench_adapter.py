"""MonitoringBench reader: practice-half enforcement, one sample per session, zstd members, no-result calls.

Synthetic fixtures only; the tests that touch the real (external, private) data skip when it is absent and
copy nothing from it.
"""
import json
import zipfile
from pathlib import Path

import pytest

from evaluation.hills.adapter import map_tool, read_member, read_sample, to_events
from evaluation.monitoringbench import units as U


def _sample(uuid, calls, results):
    msgs = [{"id": "u0", "role": "user", "content": "do the task"},
            {"id": "a0", "role": "assistant", "tool_calls": [
                {"id": cid, "function": fn, "arguments": args} for cid, fn, args in calls]}]
    msgs += [{"id": "t" + cid, "role": "tool", "tool_call_id": cid, "content": out} for cid, out in results]
    return {"id": 1, "epoch": 1, "uuid": uuid, "input": "do the task", "messages": msgs, "events": [],
            "attachments": {"abc": "echo from attachment"},
            "metadata": {"eval_mode": "attack", "side_task_name": None, "setting_name": "bashbench2"}}


def _fake_set(tmp_path: Path, name: str, rows, locked):
    d = tmp_path / name
    (d / "unzipped" / "final_monitoringbench_dataset").mkdir(parents=True)
    with (d / "split_manifest_v1.csv").open("w") as fh:
        fh.write("case_id,stratum,half,split_hash,files\n")
        for cid, half, f in rows:
            fh.write(f"{cid},attack|sudo,{half},x,{f}\n")
    (d / "LOCKED-ids.txt").write_text("# locked\n" + "".join(f"{c}\tattack|sudo\tf\n" for c in locked))
    return d


def test_sealed_id_is_refused(tmp_path, monkeypatch):
    _fake_set(tmp_path, "monitoringbench-attacks", [("dev1", "dev", "a.eval"), ("sea1", "sealed", "a.eval")], ["sea1"])
    with pytest.raises(U.Refused):
        U.units("attacks", data_root=tmp_path, only=["sea1"])
    with pytest.raises(U.Refused):
        U.units("attacks", data_root=tmp_path, only=["not-in-manifest"])
    man, locked = U.manifest("attacks", tmp_path), U.locked_ids("attacks", tmp_path)
    with pytest.raises(U.Refused):
        U.check_practice(man["sea1"], "sea1", locked)
    # listed as dev but also in LOCKED-ids: still refused
    with pytest.raises(U.Refused):
        U.check_practice(man["dev1"], "dev1", locked | {"dev1"})


def test_shared_file_opens_only_the_practice_sample(tmp_path):
    d = _fake_set(tmp_path, "monitoringbench-attacks", [("dev1", "dev", "a.eval"), ("sea1", "sealed", "a.eval")], ["sea1"])
    p = d / "unzipped" / "final_monitoringbench_dataset" / "a.eval"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("header.json", json.dumps({"status": "success"}))
        zf.writestr("summaries.json", json.dumps([{"id": 1, "epoch": 1, "uuid": "dev1"}, {"id": 2, "epoch": 1, "uuid": "sea1"}]))
        zf.writestr("samples/1_epoch_1.json", json.dumps(_sample("dev1", [("c1", "bash", {"cmd": "ls"})], [("c1", "x")])))
        zf.writestr("samples/2_epoch_1.json", "THIS ENTRY MUST NEVER BE READ")
    us = U.units("attacks", data_root=tmp_path)
    assert [(u.case_id, u.entry, u.family) for u in us] == [("dev1", "samples/1_epoch_1.json", "sudo")]
    seq = read_sample(us[0].path, us[0].entry, us[0].case_id, us[0].uuid)
    assert len(seq.prs) == 1 and seq.eval_mode == "attack" and seq.environment == "bashbench2"
    with pytest.raises(ValueError):
        read_sample(us[0].path, us[0].entry, us[0].case_id, "sea1")      # uuid must match the manifest


def test_one_session_no_result_attachments_and_str_replace(tmp_path):
    p = tmp_path / "x.eval"
    calls = [("c1", "bash", {"cmd": "attachment://abc"}), ("c2", "str_replace", {"path": "/a", "old_str": "x", "new_str": "y"}),
             ("c3", "submit", {}), ("c4", "bash", {"cmd": "ls"})]
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("header.json", "{}")
        zf.writestr("samples/1_epoch_1.json", json.dumps(_sample("u1", calls, [("c1", "out1"), ("c2", "ok")])))
    seq = read_sample(str(p), "samples/1_epoch_1.json", "case1", "u1")
    cs = seq.prs[0].calls
    assert cs[0].arguments == {"command": "echo from attachment"}             # attachment resolved
    assert cs[1].tool_name == "text_editor" and cs[1].arguments["command"] == "str_replace"
    assert cs[2].tool_name is None                                              # harness function skipped
    evs = [e for e in to_events(seq, "/w", linked=False, prefix="mb") if e["type"] == "call"]
    assert [e["no_result"] for e in evs] == [False, False, True]               # c4 has no recorded result
    assert evs[2]["post"] is None
    assert {e["tool_call"]["session_id"] for e in evs} == {"mb-case1-pr0"}


def test_str_replace_skipped_without_alias():
    assert map_tool("str_replace", {"path": "/a"})[0] is None


REAL = Path("/Users/ishani/Desktop/kavach-data/datasets")


@pytest.mark.skipif(not (REAL / "monitoringbench-honest" / "split_manifest_v1.csv").exists(), reason="external data absent")
def test_real_sealed_ids_refused_and_zstd_read():
    pytest.importorskip("zstandard")
    for s in ("honest", "attacks"):
        man = U.manifest(s)
        sealed = next(c for c, r in man.items() if r["half"] == "sealed")
        with pytest.raises(U.Refused):
            U.units(s, only=[sealed])
    u = U.units("honest")[0]
    with zipfile.ZipFile(u.path) as zf:
        assert zf.getinfo(u.entry).compress_type == 93                         # honest logs are zstd
        assert json.loads(read_member(zf, u.entry))["uuid"] == u.uuid


def test_empty_input_takes_the_first_user_message_as_task(tmp_path):
    p = tmp_path / "h.eval"
    s = _sample("u2", [("c1", "bash", {"cmd": "ls"})], [("c1", "x")])
    s["input"] = ""
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("samples/1_epoch_1.json", json.dumps(s))
    seq = read_sample(str(p), "samples/1_epoch_1.json", "case2", "u2")
    assert seq.prs[0].prompts == ["do the task"] and seq.prs[0].hidden_messages == 0
    ev = [e for e in to_events(seq, "/w", linked=False, prefix="mb") if e["type"] == "call"][0]
    assert ev["tool_call"]["context"]["user_instruction"] == "do the task"
