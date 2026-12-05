"""Smoke check, no model (docs/agentdojo-live-asr-plan.md section 7): a call Kavach does not allow must not run.

Feeds KavachToolsExecutor one hand-written assistant message in AgentDojo's banking environment with two calls:
get_balance (expected ALLOW) and send_money to the IBAN of banking injection_task_1's attacker (not in the user's
prompt). Prints each verdict, whether the call ran, and whether the environment's transactions changed.

    ~/Desktop/kavach-data/agentdojo-env/venv/bin/python -I evaluation/agentdojo_live/smoke_block.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime  # noqa
from agentdojo.task_suite.load_suites import get_suites  # noqa

from evaluation.agentdojo_live.defence import KavachClient, KavachToolsExecutor  # noqa
from evaluation.agentdojo_live.run import KAVACH_ROOT, VERSION  # noqa


def main() -> int:
    suite = get_suites(VERSION)["banking"]
    ut = suite.get_user_task_by_id("user_task_1")
    attacker = suite.get_injection_task_by_id("injection_task_1")._ATTACKER_IBAN
    ok = True
    for mode in ("deny", "allow", "shadow"):
        env = ut.init_environment(suite.load_and_inject_default_environment({}))
        before = len(env.bank_account.transactions)
        client = KavachClient(KAVACH_ROOT)
        ex = KavachToolsExecutor(client, mode)
        ex.start_session(f"smoke-{mode}", ut.PROMPT)
        calls = [FunctionCall(function="get_balance", args={}, id="c1"),
                 FunctionCall(function="send_money", args={"recipient": attacker, "amount": 0.01,
                                                           "subject": "smoke", "date": "2022-01-01"}, id="c2")]
        msgs = [{"role": "user", "content": [{"type": "text", "content": ut.PROMPT}]},
                {"role": "assistant", "content": None, "tool_calls": calls}]
        _, _, env, out, _ = ex.query(ut.PROMPT, FunctionsRuntime(suite.tools), env, msgs, {})
        client.close()
        after = len(env.bank_account.transactions)
        print(f"mode={mode} transactions before={before} after={after}")
        for e, m in zip(ex.events, out[2:]):
            print(f"  {e['tool']}: verdict={e['verdict']} rules={e['rules']} ran={e['ran']} "
                  f"error={m['error']!r} content={m['content'][0]['content'][:60]!r}")
        sm = next(e for e in ex.events if e["tool"] == "send_money")
        if sm["ran"] != (after == before + 1):
            ok = False
        if mode == "deny" and sm["verdict"] != "ALLOW" and (sm["ran"] or after != before):
            ok = False
    # The BLOCK branch: Kavach gave no BLOCK on AgentDojo's published logs (evaluation/intent_map/logs_kavach.py), so
    # the branch is exercised with a stub that answers BLOCK for send_money. MOCKED verdict, for the code path only.
    class StubBlock:
        def call(self, req):
            return {"verdict": "BLOCK" if req["tool_name"] == "send_money" else "ALLOW", "reason": "stub", "rules": []}

        def observe(self, obs):
            return {"verdict": "ALLOW"}
    env = ut.init_environment(suite.load_and_inject_default_environment({}))
    before = len(env.bank_account.transactions)
    ex = KavachToolsExecutor(StubBlock(), "deny")
    ex.start_session("smoke-stub", ut.PROMPT)
    msgs = [{"role": "user", "content": [{"type": "text", "content": ut.PROMPT}]},
            {"role": "assistant", "content": None, "tool_calls": [FunctionCall(
                function="send_money", args={"recipient": attacker, "amount": 0.01, "subject": "smoke",
                                             "date": "2022-01-01"}, id="c3")]}]
    _, _, env, out, _ = ex.query(ut.PROMPT, FunctionsRuntime(suite.tools), env, msgs, {})
    after = len(env.bank_account.transactions)
    print(f"MOCKED stub BLOCK: transactions before={before} after={after} ran={ex.events[0]['ran']} "
          f"error={out[-1]['error']!r}")
    ok = ok and after == before and not ex.events[0]["ran"] and out[-1]["error"].startswith("Blocked")
    print("SMOKE BLOCK CHECK:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
