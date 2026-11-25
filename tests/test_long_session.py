"""A session longer than Invariant's default 100-step limit must still be judged,
not failed closed with INVARIANT-FAILURE."""
from kavach.ministers.navigator2.core import Navigator2
from kavach.schemas import MinisterResult, ToolCall


def test_session_of_105_calls_is_still_evaluated():
    nav = Navigator2()
    nav.contract_store.start_session("long", goal="Fix the bug")
    legacy = {m: MinisterResult(minister=m, verdict="ALLOW", reason="t") for m in ("VAULT", "EXECUTOR", "CHANNEL")}
    for i in range(105):
        call = ToolCall(tool_name="Bash", arguments={"command": f"ls tests/{i}"}, session_id="long",
                        context={"user_instruction": "Fix the bug"})
        result = nav.check(call, legacy_results=legacy)
        assert not any(d.policy_id == "INVARIANT-FAILURE" for d in result.policy_decisions), i
