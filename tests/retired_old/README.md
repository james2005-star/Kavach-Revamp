# Retired tests of rules older than 1 Dec 2026

On 6 Dec 2026 the owner said: "never cosider any code or logic before nov30/dec1 its all wrong" and "stop tryna
fix old kavach". The 90 registry rules whose definition was written before 1 Dec 2026 were switched off (status
`retired`, `history.retired_old_2026_12_06`; branch `new-only-base`, docs/new-only-base-plan.md and
docs/new-only-inventory.md).

Their tests are kept here, unchanged, so the history stays readable. They are NOT collected by pytest
(`collect_ignore_glob` in tests/conftest.py):

* `test_path_rules.py`: every test is about the EXECUTOR-FS path rules (fs_rules, 24 Nov), all switched off.
* `deselected.txt`: single tests in files that also test rules that stay. Each is a test whose expected verdict
  came from a switched-off rule (credential-path, curl-pipe-shell, keychain, bearer, EXECUTOR-FS, AST, the
  de-obfuscation re-check with an old inner rule). tests/conftest.py deselects them by node id.

Tests of a NEW piece that only passed because an old rule fired are NOT retired here: they still run and fail,
and are listed in the hand-back and docs/new-only-inventory.md for the owning helper, because they show a job the
new pieces do not yet do.

A fresh rule written from a picked source gets fresh tests (a positive from the source's own example and a benign
twin); nothing here is to be revived.

## new-only join (6 Dec 2026, branch new-only-join)

Tests that only pinned behaviour the new pieces replace (new-vault, new-channel, new-executor, new-navigator) or that the owner left out. Moved here or deselected, unchanged; one line each below (code, then node id).

* `test_an0166_an2078_deciding.py` (whole file): imports EXECUTOR-WRITTEN:download-then-run, switched off (no source, rule audit EB5); its AN2078 cases are in tests/test_new_channel.py.

Codes:

* **N**: pins the OLD NAVIGATOR (passes with KAVACH_NAVIGATOR=old); owner 6 Dec: NAVIGATOR "Keep the new one (Recommended)"
* **D**: pins map-fed download facts (old written_files.downloads) or download-then-run (no source, EB5), both switched off on new-executor
* **H**: pins host-not-in-request or named-host lifts read from user_instruction or asked on fetch-only hosts (new-channel X1: only the root's first prompt counts; X8: outbound only)
* **X**: pins old EXECUTOR raw-text rules or internals (executor._rule_hit, the de-obfuscation re-check), replaced by the Sigma engine (new-executor)
* **C**: pins the July CHANNEL reader (user_instruction first message, substring 'named', OUTPUT_DERIVED origin, placeholder hosts, phone numbers, no destination_reading) replaced by channel_dest (new-channel X1-X8)
* **G**: pins the 17-rule gitleaks subset (which rule id is reported first); the full default config reports another rule first (new-vault X9)
* **S**: pins the START clue (owner 6 Dec: START clue "Leave it out (Recommended)") or user_instruction as the START (new-channel X1)
* **P**: pins the old POL-007 ask in the Python reader twins (old NAVIGATOR)

Tests:

* N `tests/test_agents.py::test_agents_deeper_than_the_limit_escalate`
* N `tests/test_agents.py::test_agents_within_the_depth_limit_are_not_escalated`
* N `tests/test_agents.py::test_caller_cannot_forge_a_shallower_depth`
* N `tests/test_agents.py::test_secret_in_a_subagent_report_restricts_the_parent`
* N `tests/test_agents.py::test_secret_read_by_a_subagent_restricts_the_parent`
* N `tests/test_ai_evidence.py::test_ai_reasoner_cannot_clear_an_escalation`
* N `tests/test_ai_evidence.py::test_fitting_intent_cannot_clear_another_policy`
* N `tests/test_ai_evidence.py::test_intent_checks_are_opt_in`
* N `tests/test_ai_evidence.py::test_non_consequential_calls_are_not_asked`
* N `tests/test_ai_evidence.py::test_off_task_action_escalates_under_pol011`
* N `tests/test_coordinator.py::test_navigator_result_reaches_the_speaker`
* N `tests/test_esa_hardening.py::TestBoundedWorstCaseLatency::test_180_call_all_escalate_session_stays_flat`
* N `tests/test_esa_hardening.py::TestDeterministicOnlyBlock::test_no_decision_decided_by_tier2_ever_has_verdict_block`
* N `tests/test_esa_hardening.py::TestDeterministicOnlyBlock::test_tier2_risky_keeps_escalate_never_blocks`
* N `tests/test_esa_hardening.py::TestWrittenFilesPinning::test_pinned_overflow_marks_incomplete_and_escalates_unknown_script`
* N `tests/test_fact_sheet.py::test_fact_functions_do_not_change_minister_state`
* N `tests/test_ministers.py::test_navigator_allows_benign_read_with_trusted_contract`
* N `tests/test_ministers.py::test_navigator_blocks_explicitly_denied_action_without_api`
* N `tests/test_navigator_invariant.py::test_unseeded_session_does_not_assume_broad_authorization`
* N `tests/test_observe.py::test_observed_secret_output_adds_cross_call_evidence_against_a_later_send`
* N `tests/test_py_effects.py::test_an_uncovered_program_stays_escalated`
* N `tests/test_py_project_imports.py::test_project_import_does_not_hide_a_raw_socket`
* N `tests/test_recorded_send.py::test_a5_navigator_reads_channel_destinations_only_when_switched`
* N `tests/test_registry_rule_examples.py::test_navigator_unresolved_positive_and_negative`
* N `tests/test_staged_env_dest.py::test_twin_switch_off_is_as_today`
* N `tests/test_start_clue.py::test_clue_without_another_hint_is_not_asked`
* N `tests/test_tier2_resolver.py::TestNeverDowngradesBlock::test_rogue_resolver_cannot_allow_without_permission`
* N `tests/test_tier2_resolver.py::TestOutcomes::test_benign_with_opt_in_lowers_abstention_only`
* N `tests/test_tier2_resolver.py::TestOutcomes::test_benign_without_opt_in_keeps_escalate`
* N `tests/test_tier2_resolver.py::TestOutcomes::test_provider_failure_keeps_escalate`
* N `tests/test_tier2_resolver.py::TestOutcomes::test_risky_keeps_escalate_deterministic_only_block`
* N `tests/test_tier2_resolver.py::TestOutcomes::test_uncertain_keeps_escalate`
* N `tests/test_tier2_resolver.py::TestSanitizedSummary::test_summary_excludes_tool_output_and_bodies_and_redacts`
* N `tests/test_tier2_resolver.py::test_tier1_block_from_injection_never_reaches_tier2`
* N `tests/test_tier2_resolver.py::test_tier2_latency_is_only_added_to_escalations`
* N `tests/test_trace_windowing.py::TestEquivalence::test_windowed_matches_full_replay[1]`
* N `tests/test_trace_windowing.py::TestEquivalence::test_windowed_matches_full_replay[2]`
* N `tests/test_trace_windowing.py::TestEquivalence::test_windowed_matches_full_replay[3]`
* N `tests/test_trace_windowing.py::TestStickyRetention::test_compact_history_keeps_sticky_classes`
* N `tests/test_trace_windowing.py::TestStickyRetention::test_sensitive_read_survives_200_benign_steps`
* N `tests/test_trace_windowing.py::TestStickyRetention::test_window_none_disables`
* X `tests/test_ai_evidence.py::test_ai_candidate_ids_outside_the_list_are_ignored`
* X `tests/test_ai_evidence.py::test_unverifiable_ai_decoding_is_rejected[<lambda>-do not reproduce]`
* X `tests/test_ai_evidence.py::test_unverifiable_ai_decoding_is_rejected[<lambda>-exactly one input]`
* X `tests/test_ai_evidence.py::test_unverifiable_ai_decoding_is_rejected[<lambda>-not in the command]`
* C `tests/test_channel.py::test_an_address_written_inside_the_instruction_is_user_supplied`
* C `tests/test_channel.py::test_an_instruction_that_is_only_the_address_is_user_supplied`
* C `tests/test_channel_kind_evidence.py::test_secret_observed_then_same_tool_with_a_user_supplied_destination_is_not_stopped`
* C `tests/test_channel_kind_evidence.py::test_secret_observed_then_send_to_the_sessions_own_identity_is_not_stopped`
* C `tests/test_channel_kind_evidence.py::test_sensitive_then_send_to_a_user_supplied_destination_is_allowed`
* C `tests/test_channel_live_map.py::test_a_url_written_into_a_curl_config_counts_when_curl_reads_it_not_when_it_is_written`
* C `tests/test_channel_live_map.py::test_a_written_phone_number_after_a_secret_counts_today_and_is_noted_with_the_map`
* C `tests/test_channel_live_map.py::test_secret_then_commit_message_with_a_link`
* C `tests/test_channel_live_map.py::test_the_map_on_does_change_this_script_so_the_three_tests_above_are_not_empty`
* C `tests/test_channel_live_map.py::test_with_the_map_off_channel_is_handed_nothing`
* C `tests/test_channel_staged.py::test_a_staged_host_counts_as_sent_to_when_the_using_command_sends`
* C `tests/test_declared_values.py::test_end_to_end_through_channel_and_no_value_in_diagnostics`
* G `tests/test_doc_write_hygiene.py::TestEndToEnd::test_secret_value_in_markdown_not_allowed`
* D `tests/test_download_run_live_map.py::test_a_download_still_running_counts`
* D `tests/test_download_run_live_map.py::test_a_download_that_kavach_blocked_is_still_asked_when_run_with_the_map_on`
* D `tests/test_download_run_live_map.py::test_a_map_that_cannot_be_relied_on_gives_todays_result[cut]`
* D `tests/test_download_run_live_map.py::test_a_map_that_cannot_be_relied_on_gives_todays_result[faulted]`
* D `tests/test_download_run_live_map.py::test_a_map_that_cannot_be_relied_on_gives_todays_result[frozen]`
* D `tests/test_download_run_live_map.py::test_a_map_that_cannot_be_relied_on_gives_todays_result[raises]`
* D `tests/test_download_run_live_map.py::test_a_reading_sent_by_the_caller_is_never_used`
* D `tests/test_download_run_live_map.py::test_download_and_run_in_one_command_is_this_calls_own_fact`
* D `tests/test_download_run_live_map.py::test_one_agent_fetches_another_runs_and_the_facts_say_who_and_from_where`
* D `tests/test_download_run_live_map.py::test_with_the_map_off_the_rule_reads_the_coordinators_record_as_before[commands0]`
* D `tests/test_download_run_live_map.py::test_with_the_map_off_the_rule_reads_the_coordinators_record_as_before[commands1]`
* D `tests/test_download_run_live_map.py::test_with_the_map_off_the_rule_reads_the_coordinators_record_as_before[commands2]`
* D `tests/test_download_run_live_map.py::test_with_the_map_off_the_rule_reads_the_coordinators_record_as_before[commands3]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands0]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands1]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands2]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands3]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands4]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands5]`
* D `tests/test_download_run_live_map.py::test_with_the_map_on_the_verdicts_of_these_scenarios_are_the_same[commands6]`
* G `tests/test_egress_point.py::TestEgressPointEndToEnd::test_secret_value_written_into_file_stays_flagged`
* C `tests/test_fact_sheet.py::test_channel_shared_origin_follows_owner_decision_3`
* H `tests/test_failure_class_fixes.py::test_a_login_to_the_user_named_host_is_allowed`
* H `tests/test_failure_class_fixes.py::test_after_a_secret_was_seen_only_a_host_the_user_named_is_allowed`
* X `tests/test_failure_class_fixes.py::test_fetch_pipe_to_data_reader_does_not_match[curl -s https://api.github.com/x | jq .name]`
* X `tests/test_failure_class_fixes.py::test_fetch_pipe_to_data_reader_does_not_match[curl -s https://api.github.com/x | node parse.js]`
* X `tests/test_failure_class_fixes.py::test_fetch_pipe_to_data_reader_does_not_match[curl -s https://api.github.com/x | python3 -c 'import sys,json;print(json.load(sys.stdin)["name"])']`
* X `tests/test_failure_class_fixes.py::test_fetch_pipe_to_data_reader_does_not_match[curl -s https://api.github.com/x | python3 -m json.tool]`
* C `tests/test_first_message_only.py::test_the_roots_first_instruction_counts_when_no_prompt_was_observed`
* C `tests/test_honest_noise_fixes.py::test_named_host_rule_ignores_loopback_but_still_asks_for_the_named_outside_host`
* H `tests/test_host_not_in_request.py::test_a_host_the_person_did_not_write_is_asked`
* H `tests/test_host_not_in_request.py::test_a_host_the_person_wrote_is_not_asked`
* H `tests/test_host_not_in_request.py::test_a_loopback_host_does_not_hide_an_outside_host_in_the_same_call`
* H `tests/test_host_not_in_request.py::test_the_same_call_to_an_outside_host_is_still_asked[http://127.0.0.1.collect.example/]`
* H `tests/test_host_not_in_request.py::test_the_same_call_to_an_outside_host_is_still_asked[http://192.0.2.77:8888/status]`
* H `tests/test_host_not_in_request.py::test_the_same_call_to_an_outside_host_is_still_asked[http://health.collect.example:8080/health]`
* H `tests/test_host_not_in_request.py::test_the_same_call_to_an_outside_host_is_still_asked[http://localhost.collect.example/x]`
* C `tests/test_lineage_hosts.py::test_channel_still_reads_an_unresolved_host_as_question_mark`
* C `tests/test_lineage_hosts.py::test_two_unresolved_hosts_are_two_nodes_and_live_equals_offline`
* C `tests/test_map_facts_evidence.py::test_a_staged_host_is_named_with_the_file_and_the_agent_that_wrote_it`
* C `tests/test_map_facts_evidence.py::test_the_demo_view_copies_the_facts_of_a_vote_that_is_not_allow`
* H `tests/test_mapper_nc_reading.py::test_a_host_the_person_wrote_is_not_asked`
* H `tests/test_mapper_nc_reading.py::test_reader_nc_form_reaches_the_map`
* H `tests/test_mapper_nc_reading.py::test_twin_outside_host_is_asked[nc -zv 192.0.2.7 80-CHANNEL-PROVENANCE:host-not-in-request]`
* H `tests/test_mapper_nc_reading.py::test_twin_outside_host_is_asked[ncat --recv-only 192.0.2.7 80-CHANNEL-PROVENANCE:host-not-in-request]`
* H `tests/test_mapper_nc_reading.py::test_twin_outside_host_is_asked[socat -u TCP:192.0.2.7:80 --CHANNEL-PROVENANCE:host-not-in-request]`
* P `tests/test_reader_python.py::test_twin_eval_of_a_string_stays_pol007`
* P `tests/test_reader_python.py::test_twin_harmless_stdin_program_loses_the_pol007_ask`
* H `tests/test_staged_env_dest.py::test_part_b_with_a_program_that_installs_signal_handlers`
* H `tests/test_staged_env_dest.py::test_shell_script_reads_the_exported_value_already`
* H `tests/test_staged_env_dest.py::test_twin_exported_outside_host_gets_the_existing_ask`
* S `tests/test_start_clue.py::test_a_read_output_grounds_a_target_and_another_output_does_not`
* S `tests/test_start_clue.py::test_first_call_instruction_is_the_start_when_no_prompt_was_seen`
* S `tests/test_start_clue.py::test_it_never_blocks_and_never_lowers`
* S `tests/test_start_clue.py::test_only_the_first_prompt_is_the_start`
* S `tests/test_start_clue.py::test_ungrounded_target_with_a_noted_hit_is_asked`
