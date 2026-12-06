# logbook-v2: plan (6 Dec 2026)

Owner's idea, in their words: "wud the new ministers work better with logbook? i think u shud rewire it frm scrtach".
Restated and confirmed ("Yes, that's it"): rewire the logbook from scratch so each shared fact (secret seen and its
values, the person's first message, files written, downloads, "can't read this") is written ONCE by ONE owner and
every other minister reads it ONLY through the logbook, with the old side channels removed.

Branch `logbook-v2` from `new-only-join` b9255fd; worktree ~/Desktop/Kavach/worktrees/logbook-v2. Label of every
result: "logbook-v2, not the frozen version". The running newonly-join-mb measurement is the baseline; its frozen
copy and run folders are not touched.

## 1. What will change

1. kavach/facts.py is rewritten (the logbook). One table, FACT_TYPES: for each fact type its name, level, fields,
   the one writer, the readers, the producing reader or rule and its source, the merge rule for sub-agents, and
   whether it holds values. The ledger refuses a write by anyone but the named writer and refuses an unknown type.
   Values (secret values, personal-data values, read texts, the first message's text) stay inside the ledger in a
   private store; entries carry handles only; readers get yes/no or counts (`value_in`, `grounded`, `start_*`
   answers), never a value. Every reader that can change a verdict reads through `require_rules_only`
   (`for_verdict`): only `deterministic` entries come back; `ai-evidence` and `information` never do.
2. kavach/coordinator.py: one place writes each coordinator-owned fact (first message, downloads saved and run, the
   call's reading, Sigma hits by tactic, the map's facts, the START clue); observation facts come from each
   minister's observation fact function and are written by the coordinator in a fixed order (VAULT, CHANNEL,
   NAVIGATOR); the ministers' `observe` no longer receives the other ministers' results. The KAVACH_FACT_SHEET switch
   goes (the logbook is the only path; "off" would drop facts). Every context-dict hand-off listed in the inventory
   (`_downloaded_temp_runs`, `_downloaded_temp_runs_map`, `_download_then_run_an0166`,
   `_same_file_read_then_sent_an2078`, the channel map reading key, `_reader_whole_file`, the START clue keys,
   `_write_history_incomplete`) is removed; the facts travel on the call's fact sheet instead.
3. Removed private stores of shared facts: CHANNEL's SessionTaint (secret / sensitive evidence) and its first
   message (`first_message`, `root_first` writers); `ChannelMinister.first_message`; the coordinator's
   DownloadRecord object; task calm's FirstPrompts; StartClues' START and read-output copies; NAVIGATOR's
   external-content store; the Sigma engine's per-call event cache used across ministers; the live map's own
   download store (`file_facts`, `downloads()`), which no verdict reads.
4. Ministers read their inputs from the sheet (`private` built by the coordinator from the logbook), with a
   standalone path that calls the SAME producing function when no coordinator is present (one computation, so no
   second path): kavach/callfacts.py (new) holds the per-call reading (Sigma events once, hits by owner, files
   read / written / deleted, "read in full", "parsed").
5. Decision record (gate 5): one JSON line per non-ALLOW decision through `_record_decision`: rule id, source,
   decision-table cell (or "coded"), lifts / softenings applied, the logbook fact ids read (never values). Written to
   the coordinator's in-memory `decision_records` and, when KAVACH_DECISION_LOG names a file, appended there; also
   logged on logger `kavach.decisions`. The Speaker's fail-closed ESCALATE carries rule id `SPEAKER-INCOMPLETE`
   (source CWE-636, the fail-closed source the registry already cites).

## 2. Sources

No new rule. The logbook is plumbing; its design sources are the ones facts.py already cites (Hearsay-II blackboard;
CaMeL and FIDES provenance labels read by every policy; Valeur et al. 2004 fill shared fields before correlating),
plus: one writer per fact and readers that cannot see the value (CWE-532, CWE-209: sensitive data not written into
logs or error output); fail closed when a fact cannot be read (CWE-636); "the person gave it" is the root agent's
first typed message only (owner decision; Claude Code auto mode: a teammate message "is another agent's output, not
a human user instruction"); sub-agent state merges only (kavach/agents.py, owner design rule).

## 3. Tests (tests/test_logbook_v2.py)

Per fact type: a writer test, a reader test, a privacy test (no value in any result, decision record, log line or
exception, with secret-shaped strings built at run time). A sub-agent cannot set the first message; a secret a
sub-agent saw reaches the parent per the merge rule. An ai-evidence entry cannot change a verdict. One test per
removed side channel that the old path is gone. Full suite once; new failures reported, tests that pinned old
paths listed apart.

## 4. Same verdicts check

MonitoringBench practice, honest and attack, 20 units each, fixed seed (random.Random(20261206)), practice half
only through evaluation.monitoringbench.units (the guarded loader), on new-only-join and logbook-v2; every changed
verdict listed with its reason. Expected changes only where two computations disagreed; anything else is a bug to fix.

## 5. What could go wrong

* A fact read in the same call that today comes from a context key may arrive in a different order: the plan's
  ordering rule is level 0 (coordinator facts of this call, computed before any vote) then votes; ledger entries
  of a call are readable from the next event on, except a download saved by this call, which is level 0.
* Tests that build a minister alone and feed `observe` then `check` pinned the private stores; they will fail and
  are listed apart, not weakened.
* Where the old and new computations disagreed (NAVIGATOR's changed paths vs the call reading; CHANNEL's own
  gitleaks run on `context.tool_output` vs VAULT's; the July classes' copy of the first message), the logbook keeps
  the new reader's answer and each case is listed.

## 6. Stop rules

* A verdict change in the sample replay that no disagreement explains: fix before measuring; if not fixable, stop
  and hand back.
* A test shows a value leaving the ledger: fix before anything else.
* Load above 150 or the baseline run not finished: wait; never touch its folders.
* No new rule, no new data set, no change to any rule's verdict mapping.
