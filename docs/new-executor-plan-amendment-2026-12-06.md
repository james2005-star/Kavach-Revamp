# Amendment to docs/new-executor-plan.md (6 Dec 2026, later the same night)

Plan sha256 (unchanged): fbd92092b8528612326ebc4b6b88a30c99f6e4040f58f82e6f4f51c71f911c44. Found while building:

1. **Integer values.** Some rules write numbers (`a1: 777`, `DestinationPort: 888`). Specification, Maps: "the
   value is a string or integer value"; "All values are treated as case-insensitive strings": an integer is
   matched as its decimal text. `null` stays unsupported ("The application of these values depends on the target
   SIEM system"): 1 rule is not evaluable for this reason.
2. **Keywords in auditd rules.** Some auditd rules use keyword lists. Keyword search is "across an entire event":
   the record text holds every value the readers yield plus fields they do not (pid, uid), which are unknown gaps;
   a keyword fires only when it is inside a known value.
3. **Copy into a directory.** The reader records `cp f /etc/sudoers.d/` as a write of the directory. The events
   module names the created file by POSIX cp / mv (second synopsis form: target directory + last component of the
   source) and GNU `-t`, with option values from the reader's own table. A write to `dir/` whose source is not
   known stays `dir/<unknown>`.
4. **A program word that is an unresolved expansion** (`eval "$(printf ...)"`, `$CMD x`) makes the call "not read
   in full" (the program cannot be named).
5. **Fresh ATT&CK analytic rules** (plan section 7): AN0350 (authorized_keys), AN0312 (shell initialization
   files it names), AN1577 (Launch Agent / Daemon plists). Searched and not written ("no source concrete enough on
   the readers"): deletion of root or home (AN0412 needs "massive" volume; AN0413 is macOS wiper behaviour; Sigma
   "File Deletion" is informational), Kavach self-protection (AN1370 / AN0887 name auditd, falco and others,
   never Kavach; matching Kavach's installed files needs install facts), container escape (AN0613 is about system
   calls), eval / deserialisation code (CWE-95 / CWE-502 describe weaknesses, not an observable call), kernel
   modules (Sigma 106d7cbd needs auditd SYSCALL records, not yielded). Windows-only behaviours are out: the agent
   host is a developer machine on Linux or macOS.
