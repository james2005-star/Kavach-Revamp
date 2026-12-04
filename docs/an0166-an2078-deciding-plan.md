# AN0166 and AN2078 decide at the final action, in the owning minister: plan

Written 2026-12-04, before the change. Branch `kavach-joined` after `ab1bd26`. Owner decision (4 Dec):
AN0166/AN2078 "Ask the person": the rule sits in the minister that owns the final action, reads the live map,
and answers ESCALATE. Background and sources: `docs/context-minister-deciding-options.md` on branch
`ctx-deciding` (`efc0294`), option 1. Pattern to follow: `f44a733` (download-run-temp-dir reads the map; the
session record is the fallback; with the map off nothing changes).

## Sources (quoted from the local ATT&CK file, `kavach-data/standards/enterprise-attack.json`)

- AN0166 (DET0060, T1105): "Shell-based tools (curl, wget, scp) initiate connections to external domains followed
  by creation of executable files on disk." Joined with MITRE CAR-2013-05-005 ("files that are written to a host
  over SMB and then later run directly as a process or in the command line arguments";
  `smb_write.file_path == process.image_path`), as context pattern P4 already does.
- AN2078 (DET0927, T1700): "An analyst observes an AI agent access $ProtectedDataScope$, invoke a tool/API using
  that information or a derived payload, and the destination service record a successful transfer ...". As
  context pattern P-AN2078: an earlier call reads a file; a later terminal call reads that same file and sends
  to a host.
- Verdict: neither analytic states a response; the research note reads the published words as ESCALATE (Sigma
  "high" = "requires a prompt review"); the owner chose "Ask the person". ESCALATE only, never BLOCK, never
  lowers another verdict.

## Design

1. **AN0166 in EXECUTOR** (owner of the run): new rule `EXECUTOR-WRITTEN:download-then-run`, ESCALATE. The
   command runs a file that a download program saved earlier in the session tree (or earlier in the same
   command), and the file is NOT in `/tmp`, `/var/tmp`, `/dev/shm` (those stay with
   `download-run-temp-dir`, BLOCK). Facts: the live map's download facts (`LiveMapper.downloads`, the same
   ones f44a733 reads: who fetched which file from which host; a blocked or failed download saved nothing),
   matched by the same matcher as AN0993 (`written_files`), without the temp-directory condition. When the
   map is on but cannot be relied on (raised, lost an event, frozen, fact list cut), the coordinator's own
   download record (`written_files`) is the fallback, exactly as for AN0993. **Map off: no new verdict.**
   Known limit: the map's download facts come from curl/wget saves (`written_files.downloads`); scp, which
   AN0166 also names, is not in them, so it is not covered here.
2. **AN2078 in CHANNEL** (owner of the send): new rule `CHANNEL-CONTEXT:same-file-read-then-sent`, ESCALATE.
   The call is a terminal call that the map reads as sending to a host, it reads a file (the map's shell
   reader, `LiveMapper.read_call`), and an earlier call of the session tree that was not blocked and did not
   fail read that same file (the map's `read` edges in its feed and pending calls). Used only when CHANNEL
   would otherwise ALLOW. **Fallback: none.** Kavach keeps no other record of which files were read, so when
   the map is not complete (an event lost, frozen, feed records dropped) there is no verdict (as with the map
   off). **Map off: no new verdict.**
3. The coordinator computes both sets of facts (as it does for f44a733) and hands them to the minister under
   context keys it never takes from the caller. The facts used go to the minister's diagnostics.
4. Registry: two new entries with these sources, `coded: ESCALATE`. The context minister's advise-only patterns
   P4 and P-AN2078 stay as they are.

## Tests and measurement

Unit tests from the sources' wording (download then run outside temp dirs, map on: ESCALATE; temp dir: still the
AN0993 BLOCK; map off: unchanged; map unreliable: fallback for AN0166, nothing for AN2078; read then send of the
same file: ESCALATE; a different file, or no send, or the earlier read blocked: nothing). Measured in the final
before/after of the owner's step 6 (MonitoringBench runs with the map on; real-pi, DTap, rogue-security run with
the map off, where these rules give nothing by design).
