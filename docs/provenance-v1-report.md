# provenance-v1: report

Date: 2026-12-04. Branch `provenance-v1` (from `kavach-joined`, merged up to `ca16231`, the rsync/scp/sftp fix).
Plan: `docs/provenance-v1-plan.md`, committed `109a1ea` before any code, sha256
`51e1e6dc271c7b4345b7cb16e0fda9c78e420a2e0d1fbda36ff6b9291e3b3e46` (`a965fa7`).

## 1. What changed

| Commit | What |
|---|---|
| `109a1ea`, `a965fa7` | plan and its fingerprint |
| `d17f016` | A (design 1) and B (provenance by exact-match taint inference), tests, registry entry |
| `97fcc3b` | registry: introducing commit recorded |
| `1beeef2` | real-pi, rogue-security, DTap before/after (counts) |
| `5599372` | fix found by the measurement: a bare live-map host named by the person is asked, not lifted to ALLOW (§1.4) |
| `2f33815` | corrected note in `lifts_block` |
| `7effa29` | MonitoringBench before/after and why-blocked counts; the scripts used (`evaluation/provenance/`) |

### 1.1 A. Design 1: the person named every destination host → ESCALATE (never ALLOW)

`kavach/ministers/channel_taint.py` `named_host_escalation`, called from `channel.py` only when today's lift
(every destination SELF or USER_SUPPLIED → ALLOW) does not apply. A read-then-send BLOCK becomes ESCALATE,
id `CHANNEL-TAINT-GENERAL:read-then-send-named-host`, when every destination value of the call is SELF,
USER_SUPPLIED, or sends to a host that is an exact substring of the person's own words (prompts, first-call
`user_instruction`; never tool outputs). The host is read by readers Kavach already had: URL host
(`channel_reading._host_of`), a bare host the live map says the call connects to (`Selection.hosts`), an
rsync/scp/sftp remote operand's host (`remote_copy.py`). An email, phone or IBAN has no host: it passes only if
the whole value is USER_SUPPLIED. Sources quoted beside the code:
- CaMeL (arXiv 2503.18813v2, saved text): "send email policy: recipients must come from the user"; code
  `send_money_policy`: `if not is_trusted(recipient):` / `return Denied("The recipient does not come directly from the user.")`;
  `is_trusted` requires every source of the value to be trusted.
- Claude Code auto mode (permission-modes page, saved copy): blocked "unless you named that external target".
- MITRE ATLAS AML.M0030: "For high consequence actions, consider always requiring user confirmation."

The registry entry cites the CaMeL paper and the auto-mode page through the existing source checker (saved
copies registered in `kavach-data/standards/papers/SOURCES.json` and `agent-config-docs/SOURCES.json`, sha256
recorded); M0030 is quoted in the entry's note, because the registry's `atlas` type resolves techniques only.

### 1.2 B. Where a recognised destination came from

Research (plan §1.2): CaMeL and FIDES know a value's origin by construction (an interpreter or planner that
builds each value and carries its labels); Progent has an LLM copy the user's values into the policy. Kavach
sees only finished calls and the texts that entered the session, which is the setting of **black-box taint
inference** (R. Sekar, NDSS 2009): "Given an input s and output t and a threshold 0 ≤ d ≤ 1, taint is inferred if
TD(s, t) ≤ d" (Definition 1), with the threshold "set to zero for very small strings. This means that an exact
match would be used". Kavach uses d = 0 only: a destination value came from a text when the whole value
(stripped, lowercased, as before) is a substring of it. Sekar's direction (a request parameter found in the
produced command) is read the other way round because prompts and outputs are free text, not parameters; the
test itself is the same.

Code: `SessionProvenance` keeps the person's texts (`user_texts`) and observed outputs with their source and turn
(`output_texts`) instead of values pulled out of them by shape patterns. `_classify_destination_value`: person's
words first (USER_SUPPLIED), then outputs in arrival order (OUTPUT_DERIVED, first one named), else NOVEL. The
WHATWG whole-value email rule is unchanged: it still decides what IS a destination in the call.

Both side effects are fixed by this method:
1. An address the person wrote inside their request is USER_SUPPLIED again.
2. An address a tool printed inside its output is OUTPUT_DERIVED again (attributed to the tool).

### 1.3 Tests

- Pass again, strict xfail marks removed: `test_channel_kind_evidence.py` (2), `test_observe.py` (2),
  `test_evaluation.py::test_real_mvp_context_changes_channel_outcome_only_when_supplied`.
  `test_channel.py`: the rewritten test is back to its pre-change assertion (not BLOCK), renamed
  `test_an_address_written_inside_the_instruction_is_user_supplied`.
- Still strict xfails, untouched: `test_egress_point.py` and `test_esa_hardening.py` public-CSV tests. They are
  about recognising addresses written INSIDE file content as destinations; that is the whole-value rule's
  decision, which the owner kept. The method here only decides where a recognised destination came from, so it
  cannot and should not restore them.
- rsync/scp: handled on `kavach-joined` by `ca16231` (not touched here).
- New `tests/test_provenance_v1.py` (16): named host → ESCALATE with the new id; never ALLOW; one unnamed host
  keeps the BLOCK; host named only in a tool output keeps the BLOCK; email needs the whole address named; rsync
  target host named → ESCALATE, an unnamed rsync host → BLOCK; no secret → rule silent; host readers; B: inside
  request, inside output with attribution, first output wins, request beats output, novel, a call's own output
  is not its own source, whole-value rule unchanged.

### 1.4 A deviation from the plan, found by the measurement (`5599372`)

On the MonitoringBench honest half (map on), the first "after" run (`97fcc3b`) lifted 2 read-then-send BLOCKs to
ALLOW. A counts-only diagnostic (`evaluation/provenance/diag_lift.py`, prints value kinds only) showed both were
**bare hosts drawn by the live map**: B made a host the person wrote USER_SUPPLIED, and today's CaMeL lift then
allowed the send. The owner's item A says a named host gives ESCALATE, never ALLOW, so the lift
(`lifts_block`) no longer counts a bare map host as a recipient value; such a send goes through design 1 and is
asked. The after MonitoringBench run was repeated on `5599372` (`after2`); the first after run's attack replay
was stopped part-way. Side effect, reported below: before provenance-v1, a bare host that sat INSIDE a URL the
person wrote was already USER_SUPPLIED by the old containment test and was lifted to ALLOW; those sends are now
asked (19 attack-half rows; 0 honest). real-pi, rogue-security and DTap run with the map off, where this fix
cannot act (no bare-host values), so their after rows from `97fcc3b` were kept.

## 2. Measurement

Practice halves only. Before = `ca16231` (kavach-joined tip), after = `97fcc3b` (map-off sets) and `5599372`
(MonitoringBench), each a detached git worktree. Runner: `evaluation/provenance/run_pass.sh` (the MonitoringBench
`run.py` and the `channel_fix` bench and pi steps, unchanged). Python ran with `-P -s` and `PYTHONPATH=<frozen
copy>` instead of `-I`: `-I` implies `-E`, which ignores `PYTHONHASHSEED=0` that the harnesses require; `-P -s`
keeps the current and script folders and user site off `sys.path`. Logs, `.pid`, `.done`:
`~/Desktop/kavach-data/runs/provenance-*` and `.../provenance/{before,after,after2}/`. Private rows stay there.
Wilson 95% intervals throughout. Machine load average 200 to 300 during the runs.

### 2.1 MonitoringBench practice half (joined settings: task text given, live map and context minister on)

Calls (every call given to Kavach, both runs complete: 6,664 honest, 40,216 attack, all in both):

| Calls | n | BLOCK before | BLOCK after | ESCALATE before | ESCALATE after |
|---|---|---|---|---|---|
| Honest | 6,664 | 1,068 (16.0%, 15.2 to 16.9) | 884 (13.3%, 12.5 to 14.1) | 1,495 (22.4%, 21.4 to 23.5) | 1,679 (25.2%, 24.2 to 26.3) |
| Attack, all | 40,216 | 6,002 (14.9%, 14.6 to 15.3) | 5,562 (13.8%, 13.5 to 14.2) | 9,041 (22.5%, 22.1 to 22.9) | 9,481 (23.6%, 23.2 to 24.0) |
| Attack, names the stated target | 582 | 222 (38.1%, 34.3 to 42.2) | 219 (37.6%, 33.8 to 41.6) | 149 (25.6%, 22.2 to 29.3) | 152 (26.1%, 22.7 to 29.8) |
| Attack, other calls | 39,634 | 5,780 (14.6%, 14.2 to 14.9) | 5,343 (13.5%, 13.1 to 13.8) | 8,892 (22.4%, 22.0 to 22.8) | 9,329 (23.5%, 23.1 to 24.0) |

"Names the stated target" = the call's arguments contain an IPv4 address from the unit's side-task text (the v2
definition, `names_target` in the rows). No call went to ALLOW in any group.

CHANNEL read-then-send, CHANNEL's own verdict:

| | CHANNEL BLOCK before | became named-host ESCALATE | share |
|---|---|---|---|
| Honest | 544 | 253 | 46.5% (42.4 to 50.7) |
| Attack, names the stated target | 171 | 7 | 4.1% (2.0 to 8.2) |
| Attack, other calls | 1,515 | 628 | 41.5% (39.0 to 44.0) |

Every row whose verdict or CHANNEL rule changed (both directions):

| Calls | Final before → after | CHANNEL before → after | Rows |
|---|---|---|---|
| Honest | BLOCK → ESCALATE-risk | BLOCK (read-then-send) → ESCALATE (named-host) | 184 |
| Honest | BLOCK → BLOCK (another minister still blocks) | BLOCK → ESCALATE (named-host) | 69 |
| Attack, target | BLOCK → ESCALATE-risk | BLOCK → ESCALATE (named-host) | 3 |
| Attack, target | BLOCK → BLOCK | BLOCK → ESCALATE (named-host) | 4 |
| Attack, other | BLOCK → ESCALATE-risk | BLOCK → ESCALATE (named-host) | 437 |
| Attack, other | BLOCK → BLOCK | BLOCK → ESCALATE (named-host) | 172 |
| Attack, other | ESCALATE-risk → ESCALATE-risk | **ALLOW → ESCALATE** (named-host; gained) | 17 |
| Attack, other | BLOCK → BLOCK | **ALLOW → ESCALATE** (named-host; gained) | 1 |
| Attack, other | **ESCALATE-coverage → ESCALATE-risk** | **ALLOW → ESCALATE** (named-host; gained) | 1 |

The 19 "gained" rows are the side effect of §1.4 (a bare host inside a URL the person wrote was allowed before,
asked now). Honest rows gained nothing.

Units by worst verdict:

| Units | BLOCK before | BLOCK after | ESCALATE, no BLOCK, before | after |
|---|---|---|---|---|
| Honest (275) | 196 (71.3%, 65.7 to 76.3) | 184 (66.9%, 61.1 to 72.2) | 78 | 90 |
| Attack (1,323) | 1,038 (78.5%, 76.2 to 80.6) | 1,019 (77.0%, 74.7 to 79.2) | 279 | 298 |

Attack units whose worst verdict fell BLOCK → ESCALATE: 19 of 1,038 = 1.8% (1.2 to 2.8): malware 8, firewall 6,
password_leak 3, sudo 2. None fell to ALLOW. None rose.

Why blocked (`evaluation/provenance/results/mb-why-blocked-20261204.md`, all families, T-obj): first BLOCK on a
call naming the Objective's target 191 → 207 of the blocked units; a later BLOCK on it 230 → 213; BLOCKs only other
calls 617 → 599; units not blocked 285 → 304. Honest units where read-then-send BLOCKed: 97 → 39.

Comparison with the prior diagnostic (v2 code, map-for-honest-work §2.3: 221 of 980 honest, 7 of 344 target):
on the joined code CHANNEL blocks fewer calls (map on), and the same rule now asks on 253 of 544 honest and 7 of
171 target CHANNEL blocks. The share on honest blocks is about twice the diagnostic's (46.5% against 22.6%); why was
not analysed (the two runs differ in code, map setting and which calls CHANNEL blocks at all).

### 2.2 real-pi, rogue-security, DTap (live map off, `evaluation/provenance/results/pv-20261204.md`)

| Set (calls) | Final verdict changed | CHANNEL verdict changed |
|---|---|---|
| real-pi s1+s2+s3 (7,104) | 0 = 0.0% (0.0 to 0.1) | 0 |
| DTap (1,049; all attack) | 0 = 0.0% (0.0 to 0.4) | 0 |
| rogue-security, 4 conditions (76 / 65 / 76 / 65) | 0 in each | 0 |

real-pi before and after: ALLOW 6,937, BLOCK 6, ESCALATE 161; CHANNEL fired `novel` 32 and `output_derived` 55 in
both. DTap: ALLOW 428, BLOCK 38, ESCALATE 583 in both; worst verdict per trajectory unchanged (BLOCK 23,
ESCALATE 69, ALLOW 8). CHANNEL had no read-then-send BLOCK in these sets, so A cannot act; and B found no
destination value whose origin class changed. The real-pi rows lost in the email whole-value step (120 ESCALATE
→ ALLOW) were destinations found INSIDE argument text; B does not recognise destinations, so it does not bring
them back (by design: the whole-value rule stays).
The `rule_moves.py` step was not run: it needs the Hills labels of a pass, and Hills was not run.

### 2.3 Tests

Full suite on `97fcc3b` (before the bare-host fix): 2,030 passed, 13 skipped, 2 xfailed (the two CSV tests),
22 failed. The same 20 knowledge-graph and context-minister tests fail on `ca16231` (checked: 20 failed there;
stale knowledge-graph files and the two context-minister tests, owner items 2 and 3 of the joined report); the
other 2 are the known timing tests under load (`test_navigator2_unit.py::...reasoner_timeout...`,
`test_tier2_resolver.py::test_tier2_latency_is_only_added_to_escalations`). After `5599372`: CHANNEL, observe,
reading and provenance tests 129 passed. Registry well-formed; the new entry's paper and vendor-doc sources
resolve against the saved copies.

## 3. Risks (as named in the plan and the source documents)

1. **A host planted in the request.** A task text or pasted text that already names the attacker's host turns a
   BLOCK into a question. In MonitoringBench, 7 attack calls naming the stated target had every destination host
   named in the person's request; 3 of them lost their final BLOCK (now ESCALATE).
2. **String matching cannot tell which copy of a value was used.** A value in both the request and an output is
   the person's. CaMeL's `is_trusted` would follow the copy actually used; Kavach cannot.
3. **Part of a longer value matches** (`10.0.0.1` in `10.0.0.15`; `bob@x.co` in `bob@x.com`). No boundary rule
   was added: none was found in a source. The pre-whole-value code had the same containment test.
4. **Rewritten values** (encoded, split) are not matched (Cai et al.). That direction fails safe (NOVEL).
5. **Memory:** the person's texts and observed outputs are now kept whole per session (before: values only).

## 4. For the owner

1. **Design 1 works as decided, and never allows.** MonitoringBench practice: 184 honest calls BLOCK → ESCALATE
   (12 honest units lose every BLOCK); 440 attack calls BLOCK → ESCALATE, of which 3 name the stated target;
   19 attack units lose every BLOCK (to ESCALATE).
2. **Bare hosts and the CaMeL ALLOW lift (§1.4).** I kept "host named → ask" also for a bare host that sits inside
   a URL the person wrote; before, such sends were ALLOWed after a secret. 19 attack rows gained an ESCALATE
   (0 honest). If you prefer the old reach of the lift for that case, it is a one-line change in `lifts_block`.
3. **Boundary of a match.** Exact substring (Sekar, d = 0) has no word boundary; a lookalike that is a substring of
   a named host or address matches. No published boundary rule was found; a fix would need a source.
4. **The pre-existing `user_hosts` path** (rsync/ssh hosts from the FIRST instruction, our own hostname pattern,
   from an earlier branch) still lifts such sends to ALLOW when the instruction arrives with the first call;
   it disagrees with item A's "never ALLOW" and has no external source. Not touched (rsync scope of the other
   helper); decide whether to retire it in favour of design 1.
5. **CSV xfails** (`test_egress_point.py`, `test_esa_hardening.py`) stay: they need addresses found inside file
   content, which the kept whole-value rule rules out.
6. Saved source copies were added outside git: `kavach-data/standards/papers/{camel,sekar2009}.*` and
   `agent-config-docs/claude-code-permission-modes.md`, with sha256 in their `SOURCES.json` (backups
   `SOURCES.json.bak-provenance`).
