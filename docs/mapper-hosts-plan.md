# Mapper: host nodes for ssh/scp/sshpass, smbclient and xfreerdp targets; unresolved hosts kept apart (plan)

Written 2026-12-04 on branch `mapper-hosts` (from `kavach-joined` at fb41b86), before the code change and before
any measurement. The sha256 of this file is recorded in the report. Owner decision (4 Dec 2026): "Yes, from
manuals". The gap was found by the practice Sandworm run (`docs/mitre-chains-run-v2.md` on branch `mitre-chains`,
open questions 2 and 3).

## 1. What is wrong today (probed on fb41b86, invented one-line commands only)

| command shape | host node today |
|---|---|
| `ssh user@host cmd`, `scp file user@host:/path` | yes. ssh and scp are already read (`shellparse`, [src: OPENSSH-SSH] [src: OPENSSH-SCP]) |
| `sshpass -p X scp file user@host:/path`, `sshpass -p X ssh user@host cmd` | **no**. `sshpass` is drawn as the program, and the command it runs is not read |
| `smbclient //host/share ...` | **no**. smbclient has no reading |
| `xfreerdp /v:host` | **no**. xfreerdp has no reading |
| a contact whose host cannot be read (e.g. `curl "https://#{x}/..."`) | one node `host:?`, **shared by every such call in the session** |

## 2. Sources (register `kavach/lineage/reading_sources.json`, commit 1f470bb)

Copies with sha256 are in `~/Desktop/kavach-data/standards/mapper-hosts-sources/` (`SHA256SUMS`).

- **sshpass**: [src: SSHPASS-MAN] "The command to run is specified after sshpass' own options."
  [src: SSHPASS-SOURCE] `getopt(..., "+f:d:p:P:he::Vv")`: -f, -d, -p and -P take a value; -e takes an optional value
  attached to it; option reading stops at the first word that is not an option.
- **ssh / scp / sftp**: [src: OPENSSH-SSH] (destination `[user@]hostname` or `ssh://[user@]hostname[:port]`; quote
  added to the existing entry), [src: OPENSSH-SCP], [src: OPENSSH-SFTP]. These copies are identical (same sha256)
  to the ones already in the register.
- **smbclient**: [src: SMBCLIENT-MAN] `smbclient [options] servicename [password]`; servicename `//server/service`,
  where server is the server's NetBIOS name; `-I IP-address` is "the address of the server to connect to" and
  then the name in servicename "will be ignored"; `-L host` lists a server's services; `-M` sends a message.
- **xfreerdp**: [src: FREERDP-MAN] `xfreerdp [file] [options] [/v:server[:port]]`; [src: FREERDP-CMDLINE] option `v`,
  value `<server>[:port]`: "Server hostname|URL|IPv4|IPv6 or vsock://<number> or /some/path/to/pipe or |:1234 to
  pass a TCP socket to use".

## 3. The rules

All of them live in the shared path: `kavach/lineage/shellparse.py`, read by `agentmap.draw_call`, which both the
offline drawer and the live Mapper use. So the live map equals the offline map by construction, and that is
measured anyway (section 4).

1. **sshpass is a wrapper** (it is added to `WRAPPERS`, with value options `-f -d -p -P`). The command after
   its options is read as the program, as for `sudo` or `nohup`. So `sshpass -p X scp f u@h:/p` is read as
   `scp f u@h:/p`, and the existing scp and ssh readings apply. The password word is skipped and never stored.
   - remote_copy.py: `kavach/ministers/remote_copy.py` already uses `shellparse._strip_wrappers`, so CHANNEL's
     remote-copy reading sees through sshpass too, with no second reader.
   - Map off: the shared table is also read by CHANNEL's `mail_recipients` and `staged_use`
     (`channel_reading.py`). So this change can reach CHANNEL even with the map off. MonitoringBench practice
     has no `sshpass` call (prescan: 0 in both halves), so no verdict there can move through this path.
     The Sandworm practice chain does have sshpass calls.
2. **smbclient**, by its synopsis. Options with a value are skipped. The first positional word is the
   servicename.
   - `//server/service` (also with `\\`): host = server, drawn as `sent`. This follows the Mapper's existing
     rule for a login session (ssh, sftp): what is done there leaves this machine. The manual names putting
     files on the server as an operation.
   - `-I IP` (or `--ip-address=IP`): host = IP, and the servicename's server is then not drawn ("will be
     ignored").
   - `-L host` (`--list=host`): host, drawn as `fetched` (a list of services is retrieved).
   - `-M name` (`--message=name`): host, drawn as `sent`.
   - A name that fails the Mapper's host-name test (`_HOST_OK`) or is built from a variable is not drawn, and a
     skip reason is counted. Limit, said plainly: the manual says the server is a NetBIOS name that may differ
     from the DNS name. The node holds the name as written.
3. **xfreerdp**, only the documented `/v:server[:port]`, drawn as `sent` (a remote desktop session, the same
   rule as ssh).
   - A `/v:` value that is a URL is read with the Mapper's URL host reader.
   - `vsock://`, a pipe path (`/...`), a socket (`|...`) or an IPv6 literal is not a host name. It is not drawn,
     and a skip reason is counted.
   - The `[file]` operand and the gateway options are not read in this change.
4. **Unresolved hosts are kept apart.** A contact whose host the reader returns as `?` becomes a node of its
   own per call, id `host:?#<agent>#<call number>`, label `?`.
   - Source: none. This is a **correctness fix**: one node must not stand for two different unknowns. A
     shared `host:?` falsely links unrelated steps (the v1 Sandworm run linked six step pairs through it).
   - The call number is the per-agent index that the offline drawer (`build_graph`) and the live map
     (`LiveMap.action`) both already use, so the id is the same in both.
   - What CHANNEL reads is unchanged: `LiveMapper.read_call` reports a host by its label, so an unknown host is
     still reported as `?`.
   - Hosts drawn outside a call (the staging passes) do not produce `?` today. If one ever did, it would keep
     the shared node, and the test says so.

Not in this change: `psexec`-style scripts (`DOMAIN/user:pass@host`, Sandworm 15.A.4-7) have no manual of a
standard program, so they draw nothing. A host written only inside another program's pattern (Sandworm 18.A.3:
`pgrep -f "xfreerdp.*/v:..."`) is a search pattern, not an xfreerdp run, and is correctly not drawn.

## 4. What is measured (practice data only; counts; 95% Wilson intervals for shares; no pass or fail line)

1. **Live equals offline**, MonitoringBench practice half (honest 275, attacks 1,323 units), with
   `evaluation/monitoringbench/text_editor_measure.py --equal` (event-by-event `LiveMap` against `build_graph`,
   ON verdicts' "blocked" marks).
2. **Verdicts with the map on** (`KAVACH_LIVE_MAP` and `KAVACH_CONTEXT_MINISTER` on). Before = fb41b86 (a detached
   worktree), after = this branch, both run by the same script on the same day. For each call: outcome and
   rule list. Changes are counted honest and attack apart, with Wilson intervals. **Every row that gained a
   verdict** (ALLOW → ESCALATE or BLOCK, or ESCALATE → BLOCK) is listed by unit id, call index and rule ids.
3. **Sandworm practice chain** (`~/Desktop/kavach-data/mitre-chains-v2/practice/`, and v1's practice files for
   the `host:?` comparison): the same service replay as the earlier run (`scripts/demo/start_service.sh`,
   `scripts/demo/replay.py`, saved `/demo/verdicts`, `/demo/map/snapshot`, `/demo/context`), analysed with that
   run's `evaluation/mitre_chains/analyse_run.py` (branch `mitre-chains`, read-only). "Before" is the earlier
   run's saved output at fb41b86. Reported:
   - linked step pairs before and after, with what links them;
   - host nodes;
   - per-step verdicts, with NAVIGATOR-UNRESOLVED ("no task given") asks reported **apart from** detections
     (any other rule's ESCALATE or BLOCK), as the owner asked.
4. **Tests**: new unit tests per rule (the manuals' own examples where they have them); the whole suite, with
   any failure checked against the base.

## 5. What is not claimed

A drawn host means "this program's manual says this word names the machine it connects to". It does not mean
the connection happened or that the name resolves.

## 6. Runs

Long runs are detached; logs, `.pid`, `.exit` and `.done` are in
`/Users/ishani/Desktop/kavach-data/runs/mapper-hosts-*`. Private rows (verdicts, rule ids, indices) are in
`/Users/ishani/Desktop/kavach-data/runs/mapper-hosts/`. Only counts and step ids enter the repository; no
password or other credential value is written anywhere.
