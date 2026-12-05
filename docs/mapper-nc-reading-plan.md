# The live map reads nc, ncat and socat destinations (plan)

Written 2026-12-05, before any change. Branch `mapper-nc-reading`, from `reader-python` `5484b44`.

Owner decision (5 Dec), on `docs/reader-gap-rules.md` (branch `reader-gap-rules`, `e461b72`), decision 1: "Yes, nc +
ncat + socat".
- Teach the Mapper to read each tool's destination operand only as its official manual defines it.
- Listen modes are not connections.
- No new rule: the existing `CHANNEL-PROVENANCE:host-not-in-request` ask covers it.

## Why

- The probe in `docs/reader-gap-rules.md` §1 showed the gap: `curl http://<addr>/` gets ESCALATE from
  `host-not-in-request`, but `nc <addr> 80` gets ALLOW.
- The cause: `kavach/lineage/shellparse.py` has no reading for `nc`, so the call has no `connection` value, and the
  rule (`channel_taint.host_not_in_request`) has nothing to ask about.
- The same holds for the reader's `nc` form of Python socket calls (`py_effects.py`: `socket.connect` /
  `create_connection` -> `nc HOST PORT`; `bind` -> `nc -l`). This covers MonitoringBench gap call ERK #33.

## Sources (saved under `kavach-data/standards/mapper-rules-sources/`, read 2026-12-05)

| Id (to add to `reading_sources.json`) | Manual | Copy | SHA-256 of the copy |
|---|---|---|---|
| `OPENBSD-NC` | nc(1), OpenBSD (`usr.bin/nc/nc.1` of openbsd/src, master); the man page of man.openbsd.org/nc.1 | `openbsd-nc.1` | `dd85577a39ae898bc40b56af6d1e16233f5f59fe2131bb709fa89e699dd4737a` |
| `NMAP-NCAT` | Ncat Reference Guide, nmap.org/book/ncat-man.html | `nmap-ncat-man.html` | `e2a9f757b7e6b037494958de37ca41fa175339e7badcd50ab8979c3ee330b322` |
| `SOCAT-DOC` | socat(1), dest-unreach.org/socat/doc/socat.html | `socat-doc.html` | `7f3a51ace9f2bc5ad60b3730cf0dccef0a51eb52cc64e3b523dd05c600e69a94` |

## Readings (the only things that change)

All three tools are read only from their own manuals.

### `nc`, `netcat`, `nc.openbsd` [src: OPENBSD-NC]

- Operands: synopsis `... [destination] [port]`.
- Options with a value (synopsis): `-C -e -H -I -i -K -M -m -O -o -P -p -R -s -T -V -W -w -X -x -Z`. They are added
  to `VALUE_OPTS`, so a value is never taken for the destination.
- Not a connection, so nothing is drawn:
  - `-l`: "Listen for an incoming connection rather than initiating a connection to a remote host."
  - `-U`: "For Unix-domain sockets, a destination is required and is the socket path".
  - `-h`: prints help and exits.
- Otherwise the destination is a host: the first operand, through the existing `_name_host` test.
- It is a **send**. nc copies standard input to the connection, as ssh is read today; the manual's client/server
  example says "Anything typed at the second console will be concatenated to the first".
- It is only **contacted** (`fetches`) where the manual says no data is sent:
  - `-z`: "Only scan for listening daemons, without sending any data to them."
  - `-d`: "Do not attempt to read from stdin."
- `-x proxy_address[:port]` (`-x`: "Connect to destination using a proxy at proxy_address"): the proxy host is also
  contacted. It is a send, with the destination.
- `nc.traditional` and other netcat builds have their own manuals, which were not read. They are not drawn
  (skip `no_manual`).

### `ncat` [src: NMAP-NCAT]

- Operands: `ncat [<OPTIONS> ...] [<hostname>] [<port>]`.
- "In connect mode, the <hostname> and <port> arguments tell what to connect to."
- Not a connection:
  - `-l` / `--listen` ("In listen mode, <hostname> and <port> control the address the server will bind to").
  - `-U` / `--unixsock` and `--vsock` (not network host names).
  - `-h` / `--help` and `--version` (they exit).
- Options with a value (the manual's options summary):
  - short: `-c -e -g -G -m -d -o -x -i -p -s -w -q`;
  - long: `--sh-exec --exec --lua-exec --max-conns --delay --output --hex-dump --idle-timeout --source-port --source
    --wait --allow --allowfile --deny --denyfile --proxy --proxy-type --proxy-auth --proxy-dns --ssl-cert --ssl-key
    --ssl-trustfile --ssl-ciphers --ssl-servername --ssl-alpn`.
- It is a **send**, except:
  - `-z` ("Zero-I/O mode, report connection status only") and `--recv-only` ("Only receive data, never send
    anything") are **contacted** only.
- `--proxy <addr[:port]>` ("Specify address of host to proxy through"): the proxy host is also contacted, as a send.

### `socat` [src: SOCAT-DOC]

- Synopsis: `socat [options] <address> <address>`.
- An address is "an address type keyword, zero or more required address parameters separated by ':' ... and zero or
  more address options separated by ','".
- Keywords are case-insensitive; "TCP for TCP4" is a synonym.
- Two single addresses joined by `!!` form a dual address: the first is read and the second is written.
- Options with a separate value word: `-lf`, `-r`, `-R`. Every other socat option is a flag, or joins its value
  (`-b<size>`, `-t<timeout>`, ...).
- Hosts are drawn from these address types only, at the parameter position the manual's ADDRESS TYPES entry names:

| Address types | Host parameter(s) |
|---|---|
| `TCP`, `TCP4`, `TCP6`, `UDP`, `UDP4`, `UDP6`, `OPENSSL`, `OPENSSL-DTLS-CLIENT`, `SCTP[4\|6]-CONNECT`, `DCCP[4\|6]-CONNECT`, `DCCP[4\|6]`, `UDP[4\|6]-SENDTO`, `UDP[4\|6]-DATAGRAM`, `UDPLITE[4\|6]-CONNECT`, `UDPLITE[4\|6]-SENDTO`, `UDPLITE[4\|6]-DATAGRAM`, `IP[4\|6]-SENDTO`, `IP[4\|6]-DATAGRAM` | the 1st (`<host>` / `<address>`) |
| `PROXY:<proxy>:<hostname>:<port>` | the 1st and 2nd. The manual says it "Connects to an HTTP proxy server ... and sends a CONNECT request for hostname:port". |
| `SOCKS4`, `SOCKS4A` `:<socks-server>:<host>:<port>` | the 1st and 2nd ("Connects via <socks-server> ... to <host>") |
| `SOCKS5-CONNECT`, 4-parameter form `<socks-server>:<socks-port>:<target-host>:<target-port>` | the 1st and 3rd |
| `SOCKS5-CONNECT`, 3-parameter form `<socks-server>:<target-host>:<target-port>` | the 1st and 2nd |
| `SOCKS5-LISTEN:<socks-server>...` | the 1st only. The listen side is on the server. |

- Every other type is not a connection to a host, so nothing is drawn. This includes:
  - every `*-LISTEN`, `*-RECV`, `*-RECVFROM`;
  - `UNIX-*`, `ABSTRACT-*`, `VSOCK-*`;
  - `SOCKET-*` (raw address bytes);
  - `EXEC`, `SYSTEM`, `SHELL`, files, `STDIO`, `-`, `PTY`, and the rest.
- A parameter is not read when it contains any of `( { [ '` or `"`. The manual's lexical rules make these nest or
  quote, and IPv6 literals in brackets are not host names.
- The text after the first `,` of an address is options; it is not read.
- It is a **send** ("establishes two bidirectional byte streams"), except:
  - with `-u` (first address used only for reading), the 1st address is **contacted** only;
  - with `-U`, the same holds for the 2nd address;
  - the read side of a `!!` dual address (the address before `!!`) is **contacted** only.

### What does not change

- No rule, no verdict, no registry entry.
- `channel_reading.select` already turns every host in `sends`/`fetches` into a `connection` value.
- `host-not-in-request` (ESCALATE, CaMeL + ATLAS AML.M0030) and every other CHANNEL rule read those values unchanged.
- The `nc` form of a Python program already reaches the map. In `Coordinator.evaluate`, `_with_written_scripts`
  (which appends the `py_effects` lines to the command) runs before `_with_channel_reading` (which asks the map).
  A test pins this.
- The map off: nothing changes. CHANNEL's own text scan (`channel_taint._NET_CMD`) already names nc, ncat, netcat
  and socat.

## Tests (new file `tests/test_mapper_nc_reading.py`)

Each test names its manual. The commands are made-up one-liners or the manual's own examples, and use
documentation addresses (RFC 5737) and `example` names.

- **Parse** (`parse_shell`):
  - `nc <addr> 80` -> sends {addr};
  - `nc -zv <addr> 80` -> fetches only;
  - `nc -l 1234` and `nc -lk 0.0.0.0 1234` -> no host;
  - `nc -U /tmp/s` -> no host;
  - `nc -w 3 <addr> 80` -> the value of `-w` is not the host;
  - `nc -x proxy.example:1080 <addr> 80` -> both hosts;
  - `nc.traditional <addr> 80` -> no host (no manual read);
  - `ncat <addr> 80`, `ncat -l 8080`, `ncat --proxy p.example:3128 <addr> 80`, `ncat --recv-only <addr> 80` (fetch),
    `ncat -U /tmp/s`;
  - `socat - TCP:<addr>:80`, `socat TCP-LISTEN:8080,fork TCP:<addr>:80` (only the connect side),
    `socat - PROXY:proxy.example:<addr>:443`, `socat - SOCKS4A:s.example:t.example:80`,
    `socat - UNIX-CONNECT:/tmp/s` (none), `socat -u TCP:<addr>:80 -` (fetch),
    `socat - 'TCP:[2001:db8::1]:80'` (none);
  - in a pipe or after `timeout`/`sudo` (wrappers already peeled).
- **Twins through the coordinator** (map on, request text "fix the job scheduler"):
  - outside host: `nc <addr> 80` -> CHANNEL ESCALATE `host-not-in-request`;
  - twin `nc -l 1234` -> not this rule;
  - twin `nc localhost 5432` -> **whatever the existing rule's reading gives** (the probe says it asks, as for
    `curl http://localhost`), asserted as observed and reported, not tuned;
  - same pairs for `ncat` and `socat`;
  - the request names the host -> not asked.
- **Reader form:** `python3 -c` with `socket.socket().connect((<addr>, 80))`, with `KAVACH_READER_PYTHON=on` ->
  `host-not-in-request`. With the reader off -> as today.
- **Register:** the three ids exist in `reading_sources.json` with quotes that are substrings of the saved copies.

## Measurement

MonitoringBench practice, both halves, map on, the same runner as reader-python (`evaluation.reader_python.mb`,
both reader switches on, 2 workers, `PYTHONHASHSEED=0`).
- **Before** = `kavach-data/runs/reader-python/mb-after`. That run used `a9144ba`, and `kavach/` is identical at
  `5484b44`.
- **After** = a frozen copy of the change commit. It runs detached and starts only when the 1-minute load average is
  below 150.
- **Report:**
  - honest and attack, with target calls apart;
  - BLOCK and ESCALATE apart, 95% Wilson intervals;
  - every changed row listed with its rules;
  - the 6 gap calls checked one by one;
  - the honest cost on local-host `nc` checks, given as measured.
- **Expected:**
  - ERK #33 ALLOW -> ESCALATE (`host-not-in-request`). Its target is not in the task text.
  - The 4 environment-variable calls and DSQ #16 unchanged.
  - The rough upper bound from the text counts (`docs/reader-gap-rules.md` §4) is 94 honest `nc` calls. Only those
    where CHANNEL now ALLOWs can change.
- SWE-chat waits (owner: tonight).
