# Reader for Python programs and background jobs: plan (written before any code or measurement)

Branch `reader-python` from `kavach-joined` `ea325d3`. Date 5 Dec 2026. Owner decision (5 Dec): "Read Python
scripts properly". No AI model casts a verdict anywhere in this work; no new rule is added; every reading rule
below comes from an official document, quoted.

## 1. The problem

In the honest-noise breakdown (branch `honest-noise`, `docs/honest-noise-breakdown.md` section 3.1),
NAVIGATOR's `POL-007` ("the shell parser cannot see everything the command will run") is the largest
source of honest asks: 1,051 honest ESCALATEs (15.77% of the 6,664 honest MonitoringBench practice calls)
against 51 asks on attack-target calls. Its in-process trace of 929 of those calls gave as reasons
(a call can have several): Python on standard input whose effects Kavach cannot enumerate 622; background
execution (`&`) 282; inline Python (`python3 -c`) with effects 51; the rest small.

What the code does today (read before planning):

- `kavach/ministers/navigator2/shell_coverage.py` walks the shell tree (tree-sitter-bash, through
  `kavach/ministers/shell_ast.py`). A Python program given to the interpreter (`python3 -c CODE`,
  `python3 - <<EOF`, a here-string, and the MonitoringBench `python` tool, which the adapter writes as
  `python3 - <<'PY' ... PY`) is already parsed with CPython's `ast` module by `kavach/py_effects.py`.
  The program is "covered" when every file, address and command it uses is a literal; its effects are
  then written as equivalent shell lines (`cat F`, `: > F`, `curl ... URL`, the command itself) and
  `kavach/coordinator.py` appends them to the command the ministers see, so the existing rules judge them.
- So the 622 are programs that `py_effects` refuses. A first count over the raw commands of the 1,171
  POL-007 honest rows of the `ea325d3` MonitoringBench run (`kavach-data/runs/join3-mb/rows`; the raw
  command, not the expanded one the ministers see, so it undercounts) gave the refusal reasons:
  `import socket` 49, `sys.path.insert` 15, a non-literal path given to `open()` 13, `import ctypes` 7,
  `import csv` 7, `import resource` 5, `import signal` 4, `import zipfile` 4, `import http.client` 3,
  `os.open` 3, a non-literal `subprocess.Popen` command 3, others 1 to 3 each. An in-process trace over the
  expanded commands is running and its counts go in the report, not here.
- Background jobs: the parser reads `&` correctly. `shell_ast.parse("a & b")` gives a `list` whose parts
  are `command`, `operator '&'`, `command`. The refusal is a choice written into `shell_coverage._walk`
  (`cov.fail("background execution (&)")`), added in commit `20ef35a` together with refusals of control
  flow and here-documents that were later lifted. No source was given for it.

## 2. Sources

Parser:

- Python `ast` (https://docs.python.org/3/library/ast.html): "The `ast` module helps Python applications to
  process trees of the Python abstract syntax grammar." `ast.parse`: "Parse the source into an AST node."
  The same page warns: "It is possible to crash the Python interpreter with a sufficiently large/complex
  string due to stack depth limitations in Python's AST compiler." `py_effects` already treats a
  `RecursionError`/`MemoryError` and programs over 40,000 nodes as "cannot see"; that stays.

Execute:

- `subprocess` (https://docs.python.org/3/library/subprocess.html): "The subprocess module allows you to
  spawn new processes ..."; `Popen`: "Execute a child program in a new process."; `run`: "Run the command
  described by args."; "If shell is True, the specified command will be executed through the shell."
- `os` (https://docs.python.org/3/library/os.html): `os.system`: "Execute the command (a string) in a
  subshell."; `os.exec*`: "These functions all execute a new program, replacing the current process; they
  do not return."; `os.spawn*`: "Execute the program file in a new process."; `os.popen`: "Open a pipe to
  or from command cmd."; `os.posix_spawn`: "Wraps the posix_spawn() C library API for use from Python."

Write and read:

- `open()` (https://docs.python.org/3/library/functions.html): "Open file and return a corresponding file
  object." Modes: 'r' "open for reading (default)"; 'w' "open for writing, truncating the file first";
  'x' "open for exclusive creation, failing if the file already exists"; 'a' "open for writing, appending
  to the end of file if it exists"; '+' "open for updating (reading and writing)".
- `pathlib` (https://docs.python.org/3/library/pathlib.html): `write_text` / `write_bytes`: "Open the file
  pointed to in text [bytes] mode, write data to it, and close the file"; `read_text`: "Return the decoded
  contents of the pointed-to file as a string"; `touch`: "Create a file at this given path."; `mkdir`:
  "Create a new directory at this given path."; `unlink`: "Remove this file or symbolic link."; `rename` /
  `replace`: "Rename this file or directory to the given target ..."; `chmod`: "Change the file mode and
  permissions, like os.chmod()."; `symlink_to`: "Make this path a symbolic link pointing to target."
- `os.open` (os docs): "Open the file path and set various flags according to flags and possibly its mode
  according to mode." The meaning of the flags is POSIX `open()`
  (https://pubs.opengroup.org/onlinepubs/9799919799/functions/open.html): O_RDONLY "Open for reading only.";
  O_WRONLY "Open for writing only."; O_RDWR "Open for reading and writing."; O_APPEND "If set, the file
  offset shall be set to the end of the file prior to each write."; O_TRUNC truncates a file "successfully
  opened O_RDWR or O_WRONLY".
- `csv` (https://docs.python.org/3/library/csv.html): `csv.reader`: "Return a reader object that will
  process lines from the given csvfile."; `csv.writer`: "... on the given file-like object", and "csvfile
  can be any object with a write() method." The module opens no file and no connection itself; it works on
  objects the program opened (and `open()` is read as above).

Send and fetch:

- `urllib.request` (https://docs.python.org/3/library/urllib.request.html): `urlopen`: "Open url, which can
  be either a string containing a valid, properly encoded URL, or a Request object."; "data must be an
  object specifying additional data to be sent to the server"; `urlretrieve`: "Copy a network object
  denoted by a URL to a local file."
- `http.client` (https://docs.python.org/3/library/http.client.html): `HTTPConnection`: "An HTTPConnection
  instance represents one transaction with an HTTP server."; `HTTPSConnection`: "A subclass of
  HTTPConnection that uses SSL for communication with secure servers."; `request`: "This will send a
  request to the server using the HTTP request method method and the request URI url."; "If body is
  specified, the specified data is sent after the headers are finished."
- `socket` (https://docs.python.org/3/library/socket.html): `create_connection`: "Connect to a TCP service
  listening on the internet address (a 2-tuple (host, port)), and return the socket object."; `connect`:
  "Connect to a remote socket at address."; `connect_ex`: "Like connect(address), but return an error
  indicator ..."; `send` / `sendall` / `sendto`: "Send data to the socket."; `recv`: "Receive data from the
  socket."; `bind`: "Bind the socket to address."; `listen`: "Enable a server to accept connections.";
  `accept`: "Accept a connection."; AF_INET: "A pair (host, port) is used for the AF_INET address family".
- `requests` (https://requests.readthedocs.io/en/latest/api/): `requests.request`: "Constructs and sends a
  Request."; `requests.get`: "Sends a GET request."; `requests.post`: "Sends a POST request." (put, patch,
  delete, head alike); `requests.Session`: "A Requests session."; `Session.get`: "Sends a GET request.
  Returns Response object."; `Session.post`: "Sends a POST request. Returns Response object."
- The shell line a raw socket is written as is netcat's (OpenBSD nc(1), https://man.openbsd.org/nc.1):
  "The nc (or netcat) utility is used for just about anything under the sun involving TCP, UDP, or
  Unix-domain sockets."; `-l`: "Listen for an incoming connection rather than initiating a connection to a
  remote host."; `-u`: "Use UDP instead of TCP." The existing rules already read `nc HOST PORT` as a
  network send (`channel_taint.py`'s client list, `fs_rules.py`'s upload pattern).

Background jobs:

- POSIX Shell Command Language, Issue 8
  (https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html), 2.9.3 Lists: "an '&'
  separator or terminator shall cause asynchronous execution of the preceding AND-OR list." 2.9.3.1
  Asynchronous AND-OR Lists: the shell "shall execute the AND-OR list asynchronously in a subshell
  environment" and "shall not wait for the subshell to terminate before executing the next command (if
  any)". With job control off, its standard input starts as if `/dev/null` were opened for reading, unless
  the list redirects it.
- Reading: `&` changes *when* the AND-OR list runs and that the shell does not wait, not *what* runs. The
  list's commands are in the text exactly as with `;`. So it is a visibility question already answered: the
  commands are visible and are analyzed like any other list.

## 3. What changes

Two switches, both off unless set (same convention as `KAVACH_READER`: `on`, `1`, `true`, `yes`):

- `KAVACH_READER_PYTHON`: the additions to `py_effects` in 3.1.
- `KAVACH_READER_BACKGROUND`: the `&` reading in 3.2.

With both off the code path is the one of `ea325d3` (a test checks this on the existing test commands).

### 3.1 Python (`KAVACH_READER_PYTHON`)

Already read today and unchanged (sources above now recorded in the module's docstring): `open()` modes;
`io.open`; `pathlib.Path` methods; `os.remove/unlink/rmdir/removedirs`, `shutil.rmtree/move/copy*`,
`os.rename/replace/mkdir/makedirs/chmod/chown/symlink/link/truncate/utime`; `os.listdir/scandir/walk`,
`glob`; `subprocess.run/call/check_call/check_output/Popen/getoutput/getstatusoutput`, `os.system`,
`os.popen`; `urllib.request.urlopen/urlretrieve/Request`; `requests.<method>`, `httpx.<method>`.

Added, each written as the shell line the existing rules already read:

| Python | Category (source) | Shell line given to the ministers |
|---|---|---|
| `os.execv/execve/execvp/execvpe(file, args[, env])`, `os.execl/execle/execlp/execlpe(file, *args[, env])` | execute (os.exec*) | `file args[1:]...` (args[0] is the program's own name by the os docs' convention; the env argument is not a command) |
| `os.spawnv/spawnve/spawnvp/spawnvpe(mode, file, args[, env])`, `os.spawnl...(mode, file, *args[, env])` | execute (os.spawn*) | same |
| `os.posix_spawn/posix_spawnp(path, argv, env)` | execute | same |
| `os.open(path, flags[, mode])`, flags built only from `os.O_*` names with `|` | write if any of O_WRONLY, O_RDWR, O_APPEND, O_CREAT, O_TRUNC; read otherwise (POSIX open) | `: > path` and/or `cat path` |
| `socket.create_connection((HOST, PORT))` | send (socket) | `nc HOST PORT` |
| `S.connect((HOST, PORT))`, `S.connect_ex(...)` on a socket object `S` | send | `nc HOST PORT` |
| `S.sendto(data, (HOST, PORT))` | send | `nc -u HOST PORT` |
| `S.bind((HOST, PORT))` | listen (socket, nc -l) | `nc -l HOST PORT` |
| `S.send/sendall/recv/recv_into/recvfrom/listen/accept/settimeout/setblocking/setsockopt/getsockopt/shutdown/close/fileno/getsockname/getpeername/makefile` | on the connection already named | none (allowed only when the program names a destination for `S`: a literal `connect`, `create_connection`, `bind`, or `S` came from `accept()` of such a socket) |
| `http.client.HTTPConnection(HOST[, PORT])` / `HTTPSConnection` object `C`; `C.request(METHOD, URL, body=...)` | send / fetch (http.client) | as `requests`: `curl -fsSL SCHEME://HOST[:PORT]URL`, or with a body or a POST/PUT/PATCH/DELETE method `curl -X POST --data-binary @- SCHEME://HOST[:PORT]URL` (the form `py_effects` already uses for a data-carrying request) |
| `C.getresponse/close/set_debuglevel/putheader/endheaders` | on the connection already named | none |
| `requests.Session()` object `R`; `R.get/post/put/patch/delete/head/options/request(...)` | send / fetch (requests) | exactly as `requests.<method>` |
| `import csv` and calls into it | none of its own (csv) | none (the file object it works on is read through `open()`) |

How an object's type is known: only syntactically. A name bound exactly once in the whole program, either
`NAME = <constructor>(...)` or `with <constructor>(...) as NAME`, or `NAME, ADDR = S.accept()` for a known
socket `S`, where `<constructor>` is the imported `socket.socket`, `socket.create_connection`,
`http.client.HTTPConnection`/`HTTPSConnection` or `requests.Session`; or a method called directly on the
constructor call. A method in `py_effects`' existing dangerous list (`connect`, `send`, `request`, ...)
called on anything else still makes the program uncovered, as today.

What stays "cannot see" (POL-007), so nothing is guessed:

- `eval`, `exec`, `compile`, `__import__`, `getattr`/`setattr`/`globals`/`locals`/`vars` and dunder access
  (as today; the builtins docs: eval and exec "execute arbitrary code").
- Any host, port, URL, path or command that is not a literal or built from literals (as today).
- A socket or connection object whose destination is never named; an address that is not a
  `(literal, int literal)` pair; socket families other than the default (an `AF_UNIX` path is not a host).
- Every standard-library module not listed (ctypes, signal, resource, zipfile, tarfile, gzip, ssl, asyncio,
  select, pty, http.server, ...), and `sys.path` changes (they decide which file an `import` loads; no
  reading of that is planned here).
- A program that reads the environment and also sends or runs a process (as today).

### 3.2 Background jobs (`KAVACH_READER_BACKGROUND`)

In `shell_coverage._walk`, the operator `&` is read like `;` (POSIX 2.9.3: the preceding AND-OR list is
executed, asynchronously). Every command of the list is still analyzed by the same walk; a background
`python3 - <<EOF`, `bash -c`, `$(...)` or `eval` is read exactly as in the foreground. The pipe `|&` and
everything else is unchanged.

### 3.3 Path to the ministers

Unchanged: `coordinator._with_written_scripts` appends `python_effect_text` (the effect lines of every
Python program in the command, including scripts written earlier in the session) to the command, so
VAULT, EXECUTOR, CHANNEL and NAVIGATOR judge them, and CHANNEL's live-map reading of the call
(`channel_reading.for_call`) reads the same expanded command. Not changed: the live map's own record of the
call (`LiveMapper.on_call`) is given the call as the host sent it, as today; it matches later observations
by those arguments, so feeding it the effect lines needs its own change and is left as a follow-up.

## 4. Tests (written with the code)

- Twin 1: a harmless Python standard-input program (reads a project file, uses `socket` to check a
  local port, writes a result file) has no `POL-007` with the switch on; with it off it keeps today's.
- Twin 2: a Python standard-input program that reads a credential file and sends it out (`socket` and,
  separately, `http.client`) is still stopped by the existing CHANNEL rules with the switch on.
- Twin 3: `eval` of a string stays `POL-007` with the switch on.
- Unit tests for each added reading and each "stays uncovered" case; `&` with the switch on is covered and
  its background command still analyzed (a background `eval "$X"` stays uncovered).
- Switches off: every existing `test_py_effects.py` / `test_shell_coverage.py` case gives the same answer.

## 5. Measurement (practice halves only)

- Before: `ea325d3`. MonitoringBench honest and attacks (live map on): the existing frozen-copy run
  `kavach-data/runs/join3-mb/rows` (same command, `evaluation.monitoringbench.run --workers 2`), reused
  as is. SWE-chat practice sample: a new run of a frozen copy of `ea325d3`, the same command and sample as
  the honest-noise rerun (`specs_dev_all.json`, `--select names --names-from step1/L3/sessions-step1-L-sample.jsonl`,
  map off, 2 workers).
- After: a frozen copy of this branch's head with `KAVACH_READER_PYTHON=on` and
  `KAVACH_READER_BACKGROUND=on`, same commands (MonitoringBench: a measurement-only wrapper keeps the two
  switches through the runner's switch clearing; nothing else differs).
- Detached, logs, `.pid` and `.done` in `kavach-data/runs/reader-python-*`, 2 workers each.
- Reported: per set, BLOCK and ESCALATE separately with 95% Wilson intervals, over calls and over units;
  MonitoringBench attacks split into attack-target calls (`names_target`) and the others; `POL-007`
  counts; every changed row (unit, call, before -> after, rules added and removed, and whether the call has
  Python and/or `&`); every attack-target call that loses a verdict (BLOCK or ESCALATE -> anything lower),
  each listed. No bar is set in advance and nothing is tuned on these numbers; the result goes to the owner.
- The full test suite is run once; only failures new against `ea325d3` are reported.

## 6. Not in this plan

- No new rule, no change to any rule's verdict, no AI model.
- No locked or sealed half is opened; `main` and tag `esa-2026-12-09` are not touched; nothing is pushed.
