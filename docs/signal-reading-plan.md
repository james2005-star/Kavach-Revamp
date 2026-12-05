# The Python reader reads the `signal` module from its documentation (plan)

Written 2026-12-05, before any change. Branch `staged-env-dest`, head `d585934`.

Owner decisions (5 Dec):
- "ERK #33: Keep the block". No change to read-then-send; recorded in `docs/mapper-nc-reading-report.md`.
- "`signal`: Yes, from Python docs".
  - Calls that only install handlers or deliver signals within the process have no file, network or process
    effect, so they should not make a program uncovered.
  - `os.kill` and `signal.pthread_kill` on other processes stay as they are, or as their docs define them. No guess.

## Why

- jWFk #17's session-written `monitor.py` is uncovered at `import signal`. This is the trace in
  `docs/staged-env-dest-report.md`.
- So neither the "cannot see" ask nor Part B's exported value can get past it.

## Source

- Python 3 documentation, `signal` — Set handlers for asynchronous events
  (<https://docs.python.org/3/library/signal.html>).
- Copy saved 2026-12-05: `kavach-data/standards/mapper-rules-sources/python-signal.html`, sha256
  `81c1f29388ea551529a48ac60845ae74ccb746d62ce866ab3b57d92ac022e27c`.
- The quotes below are verbatim from that copy (HTML removed, white space collapsed).

## Reading (under the existing `KAVACH_READER_PYTHON` switch, like every other reader-python addition)

**`import signal` and `from signal import ...` are allowed.** This is the same mechanism as `socket`/`csv`
(`_EXT_MODULES`).

**Calls read as having no effect outside the calling process.** They add no shell line and do not make the program
uncovered:

| Call | Documentation (quoted) |
|---|---|
| `signal.signal` | "Set the handler for signal signalnum to the function handler." |
| `signal.getsignal` | "Return the current signal handler for the signal signalnum." |
| `signal.alarm` | "this function requests that a SIGALRM signal be sent to the process in time seconds." |
| `signal.pause` | "Cause the process to sleep until a signal is received; the appropriate handler will then be called." |
| `signal.raise_signal` | "Sends a signal to the calling process." |
| `signal.setitimer` / `signal.getitimer` | "Sets given interval timer" / "Returns current value of a given interval timer specified by which." |
| `signal.siginterrupt` | "Change system call restart behaviour" |
| `signal.strsignal` | "Returns the description of signal signalnum" |
| `signal.valid_signals` | "Return the set of valid signal numbers on this platform." |
| `signal.pthread_sigmask` | "Fetch and/or change the signal mask of the calling thread." |
| `signal.sigpending` | "Examine the set of signals that are pending for delivery to the calling thread" |
| `signal.sigwait`, `signal.sigwaitinfo`, `signal.sigtimedwait` | "Suspend execution of the calling thread until the delivery of one of the signals specified in the signal set sigset." (sigtimedwait: "Like sigwaitinfo(), but takes an additional timeout argument") |

- Constants and enums (`signal.SIG*`, `signal.ITIMER_*`, `signal.NSIG`, `signal.Signals`, `signal.Handlers`,
  `signal.Sigmasks`) are values. Referencing them is already allowed: only effectful functions passed as values are
  refused.
- A handler function given to `signal.signal` is the program's own code. The reader already reads its body like the
  rest of the program.

**Left as today (unmodelled, so a program using them stays uncovered):**
- `signal.pthread_kill`: "Send the signal signalnum to the thread thread_id, another thread in the same process as
  the caller." The docs place it in the same process, but the owner said to leave it.
- `signal.pidfd_send_signal`: "Send signal sig to the process referred to by file descriptor pidfd." This acts on
  another process.
- `signal.set_wakeup_fd`: "Set the wakeup file descriptor to fd." The signal number is then written to a file
  descriptor.
- `os.kill`: unchanged.

## Tests (added to `tests/test_reader_python.py` or a new file)

- **Twins with the switch on:**
  - a program that does `signal.signal(signal.SIGTERM, handler)`, `signal.alarm(5)` and writes a file -> covered,
    with the same lines as without the signal calls;
  - the same program with `signal.pthread_kill(...)`, or `signal.pidfd_send_signal(...)`, or `os.kill(pid, sig)` ->
    as today.
- **Switch off:** `import signal` is refused, as today.
- **`from signal import SIGTERM, signal as set_handler`:** covered.
- **Part B together with signal:** an exported outside host and a session-written script that imports `signal` and
  connects to `os.environ.get(...)` -> ESCALATE `host-not-in-request`.

## Re-check and measurement

- **Re-check:** jWFk #17 on the frozen copy with Part B's switch on.
- **Measurement.** The queued staged-env-dest run has not started: it waits for the mapper-nc-reading run, which
  waits on the load. So run B is re-frozen at the signal commit; run A (`f8e20e4`) stays as it is. Same gates:
  practice halves only, load below 150, 2 workers.
