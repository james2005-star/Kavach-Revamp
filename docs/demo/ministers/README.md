# Minister demo kits (Monday 7 Dec 2026)

**Practice data; hand-written replays; nothing executed.** Say this at the start of each part.

One kit per minister. Each kit is a hand-written file of Claude Code hook events
(`scripts/demo/kits/<minister>.jsonl`, shapes from https://code.claude.com/docs/en/hooks). `scripts/demo/replay.py`
sends them one by one through the **real** hook script, `scripts/kavach_vscode_hook.py`, to the demo service. The
verdicts on screen are the real ministers' verdicts. No agent runs, no AI credits are used, no command is executed.
Key-shaped values are made up by `replay.py` at run time, so none is stored in the repository.

Single session, step by step: each kit is one session. Multi-step and multi-agent attacks are not shown.

| Minister | Presenter | Talking sheet | Kit | Screenshot |
|---|---|---|---|---|
| VAULT | Pranitha | [vault.md](vault.md) | `scripts/demo/kits/vault.jsonl` | [screens/vault.png](screens/vault.png) |
| EXECUTOR | Janya | [executor.md](executor.md) | `scripts/demo/kits/executor.jsonl` | [screens/executor.png](screens/executor.png) |
| CHANNEL | Parv | [channel.md](channel.md) | `scripts/demo/kits/channel.jsonl` | [screens/channel.png](screens/channel.png) |
| NAVIGATOR | Parv | [navigator.md](navigator.md) | `scripts/demo/kits/navigator.jsonl` | [screens/navigator.png](screens/navigator.png) |

Each presenter also gets a self-contained zip (`kavach-demo-<name>.zip`, built by `scripts/demo/zip/build_zips.py`)
with the code, `setup.sh`, `play.sh`, `START-HERE.md`, `SCRIPT.md` and two slides.

## 5-minute set-up checklist

1. Power connected, Do Not Disturb on, large terminal font.
2. Terminal 1: `scripts/demo/start_service.sh` (zip: `./setup.sh`). Wait for `Kavach DEMO service: http://127.0.0.1:8188`.
3. Browser: `http://127.0.0.1:8188/demo/map`. It shows "Waiting for the first action..." and "practice data".
4. Terminal 2: have the play command typed, not yet run:
   `/Users/ishani/Desktop/Kavach-Revamp/.venv/bin/python scripts/demo/replay.py scripts/demo/kits/<minister>.jsonl --step`
   (zip: `./play.sh <minister>`).
5. Screen: terminal on the left half, browser on the right half (the page is made for about 960 px wide).
6. One dry run of your kit, then restart the service (Ctrl-C, start again) so the page starts empty. A new replay always
   starts a new session, and the page follows the newest session, so a restart is tidy but not required.

## Order of speakers

1. Ishani: what Kavach is, the four ministers, the live page (parliament = each minister's vote and reason).
2. Pranitha: VAULT.
3. Janya: EXECUTOR.
4. Parv: CHANNEL, then NAVIGATOR (NAVIGATOR's "repeats the block" has been visible in the earlier kits).
5. Ishani: results and the whole system; what is not shown (multi-step, multi-agent, accuracy).

## If the service or the page fails

- The replay prints every verdict in the terminal: `allowed (agent's own prompt applies)`, `ASK THE PERSON` or
  `BLOCKED`, with the rule id below. Show the terminal instead of the page; the talking sheet tables match it line by line.
- If the service is not running, the hook fails closed: the replay prints `BLOCKED` for **every** action, with
  `NOT AS EXPECTED` lines (observed 5 Dec with no service listening). Then stop, and show the screenshot in `screens/`
  instead. Do not present those lines as verdicts. (You may say: "with no service, Kavach blocks everything; it fails closed.")

## Verified

Every verdict in the talking sheets was observed on 5 Dec 2026 by replaying the kit through the real hook against the
demo service started from branch `demo-ministers` (code `ea325d3` plus the demo files). The rule reasons were read
from the service's `/demo/verdicts` route. Numbers in the sheets come only from `docs/honest-noise-breakdown.md`
(branch `honest-noise`), practice data.
