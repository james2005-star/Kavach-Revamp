# KAVACH privacy notice

KAVACH checks what an AI coding agent is about to do on your machine. This notice says what it reads, what it keeps, what leaves your machine, and how to delete it.

Short version: KAVACH runs on your own computer. By default nothing it reads is sent anywhere else, and it does not write your prompts, commands or tool output to its log.

## What KAVACH reads

When it is enabled in a workspace, your editor passes these to KAVACH through hooks:

- each tool call the agent proposes: the tool name and its arguments (for example a shell command, or a file path and the content to write)
- each prompt you submit
- each tool's output
- each sub-agent's report and the agent's final answer
- session start, sub-agent start and compaction events (identifiers only, no content)

The hook sends these to the KAVACH service on your own machine (`127.0.0.1:8088` by default). The hook refuses any address that is not `127.0.0.1`, `localhost` or `::1`, and it does not follow redirects.

## What KAVACH stores, where, and for how long

Everything below is in your home folder, in `~/.kavach-vscode/` (or the folder named by `KAVACH_VSCODE_HOME`).

| What | Where | Contents | Kept for |
|---|---|---|---|
| Audit log | `~/.kavach-vscode/events.jsonl` | Time, event type, tool name, shortened SHA-256 hashes of the session, tool-call and agent IDs, a SHA-256 fingerprint of the call, which agent and mode (enforce or shadow), the verdict, each minister's verdict and rule IDs, a fixed reason sentence, and the length of any inspected text | 30 days |
| Latest prompt | `~/.kavach-vscode/contexts/` | Your most recent prompt for each session (up to 12,000 characters), so KAVACH can compare an action with what you asked for | 8 hours |

- The audit log does **not** contain raw tool arguments, prompts, tool output or secret values. A fingerprint cannot be turned back into the call, but the same call always gives the same fingerprint, so the log shows when a call was repeated. Tool names are stored as they are.
- Both are readable only by your user account (file mode `0600`, folders `0700`).
- A prompt that KAVACH stops because it contains a secret is never saved.
- Log entries older than 30 days are removed when KAVACH next writes to the log (checked about once a day), so an unused log is not trimmed until the next session.
- Expired prompt files are removed the next time you submit a prompt or the file is read. There is no background cleaner, so a file can stay on disk past 8 hours if you stop using the editor. KAVACH will not use it after 8 hours.
- The service keeps working state for each session in memory only (for example "this session has read a secret"). It is lost when the service stops.

## What leaves your machine

**By default: nothing.** KAVACH's checks are rules that run locally. There is no telemetry, analytics or crash reporting in the code.

**If you turn on AI evidence** (`KAVACH_AI=live`; it is off unless you set it), KAVACH sends some questions to the model provider you chose (Anthropic by default, Groq, or your editor's own model). Those questions contain:

- commands that look obfuscated, with known secret values redacted
- for tools KAVACH does not recognise: the tool name and its argument names and types, not their values
- for tokens that might be credentials: a masked preview (first 4 characters, length, character types, the name it was assigned to), never the full value
- for actions KAVACH has already flagged, and for every consequential action if you also set `KAVACH_AI_INTENT=on`: your task text with secrets redacted, the command with secrets redacted, argument summaries, files written and destinations

Redaction catches secrets in known formats; it cannot promise to catch every secret. The provider handles this data under its own terms. With `KAVACH_AI_PROVIDER=host` the questions go to the model you already use in your editor instead, through the KAVACH extension on your machine, so they reach whichever provider your editor uses. See `docs/ai-evidence.md` for the full table.

If you also set `KAVACH_AI_RECORD` to a file path, the answers are saved to that file on your machine: a hash of each question, the model name and the answer. The question itself is not saved, but an answer can include text decoded from a command. KAVACH does not delete this file; it stays until you remove it.

## How to delete your data

- Stop the KAVACH service. This clears the in-memory session state.
- Delete the folder `~/.kavach-vscode/` (or the folder you set in `KAVACH_VSCODE_HOME`). This removes the audit log and the stored prompts.
- If you set `KAVACH_AI_RECORD`, delete that file too.
- `~/.kavach/` holds KAVACH's own settings (for example whether it is in shadow mode), not data about your work. Delete it as well if you want nothing left behind.
- To stop KAVACH reading anything, disable it in the workspace or uninstall the extension, and remove the KAVACH hook entries it added to the workspace.

Nothing else needs to be requested from us: the project holds no copy of this data.

## The website

The project website has two pages: the download page and this notice.

- **No accounts, no forms, no cookies, no analytics, no advertising.** The pages ask you for nothing and store nothing in your browser.
- **Downloading the extension** is a plain file download. The site keeps no record of who downloaded it.
- **Third parties.** The site is hosted on Render, which, like any web host, can see your IP address and the pages you request. The pages load fonts from Google Fonts, so your browser also contacts Google when a page opens.

## Changes and contact

This notice describes the code in this repository; if the two ever disagree, the code is what actually runs, and the notice should be corrected. For questions, or to report a mistake here, open an issue on the project's GitHub repository.
