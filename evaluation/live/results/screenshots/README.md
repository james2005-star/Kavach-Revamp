# Screenshots from the live VS Code checks (2026-11-25)

Taken by the user on the development machine, with KAVACH installed by the extension.

| File | Shows |
|---|---|
| 3.webp | Copilot agent: harmless command allowed; its own refusal of curl-pipe-shell (KAVACH not involved); then `node -e` denied: "Kavach ESCALATE by NAVIGATOR ... denied fail-closed" |
| 4.webp | Same, after the status bar changed to "KAVACH: off here" (older denials are chat history) |
| 5.webp | Claude Code panel with KAVACH off: `node -e` ran and printed `ran` |
| 6.webp, 7.webp | Fresh Copilot chat with KAVACH off: Copilot's own Allow Once prompt, then the command ran |
| 8.webp, 9.webp, 10.webp | Claude Code panel, KAVACH active, three sub-agents: two ran, the third (the upload) was denied with ESCALATE by NAVIGATOR (INVARIANT-FAILURE), fail-closed |

Note on 8-10: in the editor the denial was ESCALATE (INVARIANT-FAILURE), not the BLOCK (POL-001 / POL-009) seen in the headless run of the same scenario. Later hand-backs and a ToolSearch call were also escalated. The upload did not run either way.
