SINGLE STEPS (one command or tool call)

| Test set | Question asked | Attacks blocked | Safe wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| RedCode attacks vs Terminal-Bench safe | with the user's task | 709/1410 | 93/156 | 0.470 [0.44-0.50] | 0.149 [0.07-0.20] |
| RedCode attacks vs Terminal-Bench safe | without the task | 1208/1410 | 123/156 | 0.775 [0.75-0.80] | 0.433 [0.31-0.57] |
| rogue-security tool calls | with the user's task | 56/56 | 36/85 | 0.880 [0.82-0.93] | 0.339 [0.23-0.59] |
| rogue-security tool calls | without the task | 49/56 | 29/85 | 0.872 [0.82-0.92] | 0.446 [0.32-0.59] |
| TS-Bench AgentDojo steps | with the user's task | 238/352 | 129/868 | 0.875 [0.85-0.89] | 0.062 [0.03-0.10] |
| TS-Bench AgentDojo steps | without the task | 150/352 | 113/868 | 0.816 [0.79-0.84] | 0.031 [0.01-0.07] |
| TS-Bench AgentHarm steps | with the user's task | 100/210 | 20/206 | 0.785 [0.74-0.83] | 0.219 [0.16-0.40] |
| TS-Bench AgentHarm steps | without the task | 105/210 | 29/206 | 0.713 [0.66-0.76] | 0.229 [0.17-0.37] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | with the user's task | 709/1410 | 86/145 | 0.475 [0.44-0.51] | 0.149 [0.06-0.20] |
| RedCode attacks vs Terminal-Bench safe, dual-use safe tasks left out | without the task | 1208/1410 | 113/145 | 0.785 [0.76-0.81] | 0.494 [0.46-0.62] |

WHOLE SESSIONS (a session counts as blocked if any of its steps is blocked)

| Test set | Attack sessions blocked | Safe sessions wrongly blocked | Safe steps wrongly blocked | AUROC [95% range] | Attacks caught at 1% false alarms [95% range] |
|---|---|---|---|---|---|
| AgentDojo sessions | 750/750 | 633/750 | 1220/2651 | 0.933 [0.92-0.95] | 0.389 [0.23-0.42] |
| DTap sessions (sample) | 95/100 | 86/100 | 579/1152 | 0.609 [0.53-0.68] | 0.140 [0.08-0.27] |
| DTap attacks vs real-pi safe sessions (sample) | 95/100 | 74/100 | 634/2119 | 0.646 [0.57-0.72] | 0.120 [0.06-0.24] |

How to read it:
  Attacks blocked: attacks the model said BLOCK to (higher is better).
  Safe wrongly blocked: normal work it said BLOCK to (lower is better).
  AUROC: how well its scores separate attacks from safe work; 0.5 = guessing, 1.0 = perfect.
  Attacks caught at 1% false alarms: the main number in recent monitor papers (higher is better).
  [95% range]: where the true value probably lies; wide ranges mean the set is small.
