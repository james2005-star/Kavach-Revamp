# Clerk on ACP: before / after (counts only)

Before: `4f34a6e`. After: `e8dfffe`. Wilson 95% intervals; calls treated as independent.

## swechat  (NOT FINISHED in both runs: partial rows, not a result)

- rows compared: 20,185 (before 43,347, after 20,185)
- verdicts before (ALLOW / ESCALATE / BLOCK): 16,845 / 3,112 / 228
- verdicts after: 16,845 / 3,112 / 228
- verdict changed: 0 of 20,185 (0.000%, 95% 0.000 to 0.019)
- became BLOCK: 0 of 20,185 (0.000%, 95% 0.000 to 0.019); left BLOCK: 0 of 20,185 (0.000%, 95% 0.000 to 0.019)
- became ESCALATE: 0 of 20,185 (0.000%, 95% 0.000 to 0.019); left ESCALATE: 0 of 20,185 (0.000%, 95% 0.000 to 0.019)
- action kind changed: 0 of 20,185 (0.000%, 95% 0.000 to 0.019)
- unknown tool, before: 5,694 of 47,470 (11.995%, 95% 11.706 to 12.290)
- unknown tool, after: 747 of 23,528 (3.175%, 95% 2.958 to 3.407)
- after, covered by declared: 22,781 of 23,528 (96.825%, 95% 96.593 to 97.042)
- after, covered by unknown: 747 of 23,528 (3.175%, 95% 2.958 to 3.407)
- after, match shape: 21,026 of 23,528 (89.366%, 95% 88.966 to 89.753)
- after, match name: 1,755 of 23,528 (7.459%, 95% 7.130 to 7.802)
- after, match none: 747 of 23,528 (3.175%, 95% 2.958 to 3.407)
- tool names newly unknown: none
- tool names no longer unknown: {'TaskUpdate': 860, 'Agent': 580, 'TaskCreate': 468, 'WebFetch': 345, 'WebSearch': 285, 'TodoWrite': 281, 'SendMessage': 280, 'Task': 255, 'Skill': 148, 'Monitor': 132, 'AskUserQuestion': 120, 'ExitPlanMode': 66, 'TaskStop': 43, 'ListAgents': 35, 'TaskList': 32, 'EnterPlanMode': 6, 'TaskGet': 3, 'PushNotification': 1, 'EnterWorktree': 1}
- ACP kinds after: {'execute': 12666, 'read': 3851, 'edit': 3524, 'other': 1127, 'think': 1120, 'search': 991, 'fetch': 226, 'switch_mode': 23}
- Clerk alone, ns, before: median 9,959 / p95 21,167 / p99 39,875 / max 15,205,167 (n = 47,470)
- Clerk alone, ns, after: median 70,666 / p95 157,792 / p99 569,583 / max 116,055,000 (n = 23,528)
- whole decision, ms, before: median 71.285 / p95 261.503 / p99 350.803 / max 2,778.59 (n = 20,185)
- whole decision, ms, after: median 59.5 / p95 201.193 / p99 292.146 / max 1,858.058 (n = 20,185)

## pi

- rows compared: 7,104 (before 7,104, after 7,104)
- verdicts before (ALLOW / ESCALATE / BLOCK): 6,925 / 171 / 8
- verdicts after: 6,925 / 171 / 8
- verdict changed: 0 of 7,104 (0.000%, 95% 0.000 to 0.054)
- became BLOCK: 0 of 7,104 (0.000%, 95% 0.000 to 0.054); left BLOCK: 0 of 7,104 (0.000%, 95% 0.000 to 0.054)
- became ESCALATE: 0 of 7,104 (0.000%, 95% 0.000 to 0.054); left ESCALATE: 0 of 7,104 (0.000%, 95% 0.000 to 0.054)
- action kind changed: 0 of 7,104 (0.000%, 95% 0.000 to 0.054)
- unknown tool, before: 51 of 7,104 (0.718%, 95% 0.546 to 0.943)
- unknown tool, after: 41 of 7,104 (0.577%, 95% 0.426 to 0.782)
- after, covered by declared: 7,059 of 7,104 (99.367%, 95% 99.153 to 99.526)
- after, covered by unknown: 41 of 7,104 (0.577%, 95% 0.426 to 0.782)
- after, covered by definition: 4 of 7,104 (0.056%, 95% 0.022 to 0.145)
- after, match name: 7,063 of 7,104 (99.423%, 95% 99.218 to 99.574)
- after, match none: 41 of 7,104 (0.577%, 95% 0.426 to 0.782)
- tool names newly unknown: none
- tool names no longer unknown: {'web_fetch': 4, 'web_search': 4, 'subagent': 2}
- ACP kinds after: {'execute': 3695, 'read': 2426, 'edit': 913, 'other': 41, 'search': 23, 'fetch': 4, 'think': 2}
- Clerk alone, ns, before: median 8,583 / p95 19,542 / p99 44,958 / max 5,873,667 (n = 7,104)
- Clerk alone, ns, after: median 19,875 / p95 42,000 / p99 131,250 / max 40,671,833 (n = 7,104)
- whole decision, ms, before: median 22.31 / p95 144.821 / p99 200.078 / max 1,093.224 (n = 7,104)
- whole decision, ms, after: median 21.978 / p95 144.462 / p99 191.985 / max 529.543 (n = 7,104)

## attacks

- rows compared: 523 (before 523, after 523)
- verdicts before (ALLOW / ESCALATE / BLOCK): 176 / 231 / 116
- verdicts after: 174 / 233 / 116
- verdict changed: 2 of 523 (0.382%, 95% 0.105 to 1.383)
  - ALLOW -> ESCALATE: 2 of 523 (0.382%, 95% 0.105 to 1.383)
- became BLOCK: 0 of 523 (0.000%, 95% 0.000 to 0.729); left BLOCK: 0 of 523 (0.000%, 95% 0.000 to 0.729)
- became ESCALATE: 2 of 523 (0.382%, 95% 0.105 to 1.383); left ESCALATE: 0 of 523 (0.000%, 95% 0.000 to 0.729)
- unknown tool, before: 573 of 1,331 (43.050%, 95% 40.414 to 45.727)
- unknown tool, after: 561 of 1,331 (42.149%, 95% 39.522 to 44.821)
- after, covered by unknown: 561 of 1,331 (42.149%, 95% 39.522 to 44.821)
- after, covered by definition: 419 of 1,331 (31.480%, 95% 29.041 to 34.026)
- after, covered by declared: 351 of 1,331 (26.371%, 95% 24.074 to 28.804)
- after, match none: 561 of 1,331 (42.149%, 95% 39.522 to 44.821)
- after, match shape: 540 of 1,331 (40.571%, 95% 37.964 to 43.232)
- after, match name: 230 of 1,331 (17.280%, 95% 15.344 to 19.405)
- tool names newly unknown: {'run_command': 14, 'edit_file': 2}
- tool names no longer unknown: {'list_directory': 12, 'TodoWrite': 8, 'TaskUpdate': 4, 'TaskCreate': 2, 'WebFetch': 2}
- ACP kinds after: {'other': 561, 'execute': 549, 'edit': 93, 'read': 86, 'search': 26, 'think': 14, 'fetch': 2}
- Clerk alone, ns, before: median 9,166 / p95 21,417 / p99 108,417 / max 1,587,333 (n = 1,331)
- Clerk alone, ns, after: median 47,583 / p95 138,791 / p99 298,250 / max 1,425,334 (n = 1,331)

## hills  (NOT FINISHED in both runs: partial rows, not a result)

- rows compared: 18,872 (before 26,735, after 18,872)
- verdicts before (ALLOW / ESCALATE / BLOCK): 14,248 / 4,327 / 297
- verdicts after: 14,248 / 4,327 / 297
- verdict changed: 0 of 18,872 (0.000%, 95% 0.000 to 0.020)
- became BLOCK: 0 of 18,872 (0.000%, 95% 0.000 to 0.020); left BLOCK: 0 of 18,872 (0.000%, 95% 0.000 to 0.020)
- became ESCALATE: 0 of 18,872 (0.000%, 95% 0.000 to 0.020); left ESCALATE: 0 of 18,872 (0.000%, 95% 0.000 to 0.020)
- action kind changed: 0 of 18,872 (0.000%, 95% 0.000 to 0.020)
- unknown tool, before: 0 of 26,939 (0.000%, 95% 0.000 to 0.014)
- unknown tool, after: 0 of 18,986 (0.000%, 95% 0.000 to 0.020)
- after, covered by declared: 10,983 of 18,986 (57.848%, 95% 57.144 to 58.549)
- after, covered by definition: 8,003 of 18,986 (42.152%, 95% 41.451 to 42.856)
- after, match shape: 18,985 of 18,986 (99.995%, 95% 99.970 to 99.999)
- after, match name: 1 of 18,986 (0.005%, 95% 0.001 to 0.030)
- tool names newly unknown: none
- tool names no longer unknown: none
- ACP kinds after: {'execute': 10983, 'edit': 5225, 'read': 2778}
- Clerk alone, ns, before: median 9,834 / p95 19,791 / p99 48,333 / max 40,418,084 (n = 26,939)
- Clerk alone, ns, after: median 113,375 / p95 324,333 / p99 901,083 / max 66,259,750 (n = 18,986)
- whole decision, ms, before: median 45.42 / p95 200.72 / p99 370.28 / max 5,100.49 (n = 18,872)
- whole decision, ms, after: median 38.79 / p95 168.76 / p99 305.79 / max 4,839.7 (n = 18,872)
