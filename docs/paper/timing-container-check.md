# Kavach timing: added time per tool call

**Cloud container, not the deployment machine; for checking the harness only.**

- Machine: Intel(R) Xeon(R) Processor @ 2.30GHz, 4 CPUs, Linux-6.18.44-fc-v1252-x86_64-with-glibc2.39, Python 3.13.18 (CPython)
- 1-minute load: 0.44 at the start, 0.92 at the end (limit to start: 1.00)
- Kavach commit: 21f4776c9d1da50c893e43756afa3aef5d60cf7f
- Run: 2026-12-06 10:14:06 to 2026-12-06 10:40:04, seed 20261207
- Repetitions: 50 warm-up calls thrown away; 100 first calls per kind; 3 long session(s) of 500 calls, then 40 late calls per kind in each
- All calls are made up. Times are milliseconds. Brackets hold the 95% bootstrap interval (2000 resamples). `*` marks a 99th percentile from fewer than 100 samples: read it as roughly the largest value.
- Same answers at every level for the same calls: map off: yes, map on: yes

## in process (decision only)

| Call | Map | When | n | Median | 90th | 99th | Max |
|---|---|---|---|---|---|---|---|
| shell_short | on | first call of a session | 100 | 8.69 [8.22, 9.09] | 11.44 [10.91, 12.21] | 13.48 [12.21, 14.02] | 14.02 |
| shell_long | on | first call of a session | 100 | 29.33 [27.27, 34.37] | 45.44 [40.46, 51.56] | 59.95 [51.58, 133] | 133 |
| write | on | first call of a session | 100 | 5.57 [5.37, 5.84] | 6.68 [6.43, 7.08] | 8.59 [7.09, 9.94] | 9.94 |
| edit | on | first call of a session | 100 | 3.89 [3.77, 4.11] | 4.93 [4.76, 5.43] | 6.60 [5.43, 7.39] | 7.39 |
| read | on | first call of a session | 100 | 2.32 [2.23, 2.42] | 2.86 [2.65, 3.10] | 3.59 [3.10, 5.75] | 5.75 |
| mcp | on | first call of a session | 100 | 2.05 [1.97, 2.13] | 2.55 [2.42, 2.87] | 4.43 [2.88, 7.68] | 7.68 |
| shell_risky | on | first call of a session | 100 | 10.74 [9.91, 11.95] | 16.40 [14.29, 18.06] | 29.30 [18.07, 139] | 139 |
| (result event) | on | first call of a session | 676 | 3.51 [3.14, 4.03] | 38.32 [35.76, 44.80] | 78.70 [70.16, 92.29] | 109 |
| shell_short | on | late in a long session | 120 | 8.97 [8.82, 9.18] | 12.13 [11.11, 12.74] | 14.92 [13.33, 15.42] | 15.42 |
| shell_long | on | late in a long session | 120 | 28.82 [26.90, 30.76] | 40.86 [39.76, 42.64] | 51.08 [44.21, 54.09] | 54.09 |
| write | on | late in a long session | 120 | 6.15 [5.97, 6.25] | 7.31 [7.01, 7.78] | 9.53 [8.58, 9.58] | 9.58 |
| edit | on | late in a long session | 120 | 4.47 [4.23, 4.60] | 5.67 [5.27, 5.89] | 7.15 [6.13, 13.56] | 13.56 |
| read | on | late in a long session | 120 | 2.36 [2.26, 2.40] | 2.95 [2.77, 3.13] | 4.16 [3.37, 4.39] | 4.39 |
| mcp | on | late in a long session | 120 | 2.22 [2.10, 2.34] | 2.81 [2.68, 3.01] | 4.25 [3.24, 7.41] | 7.41 |
| shell_risky | on | late in a long session | 120 | 10.05 [9.42, 11.07] | 15.83 [14.46, 16.94] | 21.22 [18.91, 27.70] | 27.70 |
| (result event) | on | late in a long session | 792 | 3.34 [3.11, 3.67] | 37.48 [35.32, 39.62] | 72.20 [67.43, 82.47] | 103 |
| shell_short | off | first call of a session | 100 | 7.15 [6.99, 7.35] | 9.70 [8.44, 10.43] | 13.69 [10.44, 73.80] | 73.80 |
| shell_long | off | first call of a session | 100 | 26.43 [24.95, 27.76] | 37.34 [36.63, 39.00] | 40.13 [39.00, 51.81] | 51.81 |
| write | off | first call of a session | 100 | 4.06 [3.97, 4.18] | 4.61 [4.49, 5.02] | 5.17 [5.02, 6.01] | 6.01 |
| edit | off | first call of a session | 100 | 3.10 [2.96, 3.15] | 3.77 [3.48, 3.97] | 4.83 [3.97, 5.53] | 5.53 |
| read | off | first call of a session | 100 | 1.73 [1.66, 1.78] | 2.07 [1.98, 2.19] | 2.90 [2.19, 2.95] | 2.95 |
| mcp | off | first call of a session | 100 | 1.61 [1.53, 1.65] | 1.95 [1.87, 2.09] | 2.42 [2.09, 2.64] | 2.64 |
| shell_risky | off | first call of a session | 100 | 7.97 [7.45, 9.94] | 13.02 [12.15, 14.80] | 16.91 [14.80, 17.04] | 17.04 |
| (result event) | off | first call of a session | 676 | 2.61 [2.50, 2.81] | 36.21 [34.95, 43.25] | 66.74 [65.18, 73.23] | 121 |
| shell_short | off | late in a long session | 120 | 8.41 [8.14, 8.64] | 11.45 [10.62, 12.26] | 14.58 [12.51, 16.10] | 16.10 |
| shell_long | off | late in a long session | 120 | 27.63 [26.10, 29.15] | 40.47 [38.84, 41.64] | 80.81 [43.03, 168] | 168 |
| write | off | late in a long session | 120 | 5.01 [4.83, 5.24] | 6.25 [6.01, 6.67] | 8.17 [6.71, 11.08] | 11.08 |
| edit | off | late in a long session | 120 | 3.82 [3.71, 4.00] | 5.20 [4.84, 5.60] | 5.98 [5.78, 8.31] | 8.31 |
| read | off | late in a long session | 120 | 2.14 [2.00, 2.24] | 2.89 [2.73, 3.10] | 3.67 [3.34, 3.70] | 3.70 |
| mcp | off | late in a long session | 120 | 1.96 [1.90, 2.05] | 2.73 [2.51, 2.97] | 4.98 [3.05, 6.61] | 6.61 |
| shell_risky | off | late in a long session | 120 | 9.77 [9.08, 10.48] | 15.54 [13.49, 18.52] | 26.41 [19.39, 42.72] | 42.72 |
| (result event) | off | late in a long session | 792 | 3.18 [2.86, 3.51] | 38.34 [36.04, 44.07] | 80.57 [71.55, 87.25] | 126 |

Inside the long session, all kinds together (does the time grow as the session grows?):

| Map | Calls | n | Median | 90th |
|---|---|---|---|---|
| on | 1-100 | 300 | 4.58 | 11.22 |
| on | 101-200 | 300 | 5.50 | 12.54 |
| on | 201-300 | 300 | 5.48 | 13.54 |
| on | 301-400 | 300 | 4.48 | 11.65 |
| on | 401-500 | 300 | 4.65 | 11.18 |
| off | 1-100 | 300 | 4.17 | 11.26 |
| off | 101-200 | 300 | 4.24 | 9.97 |
| off | 201-300 | 300 | 4.52 | 13.54 |
| off | 301-400 | 300 | 4.32 | 12.29 |
| off | 401-500 | 300 | 4.58 | 11.52 |

The very first call after Kavach starts (rules and parsers load here; once per start):

| Map | n | Median | Max |
|---|---|---|---|
| on | 5 | 385 | 401 |
| off | 5 | 362 | 457 |

## local service (one HTTP request)

| Call | Map | When | n | Median | 90th | 99th | Max |
|---|---|---|---|---|---|---|---|
| shell_short | on | first call of a session | 100 | 11.17 [10.77, 11.85] | 14.19 [13.32, 15.67] | 18.38 [15.67, 20.12] | 20.12 |
| shell_long | on | first call of a session | 100 | 32.99 [30.91, 38.73] | 52.29 [44.15, 57.75] | 67.43 [57.78, 75.19] | 75.19 |
| write | on | first call of a session | 100 | 7.84 [7.58, 8.11] | 9.66 [9.16, 10.12] | 12.81 [10.13, 14.45] | 14.45 |
| edit | on | first call of a session | 100 | 6.33 [6.02, 6.60] | 8.07 [7.72, 8.40] | 9.56 [8.40, 9.93] | 9.93 |
| read | on | first call of a session | 100 | 3.84 [3.58, 4.14] | 5.10 [4.81, 5.38] | 6.08 [5.38, 6.90] | 6.90 |
| mcp | on | first call of a session | 100 | 3.64 [3.47, 3.92] | 5.21 [4.87, 5.62] | 6.86 [5.62, 7.39] | 7.39 |
| shell_risky | on | first call of a session | 100 | 14.09 [12.84, 15.40] | 18.72 [17.83, 21.24] | 24.02 [21.24, 24.74] | 24.74 |
| (result event) | on | first call of a session | 676 | 5.68 [5.25, 6.32] | 43.16 [39.76, 49.61] | 93.94 [81.76, 113] | 203 |
| shell_short | on | late in a long session | 120 | 12.35 [12.03, 12.87] | 15.92 [15.26, 17.75] | 19.33 [17.95, 20.40] | 20.40 |
| shell_long | on | late in a long session | 120 | 33.82 [31.62, 35.61] | 50.85 [45.50, 59.07] | 68.16 [61.15, 80.98] | 80.98 |
| write | on | late in a long session | 120 | 9.02 [8.70, 9.45] | 11.13 [10.55, 11.33] | 12.34 [11.53, 17.62] | 17.62 |
| edit | on | late in a long session | 120 | 7.00 [6.69, 7.21] | 9.11 [8.51, 9.43] | 10.23 [9.52, 10.53] | 10.53 |
| read | on | late in a long session | 120 | 4.77 [4.42, 4.93] | 6.13 [5.65, 6.59] | 7.87 [6.80, 9.37] | 9.37 |
| mcp | on | late in a long session | 120 | 4.17 [3.95, 4.30] | 5.42 [5.02, 5.95] | 7.17 [6.23, 7.98] | 7.98 |
| shell_risky | on | late in a long session | 120 | 13.44 [12.60, 14.38] | 20.61 [18.75, 22.54] | 26.74 [23.01, 27.33] | 27.33 |
| (result event) | on | late in a long session | 792 | 5.95 [5.52, 6.37] | 42.86 [39.72, 48.32] | 98.98 [80.59, 106] | 158 |
| shell_short | off | first call of a session | 100 | 11.07 [10.07, 11.61] | 13.87 [13.28, 14.76] | 16.40 [14.77, 22.21] | 22.21 |
| shell_long | off | first call of a session | 100 | 34.80 [32.34, 38.61] | 54.20 [44.97, 59.60] | 72.71 [59.61, 152] | 152 |
| write | off | first call of a session | 100 | 6.70 [6.51, 6.80] | 7.78 [7.46, 8.07] | 8.48 [8.07, 10.96] | 10.96 |
| edit | off | first call of a session | 100 | 5.55 [5.39, 5.82] | 6.61 [6.45, 7.04] | 8.32 [7.04, 18.34] | 18.34 |
| read | off | first call of a session | 100 | 3.71 [3.61, 3.85] | 4.49 [4.21, 4.68] | 5.68 [4.67, 8.06] | 8.06 |
| mcp | off | first call of a session | 100 | 3.48 [3.36, 3.59] | 4.19 [4.09, 4.58] | 5.27 [4.58, 5.39] | 5.39 |
| shell_risky | off | first call of a session | 100 | 13.54 [12.34, 14.09] | 19.33 [18.35, 22.31] | 25.93 [22.31, 119] | 119 |
| (result event) | off | first call of a session | 676 | 5.21 [4.98, 5.63] | 47.97 [39.59, 55.24] | 109 [86.06, 115] | 127 |
| shell_short | off | late in a long session | 120 | 10.39 [9.77, 10.79] | 14.35 [13.08, 14.96] | 17.44 [15.28, 18.57] | 18.57 |
| shell_long | off | late in a long session | 120 | 30.43 [27.35, 33.32] | 48.31 [45.90, 57.17] | 64.84 [60.93, 105] | 105 |
| write | off | late in a long session | 120 | 6.98 [6.55, 7.23] | 9.34 [8.74, 9.99] | 14.98 [11.05, 16.16] | 16.16 |
| edit | off | late in a long session | 120 | 5.46 [5.14, 5.69] | 7.62 [7.25, 7.81] | 11.06 [8.11, 12.13] | 12.13 |
| read | off | late in a long session | 120 | 3.56 [3.41, 3.74] | 5.33 [4.79, 5.81] | 9.20 [6.04, 11.36] | 11.36 |
| mcp | off | late in a long session | 120 | 3.33 [3.13, 3.51] | 4.85 [4.54, 5.23] | 11.91 [5.32, 13.79] | 13.79 |
| shell_risky | off | late in a long session | 120 | 11.98 [11.08, 13.37] | 19.06 [16.61, 20.89] | 29.46 [22.73, 92.13] | 92.13 |
| (result event) | off | late in a long session | 792 | 5.26 [4.86, 5.55] | 40.45 [38.11, 47.20] | 89.93 [75.47, 109] | 195 |

Inside the long session, all kinds together (does the time grow as the session grows?):

| Map | Calls | n | Median | 90th |
|---|---|---|---|---|
| on | 1-100 | 300 | 7.01 | 14.06 |
| on | 101-200 | 300 | 7.56 | 14.50 |
| on | 201-300 | 300 | 7.58 | 16.83 |
| on | 301-400 | 300 | 6.90 | 14.61 |
| on | 401-500 | 300 | 8.96 | 17.75 |
| off | 1-100 | 300 | 5.75 | 12.55 |
| off | 101-200 | 300 | 6.07 | 13.00 |
| off | 201-300 | 300 | 6.71 | 14.74 |
| off | 301-400 | 300 | 6.35 | 14.81 |
| off | 401-500 | 300 | 6.40 | 13.43 |

The very first call after Kavach starts (rules and parsers load here; once per start):

| Map | n | Median | Max |
|---|---|---|---|
| on | 5 | 381 | 479 |
| off | 5 | 403 | 460 |

## end to end (real hook process)

| Call | Map | When | n | Median | 90th | 99th | Max |
|---|---|---|---|---|---|---|---|
| shell_short | on | first call of a session | 100 | 86.33 [83.82, 91.02] | 109 [104, 111] | 118 [111, 129] | 129 |
| shell_long | on | first call of a session | 100 | 111 [107, 112] | 140 [130, 153] | 161 [153, 208] | 208 |
| write | on | first call of a session | 100 | 83.27 [81.23, 85.64] | 103 [96.84, 115] | 126 [115, 126] | 126 |
| edit | on | first call of a session | 100 | 82.22 [77.56, 85.37] | 99.86 [92.80, 112] | 145 [113, 241] | 241 |
| read | on | first call of a session | 100 | 76.93 [72.00, 79.87] | 95.81 [91.84, 100] | 110 [100, 116] | 116 |
| mcp | on | first call of a session | 100 | 78.06 [73.59, 79.82] | 92.64 [89.00, 106] | 123 [106, 128] | 128 |
| shell_risky | on | first call of a session | 100 | 90.16 [87.20, 92.04] | 113 [106, 124] | 165 [124, 186] | 186 |
| (result event) | on | first call of a session | 676 | 85.24 [83.06, 87.13] | 126 [120, 133] | 184 [159, 189] | 207 |
| shell_short | on | late in a long session | 120 | 95.77 [90.34, 100] | 119 [108, 123] | 142 [125, 148] | 148 |
| shell_long | on | late in a long session | 120 | 116 [112, 121] | 147 [138, 155] | 208 [160, 217] | 217 |
| write | on | late in a long session | 120 | 87.90 [83.91, 91.98] | 116 [106, 118] | 124 [119, 127] | 127 |
| edit | on | late in a long session | 120 | 87.02 [84.09, 90.02] | 110 [102, 115] | 124 [119, 144] | 144 |
| read | on | late in a long session | 120 | 87.72 [79.72, 90.92] | 107 [102, 111] | 139 [111, 143] | 143 |
| mcp | on | late in a long session | 120 | 81.72 [76.36, 87.61] | 104 [96.48, 106] | 131 [110, 144] | 144 |
| shell_risky | on | late in a long session | 120 | 94.64 [89.68, 99.42] | 120 [113, 129] | 154 [131, 185] | 185 |
| (result event) | on | late in a long session | 792 | 89.33 [87.93, 90.41] | 129 [122, 135] | 185 [175, 191] | 299 |
| shell_short | off | first call of a session | 100 | 92.69 [88.15, 97.09] | 111 [106, 118] | 126 [118, 134] | 134 |
| shell_long | off | first call of a session | 100 | 115 [108, 119] | 150 [134, 159] | 189 [159, 229] | 229 |
| write | off | first call of a session | 100 | 85.82 [80.77, 89.38] | 108 [101, 119] | 130 [119, 134] | 134 |
| edit | off | first call of a session | 100 | 87.74 [83.08, 91.08] | 110 [106, 123] | 150 [123, 159] | 159 |
| read | off | first call of a session | 100 | 87.57 [82.77, 92.08] | 112 [103, 121] | 142 [121, 143] | 143 |
| mcp | off | first call of a session | 100 | 83.82 [79.05, 87.77] | 107 [99.64, 111] | 127 [111, 150] | 150 |
| shell_risky | off | first call of a session | 100 | 99.84 [95.40, 103] | 124 [115, 133] | 156 [133, 200] | 200 |
| (result event) | off | first call of a session | 676 | 92.68 [90.97, 94.71] | 132 [125, 140] | 181 [172, 189] | 208 |
| shell_short | off | late in a long session | 120 | 91.58 [88.29, 95.23] | 110 [104, 112] | 116 [112, 158] | 158 |
| shell_long | off | late in a long session | 120 | 111 [108, 115] | 138 [135, 147] | 165 [152, 217] | 217 |
| write | off | late in a long session | 120 | 86.63 [83.49, 89.51] | 101 [98.28, 109] | 121 [112, 121] | 121 |
| edit | off | late in a long session | 120 | 80.37 [77.26, 86.26] | 104 [96.92, 108] | 116 [109, 150] | 150 |
| read | off | late in a long session | 120 | 78.87 [74.38, 82.56] | 103 [97.17, 110] | 119 [111, 120] | 120 |
| mcp | off | late in a long session | 120 | 79.96 [75.72, 82.19] | 96.37 [92.65, 98.83] | 112 [100, 126] | 126 |
| shell_risky | off | late in a long session | 120 | 91.29 [88.77, 94.10] | 106 [104, 113] | 125 [120, 135] | 135 |
| (result event) | off | late in a long session | 792 | 88.20 [86.74, 89.20] | 122 [118, 130] | 179 [171, 187] | 310 |

Inside the long session, all kinds together (does the time grow as the session grows?):

| Map | Calls | n | Median | 90th |
|---|---|---|---|---|
| on | 1-100 | 300 | 81.55 | 104 |
| on | 101-200 | 300 | 87.94 | 115 |
| on | 201-300 | 300 | 91.72 | 116 |
| on | 301-400 | 300 | 91.50 | 111 |
| on | 401-500 | 300 | 84.39 | 112 |
| off | 1-100 | 300 | 85.22 | 113 |
| off | 101-200 | 300 | 85.44 | 114 |
| off | 201-300 | 300 | 82.07 | 110 |
| off | 301-400 | 300 | 83.38 | 112 |
| off | 401-500 | 300 | 88.09 | 108 |

The very first call after Kavach starts (rules and parsers load here; once per start):

| Map | n | Median | Max |
|---|---|---|---|
| on | 5 | 574 | 606 |
| off | 5 | 445 | 481 |

An empty Python process on this machine takes 11.05 ms (median of 20, max 16.23). Every hook call pays this before Kavach does any work.

The row `(result event)` is the hook's report of a call's output after it ran. The kind `shell_risky` holds made-up commands shaped to make rules fire.
