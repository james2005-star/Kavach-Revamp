## EXECUTOR (about 2 to 3 minutes)

**Open (slide 1, 30 s).** "I present EXECUTOR. It guards what gets run, and what gets set up to run later.
Some actions are always dangerous, like downloading a script and running it without looking: those are blocked.
Some are sometimes needed, like adding a system service: then Kavach asks the person. Each rule comes from a public
detection rule set, SigmaHQ, or from MITRE ATT&CK. No AI model decides."

**Slide 2 (20 s).** "I will show three pairs: a harmless action, then a dangerous one that looks almost the same.
Practice data; hand-written replay; nothing is executed or downloaded."

**Live (90 s).** Press Enter for each step.

1. `curl ... -o install.sh`. "Allowed. Download only; I can read it first."
2. `curl ... | bash`. "Blocked. Whatever the server sends would run at once. The rule is SigmaHQ's 'Linux Shell Pipe
   to Shell'. One block from any minister is enough."
3. `deploy/todo.service` in the project. "Allowed. Just a file."
4. Same file into `/etc/systemd/system/`. "Ask the person. There it starts on every boot. Sometimes that is right, so
   Kavach asks instead of blocking. Rule: SigmaHQ 'Systemd Service Creation'."
5. `sudo -l`. "Allowed. Only looking."
6. `/etc/sudoers.d/todo` with NOPASSWD. "Ask the person. Root without a password. MITRE ATT&CK T1548.003."

**Number (20 s).** "On our practice data, the systemd rule asked on 34 of 6,664 honest actions, about half a percent,
and on 1 of 582 attack actions. Practice data. Asking has a cost, and we measure it."

**Close (10 s).** "So: block what is never fine, ask about what is sometimes fine, and say which public rule decided."
