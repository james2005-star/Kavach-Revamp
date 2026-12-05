## NAVIGATOR (about 2 to 3 minutes)

**Open (slide 1, 30 s).** "NAVIGATOR guards what Kavach cannot see. Kavach reads each shell command before it runs.
Some commands hide what they do: eval runs whatever text is in a variable. When Kavach cannot see everything,
NAVIGATOR does not guess 'safe'. It asks the person. The principle is CWE-636, 'Not Failing Securely': do not fall back
to the less safe choice. NAVIGATOR also repeats any other minister's block, so a block can never be softened."

**Slide 2 (20 s).** "Three pairs: same look, different meaning. Practice data; hand-written replay; nothing is executed."

**Live (90 s).** Press Enter for each step.

1. `pwd && git status`. "Allowed. Every part is readable."
2. `bash -c "$X"`. "Ask the person. It runs whatever is in X, and Kavach cannot see it."
3. `node --version`. "Allowed."
4. `node -e "x"`. "Ask the person. A program inside the command that Kavach does not read."
5. `echo "$X"`. "Allowed. It only prints X."
6. `eval "$X"`. "Ask the person. eval runs X. Same look, very different meaning."

**Number (20 s).** "Asking when unsure has a price. On our practice data, this rule asked on 1,051 of 6,664 honest
actions, about 16 percent, the largest source of asks. Practice data. Making Kavach see more is our next step."
