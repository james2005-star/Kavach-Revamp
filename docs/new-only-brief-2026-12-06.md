# New-only Kavach: common brief for every helper (6 Dec 2026, night)

Kavach is a rules-only security system for AI coding agents: ministers VAULT, EXECUTOR, CHANNEL, NAVIGATOR each return ALLOW / BLOCK / ESCALATE (ask) for a tool call; a coordinator and decision table combine them; a Mapper reads each call into events, a live session map remembers the session, a logbook (fact sheet and ledger, kavach/facts.py) lets ministers share facts. No AI model is in any verdict. It is for an IEEE COMPSAC 2027 paper whose promise is: every rule is traced to a public source, takes its source's meaning and severity, and is never fitted to our own data.

## The owner's instructions (their words, 6 Dec)
- "never cosider any code or logic before nov30/dec1 its all wrong take that very seriously"
- "so stop tryna fix old kavach coz irs a lost cause" / "focus on what we made frm dec 1 onwards"
- "i had clearly said entire agent defenities and rules need to be redone frm scratch on dec 1st coz nothing was trustable"
- "chk every minsiter rn is mapped to a rule and works how it shud / placeholders haave logic to work properly. / map module works mapping module works / ministers log works then only it whud be ok"
- "Run helpers to do this fast"

## What that means for your work
1. THE CUT-OFF IS 1 DEC 2026. Check the date of anything before you rely on it: `git blame --date=short -w <file>` and the registry's `introduced` / `history` fields (kavach/data/rule_registry.json). Logic from before 1 Dec is NOT repaired, NOT reused, NOT cited as correct. It is switched off or bypassed. Do not copy an old pattern into new code.
2. NEW logic is defined by a public source (a standard, a manual, the rule's cited ATT&CK / ATLAS / Sigma / CWE / gitleaks item) and built on the readers written since 1 Dec (the tree-sitter shell reader in kavach/lineage/shellparse.py and its sourced tables, the Mapper, the Python reader's new parts, the gitleaks engine port, standard-library parsers such as `ipaddress` and `urllib.parse`). No hand-written pattern where a parser exists. No list or threshold of our own. If no source exists, write "no source" and stop on that item; never invent.
3. "CHANGED 0 VERDICTS" IS NOT A SUCCESS CHECK. On 1 Dec the old rules were kept and re-labelled because the baseline did not move; that was the mistake. Success is: the behaviour matches what the source describes, shown by a positive test and a benign twin taken from the source's own wording or examples.
4. SCOPE IS LOCKED. No new rule families, features, data sets or research directions. If a job the old logic did is left uncovered, say "uncovered" plainly; do not fill it.
5. PLAN FIRST. Before any code: a short plan file in docs/ on your branch with its sha256 committed (what you will change, the source for each change, the tests, what could go wrong, your stop rules). Then build. Then test.
6. Earlier owner decisions that still bind: the map only adds, never replaces a minister's own reading; "the person gave it" means the root agent's FIRST typed message only (sub-agent prompts and tool outputs never count); a host the person named is asked, never silently allowed; example or documentation keys get an ask, not a block; BLOCK and ESCALATE are always reported apart; VAULT is never softened.

## Evidence you should read first (all local, all from today)
- The four rule audits: ~/Desktop/Kavach/worktrees/rule-audit-{channel-navigator,executor-a,executor-b,vault}/docs/rule-audit-*.md
- Research: ~/Desktop/Kavach/worktrees/placeholder-research/docs/placeholder-destination-research.md ; ~/Desktop/Kavach/worktrees/write-after-secret-research/docs/write-after-secret-research.md
- Paper audits: ~/Desktop/Kavach/worktrees/paper/docs/paper/NUMBER-AUDIT.md and CITATION-AUDIT.md
- The dated record of decisions and diagnostics: <main checkout>/docs/multiagent-work-log.md (entries of 6 Dec)
- If it exists when you start: ~/Desktop/Kavach/worktrees/fix-batch-plan/docs/fix-batch-plan.md (the inventory of new and old pieces; another helper is writing it; use it if present, do not wait for it)

## Rules for everyone
- Code base: kavach-joined (worktree ~/Desktop/Kavach/worktrees/joined; do NOT commit there). Make your own branch and worktree under ~/Desktop/Kavach/worktrees/ as your brief names (never create folders directly on the Desktop).
- STAY IN YOUR FILES. Your brief lists the files you own. Do not edit files another helper owns; if you need a change there, write it down in your hand-back.
- Python: <main checkout>/.venv/bin/python. Run tests with pytest -p no:cacheprovider. Probes use made-up strings only.
- Data: PRACTICE halves only. Never open any file or folder named sealed or locked. Never modify evaluation/live/results/*20261129-* or evaluation/external/results/sealed_*.json. Counts only; no data-set content, no real session content, no home-directory paths and no token-shaped strings in the repo (build any secret-shaped test fixture at run time from parts).
- Long runs: detached, with log, .pid and .done in ~/Desktop/kavach-data/runs/, at most 2 workers, start only when the 1-minute load is below 150. Do not start a replay unless your brief says so.
- Never touch `main` or the tag `esa-2026-12-09`. Do not push. Do not merge into kavach-joined.
- Commits: a Signed-off-by line, and the message ends with: Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
- Report honestly: failures with their output; "not done" where not done; nothing invented; plain, simple language.
- Hand back ONCE at the end (or at a stop rule), briefly. No progress reports.

## UPDATE (6 Dec, later): the owner says the rules are written FRESH from the picked sources
Owner, in their words: "ya those datasets we had picked to write rules u need to write them fresh".
This changes point 4 above: an old rule is still never repaired or reused, but its JOB is not simply left uncovered. Where one of the PICKED SOURCES describes that behaviour, the rule is written fresh from the source.
The picked sources (chosen 1 Dec; on disk under ~/Desktop/kavach-data/standards/, see PROVENANCE.txt there and <main checkout>/docs/minister-sources-research.md):
- MITRE ATT&CK Enterprise v20.1 (enterprise-attack.json): the id spine; every cited id must exist in this file.
- MITRE ATLAS (ATLAS.yaml).
- MITRE CWE (cwec_latest.xml.zip).
- gitleaks default config (gitleaks.toml, 222 rules, MIT).
- SigmaHQ rules, Linux and macOS (sigma/ shallow clone at ddf1d4f8; 280 files; Detection Rule License 1.1: cite rule ids, keep attribution).
- Vendor advisories (GHSA / OSV) and the dated agent-config and package-manager documentation copies; OpenSSF malicious-packages (exact-name lookup).
- Atomic Red Team: for POSITIVE TEST CASES only, never for writing rules.
- Not to adopt (decided 1 Dec): SOC rule sets wholesale without checking they fit a developer machine; prompt-injection phrase lists; GPL rule text (GTFOBins / LOLBAS: cite names only); Elastic rule text (cite ids only).
How "fresh" is done:
- PREFER RUNNING THE SOURCE'S OWN RULE over re-typing it. gitleaks rules run through the faithful gitleaks engine port (new, in kavach/ministers/gitleaks.py). Sigma rules are evaluated as written (their own YAML detection logic, modifiers and filters) by a Sigma evaluator on the events the new readers yield: a small evaluator with the documented modifiers and its tests already exists from 5 Dec in the `baselines` branch (worktree ~/Desktop/Kavach/worktrees/baselines, evaluation/baselines/, tests/test_baselines_sigma.py); reuse it. For process_creation rules, `Image` and `CommandLine` come from the PARSED command the shell reader yields (each command that actually runs), so wrapped commands are seen and quoted text is not; for file_event rules, `TargetFilename` is the path the reader says the call writes.
- A rule's verdict is its source's own level, by one stated mapping that the owner approves (propose it in your plan with what each source says about its levels; do not pick thresholds of your own).
- Which minister owns a rule follows the source's own classification (the ATT&CK tactic of the technique the source rule is tagged with), by one stated mapping proposed in your plan; do not assign by taste.
- Hand-written logic is allowed only where the source is prose with no machine rule (an ATT&CK analytic, an RFC, a manual), and then it quotes the source sentence it implements and runs on the new readers.
- If no picked source describes a behaviour, say "no source" and leave it out. Still no rule from our own data, and no rule fitted to a benchmark.
