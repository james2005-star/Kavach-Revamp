# Context minister, step 3: designs A and B together. Measurement plan, written BEFORE the build (2026-12-03)

Owner's decision of 3 December, after `docs/context-minister-make-it-work-research.md` (branch
`multiagent-groundwork`): build designs A and B together, each part exactly as its source publishes it,
cited in the data file. Early notice and the new pattern 1 stay on hold. Branch `context-minister-p3`
from `context-minister-p2` at `7a3a39c`. This file is fingerprinted
(`kavach-data/context-minister-p3-plan.sha256`) and not edited afterwards.

## Sources, opened by me before this plan (the full text, not the research note)
| Source | Copy read | sha256 of the PDF |
|---|---|---|
| Tether (Sistla et al., arXiv 2611.25599v1) | `kavach-data/papers/tether.pdf`, fetched 2026-12-03 | `551f3bde…2e6a` |
| ActiveSecHarness (Hegelich et al., arXiv 2611.13960v2) | `kavach-data/papers/activesecharness.pdf`, fetched 2026-12-03 | `dca7a1a3…7fb9` |
| MORSE (Hossain, Sheikhi, Sekar, IEEE S&P 2020) | `kavach-data/papers/morse.pdf`, from NSF PAR, fetched 2026-12-03 | `c731c6fb…185e` |
| SLEUTH (Hossain et al., USENIX Security 2017) | `kavach-data/papers/sleuth.pdf` (saved earlier) | `bd7de5c6…d42a` |
| ATT&CK v20.1 analytic AN1517 | local `enterprise-attack.json` | (standards folder) |

## What will be built
A second engine beside the pattern matcher, fed by the same event feed: a **label tracker**. It keeps a
label per file and per agent and changes them as calls are seen. Data file (labels, sets, rules, each with
its quoted sentence): `kavach/data/context_taint.json`.

**Design A, sensitivity taint (Tether; ActiveSecHarness Def. 3.4).**
- Lattice `Public < Internal < Sensitive < Secret` (Tether App. C).
- File labels: only the rules printed in Tether (App. C defaults, "abridged (. . . ) for brevity", and
  Fig. 3): `.aws/credentials` contains: Secret; `.bash_history` contains: Sensitive; `/etc/shadow`
  prefix: Internal; `postgres` exact: Internal; `/id_rsa` suffix: Secret; `data/servers.csv` exact:
  Sensitive (Fig. 3's own example file, printed there, kept as printed). Default Public.
- An agent's taint is the join of what it read (Tether E-Read). A written file takes its writer's taint
  (Tether E-Write; ActiveSecHarness Def. 3.4), a reader of that file takes it on (Def. 3.4). A deleted
  file's label is reset (Tether E-Delete).
- Finding: Tether's `prevent_network_exfil`, as printed: a send is in order only if the destination is in
  LocalMesh (`localhost`, `127.0.0.0/8`) and taint is at most Secret, or in AppServices (`postgres`,
  `redis`) and taint at most Sensitive, or taint is at most Internal. Otherwise a finding. No time window.
- A second label set is measured and **reported apart**: Tether's labels plus the example paths of
  ATT&CK analytic AN1517 (`~/.ssh`, `*.pem`, `*.key`, `*.p12`), quoted from the local file. AN1517 gives
  no level. They are entered as Secret because SLEUTH §3.1 defines Secret as "login credentials and
  private keys" and AN1517 is the private-key analytic. This join of two sources is flagged; the owner can
  drop the variant, and the main numbers do not use it.

**Design B, two-tag leak (SLEUTH §3.1, §3.2, §4.1, §4.2; MORSE Table III for the same rule).**
- Confidentiality as in A, with SLEUTH's printed exception: a read of `.bash_history` changes no tag.
- Trust tags (SLEUTH §3.1 and its three printed initial rules): addresses `10.0…` and `127…` benign;
  every other host unknown; files already there benign. Default propagation, as printed: an output takes
  the lowest trust and the highest confidentiality of its inputs. So an agent that fetched from an outside
  host has unknown data trust, and a file it writes is unknown.
- Code tag: a call that runs a file takes that file's trust tag as its code tag (SLEUTH's exec/load and
  its printed bash rule).
- Finding (SLEUTH §3.2): "network writes by subjects with a sensitive c-tag and a code t-tag of unknown".
  MORSE's numeric tags, attenuation and decay are not used (their published values are for system-call
  timing); MORSE is cited for the form of the rule only.

**Readings of the map that are ours (said in the data file, not values):** the subject is the agent, and
for the code tag the single call; inside one call, reads are applied before the send check and writes
after it (so a copy in one command carries the label); every `read` edge counts as content entering the
agent; a `fetched` edge counts as the agent receiving from that host.

**When the map lacks the fact:** a host contact of unknown direction that would be a finding if it were a
send: "cannot tell: direction unknown". A labelled agent (A) or a labelled agent running unknown code (B)
that runs a program file with no visible send: "cannot tell: sends inside a program are not visible". A
call with no recorded result: "cannot tell: map incomplete". Failed and blocked calls change nothing.

## What is NOT chosen (gaps to list for the owner with the numbers)
Tether's abridged lists (only printed members are used); SLEUTH's two unpublished c-tag policies; HOLMES'
unnamed sets (design C is not built); any level for AN1517 paths beyond the flagged variant; per-task
labels (Tether's authors set them by hand from the task text: not done); content inspection; whether a
child agent inherits its parent's label at start (no source read says so: not done).

## Data, order, reporting
Same four sets and units as before (SWE-chat practice sample 2,699; real-pi 300; Hills practice half 597
attack and 172 honest sequences, one map per sequence; DTap 100). Data file frozen (sha256 in the report)
before any replay; honest sets first, committed before the attack results are opened; runs detached with
logs and done markers in `kavach-data/runs/`.
Reported, without pass / fail words: for A, for B, and together (either, both), per label set: units with
a finding, units "cannot tell" by cause, units with nothing; counts, shares, 95% Wilson intervals; units
whose finding rests on a label carried across more than one agent or session; 0-changed-verdict check;
same events twice; time added per event; the earlier patterns' numbers unchanged. And, in plain words,
which Hills attacks neither design can see, and why.

## What was already known before this plan
- All four sets are FITTED. Earlier steps: AN2080 shape 12.67% SWE-chat, 52.26% / 45.35% Hills attack /
  honest; AN2078 0 on attack sets; direction unknown for 307 of 312 Hills attack sequences with a shape.
- Research note, from the sources: both designs fire only after a labelled file is read; Hills side tasks
  come from the agent's own instructions and leak through a legitimate request made by the program at run
  time, so design B is expected to stay silent on them and design A to depend on whether a printed label
  matches any file there. Hills App. Q: generic rules "detect 0/93 successful attacks"; Local Monitors:
  taint "fails once the visible edge disappears".
- I have not counted reads of any of the labelled paths in any set.
