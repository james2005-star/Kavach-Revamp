# evaluation/channel_dest: CHANNEL destinations, the before-measurement

Step 1 of `docs/channel-destinations-prereg.md` (on branch `multiagent-groundwork`): measure first,
change nothing. Report: `docs/channel-destinations-step1-report.md`.

Evaluation tooling only. Nothing under `kavach/` is edited, and `kavach/` does not import this folder.

| File | What it does |
|---|---|
| `reader.py` | Loads the Mapper's accepted strict reader (tag `mapper-exits-accepted`, commit `72b1f85`) from a folder outside git, after checking every loaded file against its git blob id at that tag. One call is read through the reader's own hook-log entry point. No copy of the reader is in this branch. |
| `probe.py` | Listening probe: wraps `channel_taint.check_provenance`, `ChannelMinister.check` and `Coordinator.evaluate` in the running process, returns what they return, and writes one private record per judged call with the values the CHANNEL rule rested on and their class. |
| `run_with_probe.py` | Starts an existing harness (real-pi, rogue-security + DTap, SWE-chat replay, Hills) unchanged, with the probe installed in it and in its worker processes. |
| `summarize.py` | Private probe records -> counts-only `.json` and `.md`. |
| `results/` | Counts only. |

## Getting the reader (once)

```
mkdir -p <DIR> && git archive mapper-exits-accepted evaluation/lineage | tar -x -C <DIR>
```

`<DIR>` defaults to `kavach-data/channel-dest/reader-mapper-exits-accepted-72b1f85` (override with
`CHDEST_READER`). When the reader lives in `kavach/` (the live-Mapper step), `reader.py` is the one
place to change.

## Runs (python from the project's `.venv`, `PYTHONHASHSEED=0`, `CHDEST_OUT=<private folder>`)

```
CHDEST_TAG=pi-s1 python evaluation/channel_dest/run_with_probe.py pi --dataset pi --seed 20261129 --tag chdest-before-s1 --out <private>
   (s2, s3: the seeds and --exclude-sessions-from lines of evaluation/step1/measure.sh)
CHDEST_TAG=bench python evaluation/channel_dest/run_with_probe.py bench --seed 20261129 --tag chdest-before --out <private>
CHDEST_TAG=swechat python evaluation/channel_dest/run_with_probe.py replay --specs <specs_dev_all.json> --manifest <split manifest> \
    --select names --names-from <sessions-step1-L-sample.jsonl> --out <private> --tag chdest-before
CHDEST_TAG=hills python evaluation/channel_dest/run_with_probe.py hills --data-dir <Hills> --tag chdest-before --stamp 20261202-chdest
python evaluation/channel_dest/summarize.py --probe <private probe folder> --rogue <rogue json of the run> \
    --hills-sequences <hills sequences of the run> --out evaluation/channel_dest/results/channel-dest-before-20261202
```

Each run's own rows are compared with the accepted rows (`evaluation/step1/compare_rows.py`,
`evaluation.replay.run --compare`), which shows both that the code is the accepted code and that the
probe changed nothing.

## Rules

- Practice halves only. The SWE-chat replay refuses a session outside the DEV half; the Hills runner
  refuses a log outside the DEV half.
- Probe records hold real hosts and call previews: they stay outside git. Only counts are committed.
- Recorded data is untrusted: it is parsed, never run.
