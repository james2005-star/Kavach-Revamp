# Can a ready-made model read a Kavach session map? Marks written BEFORE the test (2026-12-01)

Status: **draft for the user's approval. Nothing runs until the user says so.**

## Question
The user's decision: the Overseer's map reader should be an existing, pre-trained model (no training,
nothing invented in-house). Research (`docs/graph-reading-models-research.md`) found no published
test of our case: yes/no "did this reach that" questions on maps of 150+ nodes with the local models
on the user's Mac. This test measures it.

## What is tested
One task, three ways of giving the map to a model.

**Task (reading only):** "Did content from node X reach node Y through the map's flow edges?" The
model answers YES or NO and, for YES, names the path node by node.

**Ground truth:** computed by code (a path search over the map's flow edges). No model and no person
decides what is correct.

| Arm | What the model is given |
|---|---|
| A. Whole map as text | every node and edge as a list |
| B. Whole map as a picture | the map drawn as an image (vision models only), two different layouts of the same map |
| C. Slice as text | only the nodes within 2 steps of X and of Y, cut out by code. The answer path is not marked. |

Reference lines, reported beside every arm: "always NO", and the code path search itself.

**Models (pre-trained, local, through Ollama; no network):** text arms: `gpt-oss:20b`, `qwen3:8b`,
`gemma4:12b`, `gemma4:26b`. Picture arm: `qwen2.5vl:3b`. Temperature 0. The prompts are written and
saved (with their fingerprints) before the first run and are the same for every model.

**Maps:** real session maps already built by the Mapper, from the practice (DEV) halves only, checked
against the split manifests before any file is opened. Sealed halves are never opened. Real people's
session content stays outside the repository; results are counts only. If maps for a size bucket
cannot be found in sufficient number, that bucket is reported as "not enough maps", not filled with
made-up maps.

**Questions:** per size bucket (up to 25 nodes, 26 to 75, 76 to 150, over 150): 200 questions, half
YES and half NO, drawn with a fixed random seed from at least 30 different maps where available. YES
questions are also split by path length (1, 2, 3, 4 or more steps).

## Marks
The three numbers below are our own choice of what "reliable enough to brief ministers" means. They
do not come from a source, and are fixed here so they cannot be moved later.

### R1. Right answer
Share of questions answered correctly, per arm, model and size bucket.
- **PASS:** 95% or more.
- **UNCLEAR:** 85% to under 95%.
- **FAIL:** under 85%, or not better than "always NO" by at least 20 points.

### R2. No invented map
On YES answers, every node and edge the model names must exist on the map.
- **PASS:** 95% or more of named paths are fully real, and invented nodes or edges are 1% or less of
  all those named.
- **FAIL:** otherwise.

### R3. Speed (reported; one line)
Median seconds per question. **PASS:** 10 seconds or less. Slower is reported as "background use
only".

### R4. Picture layout (arm B only, reported)
Difference in R1 between the two layouts of the same maps.

## How the result is read
- An arm is **usable at a size** only if R1 and R2 both pass there.
- **"A model reads the whole map" is supported** only if arm A or arm B is usable in the over-150
  bucket with at least one model.
- **The slice design is supported** only if arm C is usable in the over-150 bucket with at least one
  model.
- If no arm is usable over 150 nodes, the result is "no ready-made model reads our maps", and the
  design question goes back to the user.
- All results are exploratory and on data we have looked at before. A failed mark is not moved.

## What this test does not measure
Whether a model judges **meaning** well (does this flow fit the agent's task?). That needs labelled
flows and a separate set of marks.
