"""Assembles docs/video/build/kavach-explainer.mp4 from frames/*.png and audio/sNN.mp3.

Run:  python3 docs/video/build/build_video.py
- Each scene's frames are timed to its audio. Frame changes inside a scene use the word times that the
  voice tool returned with the audio (CUES, seconds from the start of that scene's audio); scene 9 came
  back without word times, so its cues were set on the pauses found with ffmpeg silencedetect.
- A scene that moves into a part holds the whole-design frame with that part marked, moves slowly in on
  it, then cross-fades to the zoom frame. A short pause (ZOOM_PAUSE) is added to the audio there.
- 1920x1080, 30 frames a second, H.264 + AAC. Writes timeline.json beside the video.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from scenes import SCENES, ZOOM  # noqa: E402

FPS, LEAD, TAIL, FADE, STEP_FADE, ZOOM_PAUSE = 30, 0.35, 0.40, 0.5, 0.3, 1.1
# start time (in the scene's own audio) of the narration that belongs to each later frame of the scene
CUES = {
    "s02": {"02b-problem-chain": 14.24},
    "s05": {"05b-parliament": 1.58},
    "s06": {"06b-map-1": 1.78, "06c-map-2": 4.16, "06d-map-3": 6.80, "06e-map-4": 9.56, "06f-map-read": 14.40},
    "s07": {"07b-know": 1.42, "07c-real-registry": 4.24, "07d-real-kg": 7.92},
    "s09": {"09b-tests-watch": 14.00, "09c-tests-know": 29.20, "09d-not-work": 32.45, "09e-open-problem": 53.75},
}
# a silent pause added to a scene's audio at a quiet point: (time in the scene's audio, seconds added)
PAUSES = {"s09": [(32.45, 1.2)]}
# a frame shown a second time inside its scene: (frame, time in the scene's audio)
REVISIT = {"s07": [("07b-know", 14.20)]}
CENTRE = {"DECIDE": (960, 566), "WATCH": (370, 566), "KNOW": (1550, 566)}
ZMAX = 1.5


def dur(p):
    return float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(p)]).decode().strip())


def run(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode:
        sys.exit(r.stderr.decode()[-3000:])


# ---------------------------------------------------------------- timeline
segs, audio_parts, t = [], [], 0.0     # segs: [frame, start, zoom part or None]; audio_parts: (file, trim_start, trim_end, at)
for sid, title, frames in SCENES:
    mp3 = HERE / "audio" / f"{sid}.mp3"
    a = dur(mp3)
    cues = CUES.get(sid, {})
    first = frames[0][0]
    pauses = list(PAUSES.get(sid, []))
    if first in ZOOM:
        pauses.append((cues[frames[1][0]], ZOOM_PAUSE))
    pauses.sort()

    def shift(x):
        return sum(e for c, e in pauses if c <= x + 1e-6)

    cuts = [0.0] + [c for c, _ in pauses] + [None]
    for i in range(len(cuts) - 1):
        audio_parts.append((mp3, cuts[i], cuts[i + 1], t + LEAD + cuts[i] + shift(cuts[i])))
    later = [(fid, cues[fid]) for fid, _ in frames[1:]] + REVISIT.get(sid, [])
    segs.append([first, t, ZOOM.get(first)])
    for fid, cue in sorted(later, key=lambda x: x[1]):
        segs.append([fid, t + LEAD + cue + shift(cue) - 0.12, None])
    t += LEAD + a + shift(a) + TAIL
TOTAL = round(t + 0.6, 2)
assert all(segs[i][1] < segs[i + 1][1] for i in range(len(segs) - 1))

# ---------------------------------------------------------------- video inputs
tmp = HERE / "tmp"
tmp.mkdir(exist_ok=True)
n = len(segs)
fades = []
for k in range(n - 1):
    nxt = segs[k + 1][0]
    fades.append(STEP_FADE if nxt.startswith("06") and nxt != "06a-whole-watch" and segs[k][0] != "06a-whole-watch" else FADE)
B = [segs[k + 1][1] - fades[k] / 2 for k in range(n - 1)]          # transition k -> k+1 starts here
inputs, filt = [], []
for k, (fid, start, zoom) in enumerate(segs):
    begin = 0.0 if k == 0 else B[k - 1]
    end = TOTAL if k == n - 1 else B[k] + fades[k]
    length = round(end - begin + 0.05, 3)
    if zoom:
        clip = tmp / f"{fid}.mp4"
        frames_n = int(length * FPS) + 2
        hold = int(0.7 * FPS)
        move = max(int((B[k] - begin) * FPS) - hold - 3, 10)
        cx, cy = CENTRE[zoom]
        p = f"min(max((on-{hold})/{move},0),1)"
        z = f"1+{ZMAX - 1}*({p})*({p})*(3-2*({p}))"
        vf = (f"zoompan=z='{z}':x='min(max({cx * 2}-iw/zoom/2,0),iw-iw/zoom)':y='min(max({cy * 2}-ih/zoom/2,0),ih-ih/zoom)'"
              f":d={frames_n}:s=1920x1080:fps={FPS},format=yuv420p")
        run(["ffmpeg", "-y", "-v", "error", "-i", str(HERE / "frames" / f"{fid}@2x.png"), "-vf", vf, "-frames:v", str(frames_n),
             "-c:v", "libx264", "-crf", "12", "-preset", "medium", str(clip)])
        inputs += ["-i", str(clip)]
    else:
        inputs += ["-loop", "1", "-framerate", str(FPS), "-t", str(length), "-i", str(HERE / "frames" / f"{fid}.png")]
    filt.append(f"[{k}:v]fps={FPS},scale=1920:1080,format=yuv420p,setsar=1,trim=duration={length},setpts=PTS-STARTPTS[v{k}]")
prev = "v0"
for k in range(n - 1):
    out = f"x{k}"
    filt.append(f"[{prev}][v{k + 1}]xfade=transition=fade:duration={fades[k]}:offset={B[k]:.3f}[{out}]")
    prev = out
filt.append(f"[{prev}]fade=t=in:st=0:d=0.4,fade=t=out:st={TOTAL - 0.6:.2f}:d=0.6[vout]")

# ---------------------------------------------------------------- audio
amix = []
for j, (mp3, a0, a1, at) in enumerate(audio_parts):
    inputs += ["-i", str(mp3)]
    tr = f"atrim=start={a0}" + (f":end={a1}" if a1 is not None else "")
    ms = int(round(at * 1000))
    filt.append(f"[{n + j}:a]{tr},asetpts=PTS-STARTPTS,aresample=48000,adelay={ms}:all=1[a{j}]")
    amix.append(f"[a{j}]")
filt.append(f"{''.join(amix)}amix=inputs={len(amix)}:normalize=0:dropout_transition=0,apad,atrim=duration={TOTAL},loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000[aout]")

out = HERE / "kavach-explainer.mp4"
(tmp / "filter.txt").write_text(";\n".join(filt))
run(["ffmpeg", "-y", "-v", "error", *inputs, "-/filter_complex", str(tmp / "filter.txt"), "-map", "[vout]", "-map", "[aout]",
     "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS),
     "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-t", str(TOTAL), "-movflags", "+faststart", str(out)])
(HERE / "timeline.json").write_text(json.dumps({"total": TOTAL, "frames": [{"frame": f, "start": round(s, 2)} for f, s, _ in segs],
                                                "audio": [{"file": p.name, "from": a0, "to": a1, "at": round(at, 2)} for p, a0, a1, at in audio_parts]}, indent=1))
print("wrote", out, "length", TOTAL, "s =", f"{int(TOTAL // 60)}:{TOTAL % 60:04.1f}")
