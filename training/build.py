#!/usr/bin/env python3
"""Build the KeyCensus training videos: ElevenLabs narration over the screens in episodes/NN/.

    export ELEVENLABS_API_KEY=...            # never put the key in a file in this folder
    python3 training/build.py 01             # one episode
    python3 training/build.py all            # every episode whose words or screens changed
    python3 training/build.py 01 --preview   # no voice, no API calls: estimated timing, silent

Reads the screens and words from training/.work/episodes/ (made by training/capture/run.py). Needs ffmpeg and
ffprobe (brew install ffmpeg) and Python 3.9 or later; nothing else.

Writes, per episode, into training/output/:
    NN-<slug>.mp4            the video, 1920x1080, 30 fps, H.264 and AAC
    NN-<slug>.srt            subtitles for YouTube (upload as English captions)
    NN-<slug>-youtube.txt    title, description and chapters with real timestamps

Narration is cached in training/.voice-cache/ by text, voice and model, so a run only pays for segments whose
words changed, and an episode whose words and screens are unchanged is skipped (--force builds it anyway).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EPISODES = ROOT / ".work" / "episodes"
CACHE = ROOT / ".voice-cache"
OUTPUT = ROOT / "output"
FPS = 30
W, H = 1920, 1080
LEAD, TAIL = 0.35, 0.65  # seconds of quiet before and after each segment's narration
HOLD = 1.2  # a tall screen holds still this long at the top and the bottom before and after panning
VIDEO = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p", "-r", str(FPS)]
AUDIO = ["-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2"]

DEFAULT_VOICE = "cjVigY5qzO86Huf0OWal"  # "Eric", a premade voice; any voice id from your ElevenLabs library works
DEFAULT_MODEL = "eleven_multilingual_v2"


def run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit(f"ffmpeg failed:\n{' '.join(cmd)}\n{res.stderr[-2000:]}")


def duration(path: Path) -> float:
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return float(out.stdout.strip())


def image_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()[:32]
    return int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")


def spoken(text: str, lexicon: dict[str, str]) -> str:
    """The words as the voice should say them: the lexicon replaces terms it would mispronounce."""
    for term in sorted(lexicon, key=len, reverse=True):
        text = re.sub(rf"(?<![\w/]){re.escape(term)}(?![\w])", lexicon[term], text)
    return text


# ---------------------------------------------------------------------- ElevenLabs
def tts(text: str, prev: str, nxt: str, voice: str, model: str, key: str, settings: dict) -> Path:
    h = hashlib.sha256(json.dumps([text, prev, nxt, voice, model, settings]).encode()).hexdigest()[:20]
    out = CACHE / f"{h}.mp3"
    if out.exists() and out.stat().st_size > 1000:
        return out
    body = json.dumps(
        {
            "text": text,
            "model_id": model,
            "previous_text": prev or None,
            "next_text": nxt or None,
            "voice_settings": settings,
        }
    ).encode()
    req = urllib.request.Request(
        f"https://api.elevenlabs.io/v1/text-to-speech/{voice}?output_format=mp3_44100_128",
        data=body,
        headers={"xi-api-key": key, "Content-Type": "application/json", "Accept": "audio/mpeg"},
    )
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            break
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:400]
            if e.code in (429, 500, 502, 503) and attempt < 4:
                time.sleep(3 * (attempt + 1))
                continue
            if e.code == 401:
                sys.exit(
                    "ElevenLabs refused the API key (401). Its reason:\n  " + detail + "\n"
                    "A missing_permissions reason means the key needs Text to Speech access: edit the key at "
                    "elevenlabs.io/app/settings/api-keys. invalid_api_key means the key is wrong or deleted."
                )
            sys.exit(f"ElevenLabs error {e.code}: {detail}")
    tmp = out.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.rename(out)
    return out


def silence(seconds: float) -> Path:
    out = CACHE / f"silence-{seconds:.2f}.mp3"
    if not out.exists():
        run(
            [
                "ffmpeg",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "anullsrc=r=44100:cl=mono",
                "-t",
                f"{seconds:.2f}",
                "-c:a",
                "libmp3lame",
                "-b:a",
                "128k",
                str(out),
            ]
        )
    return out


# ---------------------------------------------------------------------- one segment
def segment_video(img: Path, audio: Path, voice_len: float, out: Path) -> float:
    total = LEAD + voice_len + TAIL
    w, h = image_size(img)
    if w != W:
        sys.exit(f"{img.name} is {w} px wide; screens must be {W}")
    if h <= H + 4:
        vf = f"loop=loop=-1:size=1,trim=duration={total:.3f},scale={W}:{H},setsar=1,format=yuv420p"
    else:
        move = max(0.1, total - 2 * HOLD)
        y = f"(ih-{H})*min(1\\,max(0\\,(t-{HOLD})/{move:.3f}))"
        vf = f"loop=loop=-1:size=1,trim=duration={total:.3f},crop={W}:{H}:0:'{y}',scale={W}:{H},setsar=1,format=yuv420p"
    tmp = out.with_name(out.stem + ".part.mp4")
    run(
        [
            "ffmpeg",
            "-y",
            "-framerate",
            str(FPS),
            "-i",
            str(img),
            "-i",
            str(audio),
            "-filter_complex",
            f"[0:v]{vf}[v];[1:a]adelay={int(LEAD * 1000)}:all=1,apad,atrim=0:{total:.3f}[a]",
            "-map",
            "[v]",
            "-map",
            "[a]",
            "-t",
            f"{total:.3f}",
            *VIDEO,
            *AUDIO,
            str(tmp),
        ]
    )
    tmp.rename(out)
    return total


def srt_time(t: float) -> str:
    ms = int(round(t * 1000))
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def cues(text: str, start: float, length: float) -> list[tuple[float, float, str]]:
    """Split a segment's text into subtitle cues of at most ~84 characters, timed by their share of the text."""
    sentences = re.split(r"(?<=[.!?:;])\s+", text.strip())
    parts: list[str] = []
    for s in sentences:
        while len(s) > 84:
            cut = s.rfind(", ", 0, 84)
            cut = cut + 1 if cut > 30 else (s.rfind(" ", 0, 84) if s.rfind(" ", 0, 84) > 30 else 84)
            parts.append(s[:cut].strip())
            s = s[cut:].strip()
        if s:
            parts.append(s)
    total = sum(len(p) for p in parts) or 1
    out, t = [], start
    for p in parts:
        d = length * len(p) / total
        out.append((t, t + d, p))
        t += d
    return out


def stamp(t: float) -> str:
    t = int(t)
    return f"{t // 3600}:{t // 60 % 60:02d}:{t % 60:02d}" if t >= 3600 else f"{t // 60}:{t % 60:02d}"


# ---------------------------------------------------------------------- one episode
def stamp_of(ep_dir: Path, args, lexicon: dict[str, str]) -> str:
    """What the video is made of: words, screens, voice settings and pronunciations."""
    h = hashlib.sha256((ep_dir / "episode.json").read_bytes())
    for png in sorted((ep_dir / "screens").glob("*.png")):
        h.update(png.name.encode() + png.read_bytes())
    h.update(json.dumps([args.voice, args.model, args.speed, args.stability, lexicon, args.preview]).encode())
    return h.hexdigest()[:20]


def build(ep_dir: Path, args, key: str | None, lexicon: dict[str, str]) -> None:
    ep = json.loads((ep_dir / "episode.json").read_text())
    slug = f"{ep_dir.name}-{ep['slug']}"
    made_of = stamp_of(ep_dir, args, lexicon)
    stamp_file = OUTPUT / f".{slug}{'-preview' if args.preview else ''}.stamp"
    if not args.force and stamp_file.exists() and stamp_file.read_text() == made_of:
        print(f"  [{ep_dir.name}] unchanged, skipped")
        return
    work = OUTPUT / f".work-{ep_dir.name}"
    work.mkdir(parents=True, exist_ok=True)
    segs = ep["segments"]
    settings = {
        "stability": args.stability,
        "similarity_boost": 0.75,
        "style": 0.0,
        "use_speaker_boost": True,
        "speed": args.speed,
    }
    files, srt, chapters, t = [], [], [], 0.0
    for i, seg in enumerate(segs):
        text = seg["text"].strip()
        say = spoken(text, lexicon)
        if args.preview:
            voice_len = max(2.0, len(text) / 15.5)
            audio = silence(round(voice_len, 2))
        else:
            prev = spoken(segs[i - 1]["text"], lexicon)[-400:] if i else ""
            nxt = spoken(segs[i + 1]["text"], lexicon)[:400] if i + 1 < len(segs) else ""
            audio = tts(say, prev, nxt, args.voice, args.model, key, settings)
            voice_len = duration(audio)
        out = work / f"{i:03d}.mp4"
        if seg.get("chapter"):
            chapters.append((t, seg["chapter"]))
        print(f"  [{ep_dir.name}] {i + 1:>3}/{len(segs)}  {voice_len:5.1f}s  {seg['image']}", flush=True)
        total = segment_video(ep_dir / "screens" / seg["image"], audio, voice_len, out)
        srt += cues(text, t + LEAD, voice_len)
        files.append(out)
        t += total
    (work / "list.txt").write_text("".join(f"file '{f.name}'\n" for f in files))
    final = OUTPUT / f"{slug}{'-preview' if args.preview else ''}.mp4"
    tmp = final.with_name(final.stem + ".part.mp4")
    run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(work / "list.txt"),
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            str(tmp),
        ]
    )
    tmp.rename(final)
    (OUTPUT / f"{slug}.srt").write_text(
        "".join(f"{n}\n{srt_time(a)} --> {srt_time(b)}\n{txt}\n\n" for n, (a, b, txt) in enumerate(srt, 1))
    )
    if not chapters or chapters[0][0] > 0:
        chapters.insert(0, (0.0, "Introduction"))
    desc = (
        f"{ep['title']}\n\n{ep['description'].strip()}\n\nChapters\n"
        + "".join(f"{stamp(a)} {c}\n" for a, c in chapters)
        + "\nKeyCensus: https://github.com/FlavioImbertDomingos/keycensus\n"
        + "What changed since: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md\n"
        + "".join(f"{d}\n" for d in ep.get("links", []))
    )
    (OUTPUT / f"{slug}-youtube.txt").write_text(desc)
    shutil.rmtree(work, ignore_errors=True)
    stamp_file.write_text(made_of)
    print(f"wrote {final.relative_to(ROOT.parent)}  ({stamp(t)})")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("episode", help="episode number (01, 02 ...) or all")
    ap.add_argument("--preview", action="store_true", help="no voice: silent, estimated timing, no API calls")
    ap.add_argument("--voice", default=os.environ.get("ELEVENLABS_VOICE_ID", DEFAULT_VOICE))
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--speed", type=float, default=1.0, help="0.7 to 1.2; 1.0 is the voice's normal pace")
    ap.add_argument("--stability", type=float, default=0.5)
    ap.add_argument("--force", action="store_true", help="build even if words and screens are unchanged")
    args = ap.parse_args()
    for tool in ("ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is not installed: brew install ffmpeg")
    key = (os.environ.get("ELEVENLABS_API_KEY") or "").strip().strip("'\"") or None
    if not args.preview and not key:
        sys.exit("Set ELEVENLABS_API_KEY first (export ELEVENLABS_API_KEY=...), or use --preview.")
    CACHE.mkdir(exist_ok=True)
    OUTPUT.mkdir(exist_ok=True)
    lexicon = json.loads((ROOT / "pronunciation.json").read_text())
    if not EPISODES.exists():
        sys.exit(f"no episodes in {EPISODES}: run training/estate/run.py and training/capture/run.py first")
    eps = sorted(p for p in EPISODES.iterdir() if (p / "episode.json").exists())
    if args.episode != "all":
        eps = [p for p in eps if p.name == args.episode.zfill(2)]
        if not eps:
            sys.exit(f"no episode {args.episode} in {EPISODES}")
    for ep in eps:
        build(ep, args, key, lexicon)


if __name__ == "__main__":
    main()
