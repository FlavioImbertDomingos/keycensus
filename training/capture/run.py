#!/usr/bin/env python3
"""Draw the training screens from training/.work/ and record what each one was drawn from.

    python training/capture/run.py          # every episode
    python training/capture/run.py 07 08    # some

Needs the estate step first (training/estate/run.py) and Playwright with Chromium (make training-deps).
Writes training/.work/episodes/NN/ (screens and episode.json, for build.py) and training/drift.json (for the
drift check), and says which screens show something different from the last capture.
"""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRAINING = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(TRAINING.parent))

import keycensus  # noqa: E402
from common import EPISODES  # noqa: E402

MANIFEST = TRAINING / "drift.json"


def main() -> None:
    wanted = sys.argv[1:] or sorted(p.stem[2:] for p in HERE.glob("ep[0-9][0-9].py"))
    old = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {"episodes": {}}
    new = {"recorded_with": keycensus.__version__, "episodes": dict(old.get("episodes", {}))}
    changed, failed = [], []
    for ep in wanted:
        print(f"episode {ep}", flush=True)
        try:
            runpy.run_path(str(HERE / f"ep{ep}.py"), run_name="__main__")
        except Exception as exc:  # one broken episode should not stop the others
            failed.append(f"episode {ep}: {exc.__class__.__name__}: {str(exc).splitlines()[0][:300]}")
            print(f"  failed: {failed[-1]}", flush=True)
            continue
        path = EPISODES / ep / "episode.json"
        data = json.loads(path.read_text())
        note = f"Recorded with KeyCensus {keycensus.__version__}."
        if note not in data["description"]:
            data["description"] = data["description"].rstrip() + "\n\n" + note
        path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
        before = {s["image"]: s for s in old.get("episodes", {}).get(ep, {}).get("segments", [])}
        for i, seg in enumerate(data["segments"], 1):
            prev = before.get(seg["image"])
            if prev is None:
                changed.append(f"episode {ep}, segment {i} {seg['image']}: new screen")
            elif prev.get("content") != seg["content"]:
                changed.append(f"episode {ep}, segment {i} {seg['image']}: shows something different")
            if prev is not None and prev.get("text") != seg["text"]:
                changed.append(f"episode {ep}, segment {i} {seg['image']}: narration changed")
        new["episodes"][ep] = {
            "title": data["title"],
            "segments": [
                {"image": s["image"], "text": s["text"], "content": s["content"], "deps": s["deps"]}
                for s in data["segments"]
            ],
        }
    MANIFEST.write_text(json.dumps(new, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    if changed and old.get("episodes"):
        print("\nChanged since the last capture (rebuild these episodes; the voice is only paid for changed words):")
        print("\n".join(f"  {c}" for c in changed))
    print(f"\nwrote {EPISODES.relative_to(TRAINING.parent)}/ and {MANIFEST.relative_to(TRAINING.parent)}")
    if failed:
        print("\nNot captured (fix and run again for these episodes):\n" + "\n".join(f"  {f}" for f in failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
