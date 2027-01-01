# KeyCensus training videos

The `output/` folder holds the current training videos, ready to download. They are built by the pipeline in
[`training/`](../training/README.md) and copied here, and they match KeyCensus 0.49.0.

| # | Episode |
|---|---|
| 01 | What KeyCensus is, and your first scan |
| 02 | Configuration, init and doctor |
| 03 | HSMs and key managers |
| 04 | Cloud key services |
| 05 | Certificates, network and platforms |
| 06 | Code, libraries and host certificate stores |
| 07 | Reading the report |
| 08 | Findings and policy packs |
| 09 | Post-quantum planning |
| 10 | Triage, tickets, PCI scope and owners |
| 11 | Outputs, automation and AI agents |
| 12 | What's new in 0.30.0 |
| 13 | Plant networks, OT and OPC UA (a topic episode) |
| 14 | What's new in 0.31.0 |
| 15 | What's new in 0.32.0 |
| 16 | What's new in 0.33.0 |
| 17 | What's new in 0.34.0 |
| 18 | What's new in 0.35.0 |
| 19 | What's new in 0.36.0 |
| 20 | What's new in 0.37.0 |
| 21 | What's new in 0.38.0 |
| 22 | What's new in 0.39.0 |
| 23 | What's new in 0.40.0 |
| 24 | What's new in 0.41.0 |
| 25 | What's new in 0.42.0 |
| 26 | What's new in 0.43.0 |
| 27 | The web UI: deciding together |
| 28 | What's new in 0.44.0 |
| 29 | What's new in 0.45.0 |
| 30 | What's new in 0.46.0 |
| 31 | What's new in 0.47.0 |
| 32 | What's new in 0.48.0 |
| 33 | What's new in 0.49.0 |

Each episode comes as three files:

| File | What it is |
|---|---|
| `NN-<name>.mp4` | the video, 1920x1080 |
| `NN-<name>.srt` | subtitles with timing |
| `NN-<name>-youtube.txt` | title, description and chapters with timestamps |

## Refreshing the videos

The videos are made in `training/`, not here. When the code or docs change, `make training-check` names the
episodes that drifted, and `make training-video` builds only those (see `training/README.md`). Then copy the
results here, from the repository root:

```
cp training/output/*.mp4 training/output/*.srt training/output/*-youtube.txt videos_training/output/
```

## The rest of this folder

`build.py`, `episodes/`, `cache/`, `scripts/`, `SERIES.md` and `pronunciation.json` are the first version of
the series, recorded before 0.29.0. They are kept for reference and are no longer used. The current narration,
screens and pronunciation lexicon are in `training/`.
