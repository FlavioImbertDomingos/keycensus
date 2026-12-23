# Training videos

The KeyCensus training series: eleven narrated core episodes, a "What's new" episode per release and topic episodes on one subject, each a walk through real KeyCensus screens. Everything
needed to make them again is here, so the videos can follow the code instead of falling behind it.

| Path | What it is |
|---|---|
| `capture/ep01.py` ... `ep11.py` | each core episode: its narration, and which screen each paragraph plays over |
| `capture/ep12.py` ... | "What's new" episodes, one per release from 0.30.0, and topic episodes (13: plant networks, OT and OPC UA), numbered in the order they were made |
| `estate/` | the scenarios the episodes show, run in the demo containers: sample configs, a CMDB export, policy packs, a planted legacy application |
| `estate/run.py` | runs every scan and command the episodes show and keeps their output in `.work/` |
| `capture/run.py` | draws the screens from `.work/` and records what each one was drawn from in `drift.json` |
| `build.py` | voices the narration with ElevenLabs and builds each video, its subtitles and its YouTube description |
| `drift.py` | names the episodes and segments whose documentation, command output or template changed since recording |
| `pronunciation.json` | how the voice should say terms it would get wrong; subtitles keep the written form |

## Making the videos

Once, on the machine that records (a Mac with Docker Desktop works):

```
brew install ffmpeg
make training-deps
```

Then:

```
make training-estate
make training-capture
export ELEVENLABS_API_KEY=your-key
make training-video
```

`training-estate` starts the demo with `training/compose.yml` added (it mounts the scenarios and a work folder)
and runs every scan. `training-capture` draws the screens and says which ones show something different from
last time. `training-video` voices and builds only the episodes whose words or screens changed; the narration
is cached in `.voice-cache/`, so only changed sentences cost credits. Results go to `training/output/`: the video,
an `.srt` to upload as subtitles, and a `-youtube.txt` with the description and chapters at the real timestamps.

`python training/build.py 03 --preview` builds one episode silent, with estimated timing and no API calls.

## When KeyCensus changes

The test suite runs `training/drift.py`. Each segment of each episode records what its screen shows: a
documentation section, the output of a command that needs no running systems (`keycensus rules`, `policy diff`,
`validate`, `collectors`), lines of a repository file, or the part of the report template between the headings
the screen shows, so a new report section elsewhere flags nothing. When a pull request changes one of those,
the test fails and names the episode and segment:

```
episode 08 (KeyCensus training 8: Findings and policy packs), segment 3 03-rules.png: the output of `keycensus rules` changed
```

Then watch that part of the video.

- It still holds (the change is in a part the screen does not show, or the screen is still right):
  `python training/drift.py --accept` and commit `training/drift.json`.
- It no longer holds: edit the narration in `training/capture/epNN.py` if the words must change, then
  `make training-estate training-capture training-video` and upload the new episode.

Screens of scans (the report, scan summaries, triage) depend on running systems, so CI cannot check them.
`make training-capture` checks them instead: it compares every screen with the last capture and lists the ones
that show something different. Run it before each release.

## Keeping the videos from going stale

- The narration does not repeat counts the screen already shows ("46 assets", "nine tools"). It describes
  what each line means and lets the screen carry the numbers, so a new collector or rule does not make a
  sentence wrong.
- Each video's description says which KeyCensus version it was recorded with, and links the CHANGELOG.
- YouTube cannot replace a video's file: a new upload has a new link and starts with no views. Keep the eleven
  core episodes, and re-upload one only when it shows something that is now wrong. For new features, add a
  short "What's new in 0.x" episode to the playlist: copy `capture/whatsnew_template.py` to the next free
  `epNN.py` and fill it in. A topic that needs more than a few minutes, such as a whole kind of source, gets a
  topic episode instead, drawn mostly from its documentation page (`capture/ep13.py` is one).
