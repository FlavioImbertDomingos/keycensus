# KeyCensus training videos

The screens show KeyCensus with patches 0049 to 0053 applied (crypto-libs, keychain, windows-certstore, the
report fixes). Merge those before you publish, so what viewers install matches what they see.

Eleven episodes, each a narrated walk through real KeyCensus screens. The screens are already made and are in
`episodes/NN/screens/`. The words are in `episodes/NN/episode.json`. `build.py` turns them into videos with
an ElevenLabs voice.

## Make the videos

Once:

```
brew install ffmpeg
```

Each time, in this folder:

```
export ELEVENLABS_API_KEY=your-key
python3 build.py 01
```

`python3 build.py all` builds every episode. Results go to `output/`:

| File | What to do with it |
|---|---|
| `NN-<name>.mp4` | upload to YouTube |
| `NN-<name>.srt` | YouTube Studio, Subtitles, upload file, "with timing" |
| `NN-<name>-youtube.txt` | title, description and chapters with the real timestamps; paste into the description |

Keep the key in the environment, not in a file here. The script sends it only to api.elevenlabs.io.

## Before you spend credits

`python3 build.py 01 --preview` makes a silent version with estimated timing and calls nothing. Watch it to check
the screens.

Each episode is 4,500 to 6,700 characters of narration; all eleven are about 61,000 (SERIES.md has the list). The
narration is cached in `cache/`, so a second run only pays for segments whose words changed. Check that your
ElevenLabs plan has that many characters left before `build.py all`.

## Changing things

| To change | Do this |
|---|---|
| the voice | `--voice <voice id>` or `export ELEVENLABS_VOICE_ID=...`. The default is Eric (calm, American). Matilda `XrExE9yKIg1WjnnlVkGX` and Daniel `onwK4e9ZLuTAKqWW03F9` (British) also suit training. A cloned voice of your own works the same way |
| the pace | `--speed 0.95` slower, `--speed 1.05` faster |
| a sentence | edit its `text` in `episode.json` and build again; only that segment is voiced again |
| how a term is said | `pronunciation.json` maps written terms to how the voice should say them, for example `PKCS#11` to `P K C S eleven`. Subtitles keep the written form |

A screen taller than 1080 pixels is panned from top to bottom while its narration plays; a 1080 screen is held still.
