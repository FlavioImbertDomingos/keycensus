# Labelled lines from real repositories

The code collector's accuracy on code it was not written for. docs/CODE-ANALYSIS.md ("On real repositories")
shows the result and how to read it.

- `repos.yaml`: 24 open-source repositories, four per language, each pinned to a commit, with the paths fetched,
  whether it is a development or a held-out repository, and the files sampled for recall. Nothing from them is
  copied here.
- `labels/<language>.tsv`: one row per labelled line. `kind` is `use`, `unresolved` or `none`; `labels` the
  algorithms in the collector's notation; `family` what kind of use it is; `covered` whether the call is to an
  API the collector matched when the labels were made (0.44.0); `sampled` whether the file is one sampled for
  recall; `found` how the line was found (`search`: the vocabulary search in tests/code_accuracy_real.py;
  `report`: reported by the collector; `reading`: found while reading the file); `note` the reason.
- `RULES.md`: what counts as a use, as unresolved, and as neither, and how results are matched.
- `results.json`: the last score, written by `python tests/code_accuracy_real.py --write`.

How the sample was made: the repositories were split at random (seed 20261227) into two development and two
held-out repositories per language before any labelling. In each repository, files with at least one candidate
line were taken in a random order (seed 1227) until they held 60 candidate lines, counting at most 20 from any
one file, and every candidate line in them was labelled. Every line the collector reported, in any file, was
labelled too. Twelve sampled files, two per language, were then read whole to measure what the search misses.

The labels were made with an AI assistant that read each line in its file and recorded the reason; no second
reader has checked them yet. To dispute a label, change the row and say why in the pull request.
