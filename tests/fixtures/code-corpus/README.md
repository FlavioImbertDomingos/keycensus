# Labelled code corpus

The code collector's accuracy is measured on these files. They are small, but each line is written to
test one thing the collector must get right: a direct call, a call through a constant or a wrapper,
crypto API names inside strings and comments, and calls it is known to miss.

A line that should be reported carries a comment `expect: <labels>`, with the labels the collector uses
for an algorithm (`MD5`, `RSA-1024`, `AES/ECB`, `3DES-168/CBC`), comma-separated. A line marked
`unresolved` should be listed with the source's coverage as a call whose algorithm could not be read, and
one marked `unresolved origin: configuration` as such a call whose algorithm is read from configuration at
run time (an environment variable, a configuration file, framework settings).
Every other line should report nothing.

`python tests/code_accuracy.py` prints precision and recall per language for the current analysis and
for the line-by-line patterns keycensus used before 0.29; docs/CODE-ANALYSIS.md shows the result, and a
test fails if the two disagree.

None of this code is meant to run.
