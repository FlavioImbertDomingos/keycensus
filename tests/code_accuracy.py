"""Precision and recall of the code collector on the labelled corpus in tests/fixtures/code-corpus.

    python tests/code_accuracy.py            print the table docs/CODE-ANALYSIS.md shows
    python tests/code_accuracy.py --detail   also list every miss and every false result

A result is (file, line, label). The labels expected on a line follow `expect:` in a comment on that line; a
line marked `unresolved` should be listed as a call whose algorithm could not be read, and one marked
`unresolved origin: configuration` as one whose algorithm is read from configuration at run time.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from keycensus.collectors.code import LANGUAGES, Analysis, _label, scan_api  # noqa: E402

CORPUS = Path(__file__).parent / "fixtures" / "code-corpus"
NAMES = {"python": "Python", "java": "Java", "go": "Go", "javascript": "JavaScript / TypeScript", "csharp": "C#",
         "c": "C / C++"}  # fmt: skip
_EXPECT = re.compile(r"expect:\s*([^*\n]*?)(?:\s+unresolved)?\s*(?:\*/)?\s*$")


@dataclass
class Score:
    expected: set = field(default_factory=set)
    found: set = field(default_factory=set)
    unresolved_expected: set = field(default_factory=set)
    unresolved_found: set = field(default_factory=set)
    config_expected: set = field(default_factory=set)
    config_found: set = field(default_factory=set)

    @property
    def tp(self) -> int:
        return len(self.expected & self.found)

    @property
    def precision(self) -> float:
        return self.tp / len(self.found) if self.found else 1.0

    @property
    def recall(self) -> float:
        return self.tp / len(self.expected) if self.expected else 1.0


def labels() -> dict[str, tuple[set, set, set]]:
    """language -> (expected results, lines expected to be unresolved, of those, read from configuration)."""
    out: dict[str, tuple[set, set, set]] = {}
    for path in sorted(CORPUS.rglob("*")):
        lang = LANGUAGES.get(path.suffix.lower())
        if not lang:
            continue
        rel = path.relative_to(CORPUS).as_posix()
        exp, unres, conf = out.setdefault(lang, (set(), set(), set()))
        for n, line in enumerate(path.read_text().splitlines(), 1):
            m = _EXPECT.search(line)
            if m:
                exp |= {(rel, n, label.strip()) for label in m.group(1).split(",") if label.strip()}
            if re.search(r"\bunresolved\b", line):
                unres.add((rel, n))
            if re.search(r"\borigin:\s*configuration\b", line):
                conf.add((rel, n))
    return out


def measure(analysis: str) -> dict[str, Score]:
    scores: dict[str, Score] = {}
    files: dict[str, list[Path]] = {}
    for path in sorted(CORPUS.rglob("*")):
        lang = LANGUAGES.get(path.suffix.lower())
        if lang:
            files.setdefault(lang, []).append(path)
    for lang, (exp, unres, conf) in labels().items():
        s = scores.setdefault(lang, Score(set(exp), set(), set(unres), config_expected=set(conf)))
        if analysis == "patterns":
            for path in files[lang]:
                rel = path.relative_to(CORPUS).as_posix()
                s.found |= {(rel, h.line, _label(h)) for h in scan_api(path.read_text(), lang, rel, False,
                                                                        analysis="patterns")}  # fmt: skip
            continue
        an = Analysis()
        for path in files[lang]:
            an.add(path.relative_to(CORPUS).as_posix(), lang, False, path.read_text)
        hits, _, unresolved = an.run()
        s.found |= {(h.file, h.line, _label(h)) for h in hits}
        s.unresolved_found |= {(r["file"], r["line"]) for r in unresolved}
        s.config_found |= {(r["file"], r["line"]) for r in unresolved if r.get("origin") == "configuration"}
    return scores


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _config(s: Score) -> str:
    """'5 of 5' calls labelled as read from configuration found, and any other call wrongly said to be."""
    if not s.config_expected and not s.config_found:
        return "none labelled"
    wrong = len(s.config_found - s.config_expected)
    return f"{len(s.config_expected & s.config_found)} of {len(s.config_expected)}" + (f", {wrong} wrongly" if wrong
                                                                                      else "")  # fmt: skip


def table() -> str:
    before, now = measure("patterns"), measure("aware")
    rows = ["| Language | Labelled results | Precision before | Recall before | Precision now | Recall now | "
            "Unresolved calls listed | Read from configuration |", "|---|---|---|---|---|---|---|---|"]  # fmt: skip
    total_b, total_n = Score(), Score()
    for lang in NAMES:
        b, n = before[lang], now[lang]
        for tot, sc in ((total_b, b), (total_n, n)):
            tot.expected |= {(lang, *x) for x in sc.expected}
            tot.found |= {(lang, *x) for x in sc.found}
            tot.unresolved_expected |= {(lang, *x) for x in sc.unresolved_expected}
            tot.unresolved_found |= {(lang, *x) for x in sc.unresolved_found}
            tot.config_expected |= {(lang, *x) for x in sc.config_expected}
            tot.config_found |= {(lang, *x) for x in sc.config_found}
        listed = len(n.unresolved_expected & n.unresolved_found)
        rows.append(f"| {NAMES[lang]} | {len(n.expected)} | {_pct(b.precision)} | {_pct(b.recall)} | "
                    f"{_pct(n.precision)} | {_pct(n.recall)} | {listed} of {len(n.unresolved_expected)} | "
                    f"{_config(n)} |")  # fmt: skip
    listed, of = len(total_n.unresolved_expected & total_n.unresolved_found), len(total_n.unresolved_expected)
    rows.append(
        f"| All | {len(total_n.expected)} | {_pct(total_b.precision)} | {_pct(total_b.recall)} | "
        f"{_pct(total_n.precision)} | {_pct(total_n.recall)} | {listed} of {of} | {_config(total_n)} |"
    )
    return "\n".join(rows)


def detail() -> str:
    out = []
    for analysis in ("patterns", "aware"):
        for lang, s in measure(analysis).items():
            for x in sorted(s.expected - s.found):
                out.append(f"{analysis:8} {lang:10} missed  {x[0]}:{x[1]}  {x[2]}")
            for x in sorted(s.found - s.expected):
                out.append(f"{analysis:8} {lang:10} false   {x[0]}:{x[1]}  {x[2]}")
            for x in sorted(s.unresolved_found - s.unresolved_expected):
                out.append(f"{analysis:8} {lang:10} unresolved, not labelled  {x[0]}:{x[1]}")
            for x in sorted(s.unresolved_expected - s.unresolved_found) if analysis == "aware" else []:
                out.append(f"{analysis:8} {lang:10} unresolved, not listed  {x[0]}:{x[1]}")
            for x in sorted(s.config_expected ^ s.config_found) if analysis == "aware" else []:
                out.append(f"{analysis:8} {lang:10} configuration, {'missed' if x in s.config_expected else 'wrongly'}"
                           f"  {x[0]}:{x[1]}")  # fmt: skip
    return "\n".join(out)


if __name__ == "__main__":
    print(table())
    if "--detail" in sys.argv:
        print()
        print(detail())
