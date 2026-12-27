"""The real-repository accuracy data: the labels and repos.yaml agree, and the table docs/CODE-ANALYSIS.md shows is
the one results.json gives. Scoring itself needs the repositories fetched, so it runs in the code-real CI job."""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import code_accuracy_real as car  # noqa: E402


def test_every_repository_is_pinned_and_split():
    repos = car.load_repos()
    assert len(repos) == 24
    for r in repos:
        assert re.fullmatch(r"[0-9a-f]{40}", r["commit"]), r["name"]
        assert r["split"] in car.SPLITS and r["language"] in car.NAMES and r["sample"]
    for lang in car.NAMES:
        mine = [r for r in repos if r["language"] == lang]
        assert sorted(r["split"] for r in mine) == ["development", "development", "held-out", "held-out"], lang


def test_labels_are_well_formed_and_match_the_sample():
    repos = {r["name"]: r for r in car.load_repos()}
    labels = car.load_labels()
    assert len(labels) > 3000
    for (repo, f, _line), row in labels.items():
        assert repo in repos
        assert row["kind"] in ("use", "unresolved", "none")
        assert row["note"].strip()
        if row["kind"] == "use":
            assert row["labels"] and row["family"] != "-" and row["covered"] in ("yes", "no")
        assert (row["sampled"] == "yes") == (f in repos[repo]["sample"]), (repo, f)
        assert row["found"] in ("search", "report", "reading")


def test_published_table_is_the_one_results_give():
    result = json.loads(car.RESULTS.read_text())
    doc = (ROOT / "docs" / "CODE-ANALYSIS.md").read_text()
    m = re.search(r"<!-- accuracy-real:start -->\n(.*?)\n<!-- accuracy-real:end -->", doc, re.S)
    assert m, "docs/CODE-ANALYSIS.md lost its accuracy-real markers"
    assert m.group(1) == car.table(result), "run python tests/code_accuracy_real.py --write and paste its table"


def test_family_matching():
    assert car.family("AES-256/GCM") == car.family("AES/GCM") == "AES"
    assert car.family("SHA-1") != car.family("SHA-256")
    assert car.family("EC-P-256") == "EC" and car.family("ML-DSA-65") == "ML-DSA"
