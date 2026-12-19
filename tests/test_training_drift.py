"""The training videos show docs sections, command output and templates: fail when one of them changes.

When this fails, the message names the episode and segment. Watch that part of the video; if it still holds,
run `python training/drift.py --accept`. If not, re-record it (training/README.md).
"""

import importlib.util
from pathlib import Path

import pytest

DRIFT = Path(__file__).resolve().parents[1] / "training" / "drift.py"


@pytest.mark.skipif(not DRIFT.exists(), reason="no training kit in this checkout")
def test_training_videos_match_what_they_show():
    spec = importlib.util.spec_from_file_location("drift", DRIFT)
    drift = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drift)
    changed = drift.check()
    assert not changed, (
        "These parts of the training videos show something that changed:\n  "
        + "\n  ".join(changed)
        + "\nWatch them; if they still hold, run: python training/drift.py --accept"
    )


@pytest.mark.skipif(not DRIFT.exists(), reason="no training kit in this checkout")
def test_every_report_screen_maps_to_its_part_of_the_template():
    """A report screen depends on the part of report.html it shows, so a new section elsewhere does not flag it."""
    import re

    spec = importlib.util.spec_from_file_location("drift", DRIFT)
    drift = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drift)
    template = DRIFT.parents[1] / "keycensus" / "templates" / "report.html"
    whole = template.read_text()
    selectors = set()
    for ep in (DRIFT.parent / "capture").glob("ep*.py"):
        text = ep.read_text()
        selectors |= set(re.findall(r'"((?:h2|h3):[^"]+)"', text))
        selectors |= set(re.findall(r'(?:\.report\(\s*\w+,\s*|\br\()"(#[\w-]+)"', text))
    assert selectors
    for sel in sorted(selectors):
        section = drift.template_section(template, sel)
        assert section != whole and len(section) < len(whole) / 2, f"{sel} is not found in report.html"
