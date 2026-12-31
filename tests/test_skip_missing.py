"""`skip_missing`: a list of usual places, where the ones a machine does not have are not a gap."""

from __future__ import annotations

import pytest

from keycensus.collectors import build

from .conftest import source


@pytest.mark.parametrize("kind", ["files", "crypto-libs"])
def test_missing_paths_are_a_gap_unless_told_to_skip_them(kind, tmp_path):
    here, gone = str(tmp_path), str(tmp_path / "gone")

    def run(*paths, **opt):
        r = build(source("s", kind, paths=list(paths), **opt)).run()
        assert r.error is None
        return r.status

    assert run(here, gone) == "partial"
    assert run(here, gone, skip_missing=False) == "partial"
    assert run(here, gone, skip_missing=True) == "complete"
    assert run(gone, skip_missing=True) == "partial"  # nothing was looked at: never an all-clear
