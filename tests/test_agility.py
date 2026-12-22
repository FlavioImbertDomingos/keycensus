"""Crypto-agility per application: where each code call's algorithm comes from, counted per repository and
per application, and shown in the migration plan, its text form and the report."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

from click.testing import CliRunner

from keycensus.analysis import agility
from keycensus.analysis.migration import plan, render_text
from keycensus.cli import main
from keycensus.collectors import build
from keycensus.exporters import html_report
from keycensus.model import Application, Inventory, SourceResult

from .conftest import source

HARD = """import hashlib
ALG = "md5"


def token(data):
    return hashlib.md5(data).hexdigest()


def legacy(data):
    return hashlib.new(ALG, data)
"""
CONFIGURED = """import hashlib
import os

DIGEST = os.environ.get("TOKEN_DIGEST", "sha256")


def token(data):
    return hashlib.new(DIGEST, data)


def other(data):
    return hashlib.new(os.getenv("OTHER_DIGEST"), data)


def unknown(data, pick):
    return hashlib.new(pick(), data)
"""


def _scan(tmp_path, files: dict[str, dict[str, str]]):
    sources = []
    for repo, content in files.items():
        root = tmp_path / repo
        for rel, text in content.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
        col = build(source(repo, "code", paths=[str(root)]))
        res = col.run()
        assert res.error is None
        sources.append(res)
    return Inventory(generated_at=datetime(2026, 12, 22, tzinfo=UTC), sources=sources)


def test_origins_are_counted_per_repository(tmp_path):
    inv = _scan(tmp_path, {"billing": {"app.py": HARD, "tests/test_app.py": "import hashlib\nhashlib.md5(b'')\n"},
                           "portal": {"app.py": CONFIGURED}})  # fmt: skip
    repos = agility.by_repository(inv)
    assert repos[str(tmp_path / "billing")] == {"code": 1, "constant": 1, "configuration": 0, "unknown": 0}
    assert repos[str(tmp_path / "portal")] == {"code": 0, "constant": 0, "configuration": 2, "unknown": 1}
    unresolved = {r["line"]: r for r in next(s for s in inv.sources if s.name == "portal").coverage.unresolved}
    assert unresolved[8]["from"] == 'DIGEST = os.environ.get("TOKEN_DIGEST", "sha256")'
    assert unresolved[16]["origin"] == "unknown"


def test_the_verdicts():
    assert agility.summary({"code": 3, "constant": 1})["verdict"] == "code change"
    assert agility.summary({"configuration": 2, "unknown": 1})["verdict"] == "configuration change"
    s = agility.summary({"code": 1, "configuration": 3})
    assert s["verdict"] == "mostly configuration" and s["configurable_share"] == 0.75
    assert agility.summary({"unknown": 2})["verdict"] == "not known"
    assert agility.summary({}) is None


def _with_apps(inv):
    by_repo: dict[str, list[str]] = {}
    for a in inv.assets:
        by_repo.setdefault(a.source, []).append(a.id)
    inv.applications = [
        Application(name="billing", owner="billing-team", asset_ids=by_repo.get("billing", [])),
        Application(name="portal", owner="web-team", asset_ids=by_repo.get("portal", [])),
    ]
    return inv


def test_the_migration_plan_shows_it_per_application(tmp_path):
    portal = CONFIGURED + "\n\ndef old(data):\n    return hashlib.sha1(data)\n"
    inv = _with_apps(_scan(tmp_path, {"billing": {"app.py": HARD}, "portal": {"app.py": portal}}))
    rows = {r["application"]: r for r in plan(inv, today=date(2026, 12, 22))["applications"]}
    assert rows["billing"]["agility"]["verdict"] == "code change"
    assert rows["portal"]["agility"]["verdict"] == "mostly configuration"
    assert rows["portal"]["agility"]["by_origin"] == {"code": 1, "constant": 0, "configuration": 2, "unknown": 1}
    text = render_text(plan(inv, today=date(2026, 12, 22)))
    assert "algorithms in its code: code change to swap (every algorithm is set in the code)" in text
    html = html_report.render(inv)
    assert "Algorithm swap" in html and "mostly configuration" in html


def test_pqc_plan_json_from_a_saved_inventory(tmp_path):
    inv = _with_apps(_scan(tmp_path, {"billing": {"app.py": HARD}}))
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inv.to_dict(), default=str))
    r = CliRunner().invoke(main, ["pqc-plan", "-i", str(path), "-f", "json"])
    assert r.exit_code == 0, r.output
    row = json.loads(r.output)["applications"][0]
    assert row["agility"]["calls"] == 2 and row["agility"]["repositories"] == [str(tmp_path / "billing")]


def test_an_application_without_code_has_none():
    inv = Inventory(generated_at=datetime(2026, 12, 22, tzinfo=UTC), sources=[SourceResult(name="x", type="t")])
    inv.applications = [Application(name="hsm-only")]
    assert agility.for_applications(inv) == {}
