"""The Grafana dashboard: the committed JSON is what grafana/build_dashboard.py writes, every metric it queries
is one keycensus exports, and every table query asks for the table format (one row per series)."""

import json
import re
import runpy
from pathlib import Path

from prometheus_client import CollectorRegistry, generate_latest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.exporters.prometheus import InventoryCollector
from keycensus.model import Inventory, utcnow

from .conftest import make_asset, source

ROOT = Path(__file__).parent.parent
BUILDER = ROOT / "grafana" / "build_dashboard.py"
JSON = ROOT / "grafana" / "dashboards" / "keycensus.json"


def _dashboard() -> dict:
    return runpy.run_path(str(BUILDER), run_name="build")["dashboard"]


def _panels(d):
    return [p for p in d["panels"] if p["type"] != "row"]


def test_committed_json_is_what_the_builder_writes():
    assert json.loads(JSON.read_text()) == _dashboard(), "run: python grafana/build_dashboard.py"


def _atalla_result():
    """A two-unit fleet that disagrees, a pending MFK and a stored key that fails on one unit."""
    from keycensus.model import SourceResult

    def unit(hsm, cd, **extra):
        return make_asset(source="auth-prod", source_type="atalla", native_id=f"AT1K-{hsm}:mfk", name=f"MFK {cd}",
                          algorithm="3DES", key_type="secret-key", hardware_backed=True,
                          extra={"hsm": hsm, "serial": f"AT1K-{hsm}", "product": "AT1000", "software": "1.40",
                                 "check_digits": cd, "self_test": "PASS", **extra})  # fmt: skip

    assets = [
        unit("phx-01", "08D7B4", matches_ceremony=True),
        unit("dal-01", "C3D41F", matches_ceremony=False, fleet_mismatch=["phx-01 (08D7B4)"], self_test="FAIL"),
        make_asset(source="auth-prod", source_type="atalla", native_id="AT1K-phx-01:pmfk", key_type="secret-key",
                   extra={"hsm": "phx-01", "check_digits": "5E6F70", "pending": True}),
        make_asset(source="auth-prod", source_type="atalla", native_id="akb:zpk-visa", name="zpk-visa",
                   key_type="secret-key", extra={"usage": "PIN encryption key", "not_reconciled": ["dal-01"],
                   "reconcile": {"phx-01": {"status": "ok"}, "dal-01": {"status": "rejected"}}}),
        make_asset(source="auth-prod", source_type="atalla", native_id="akb:mak", name="mak", key_type="secret-key",
                   extra={"usage": "MAC key"}),
    ]  # fmt: skip
    return SourceResult(name="auth-prod", type="atalla", assets=assets)


def _exported(inv):
    col = InventoryCollector()
    col.inventory = inv
    col.record_changes([])
    reg = CollectorRegistry()
    reg.register(col)
    return generate_latest(reg).decode()


def test_payment_hsm_metrics():
    text = _exported(Inventory(generated_at=utcnow(), sources=[_atalla_result()]))
    assert 'keycensus_hsm_mfk_info{check_digits="08D7B4",hsm="phx-01",pending_check_digits="5E6F70"' in text
    assert 'keycensus_hsm_mfk_matches_fleet{hsm="dal-01",source="auth-prod"} 0.0' in text
    assert 'keycensus_hsm_mfk_matches_fleet{hsm="phx-01",source="auth-prod"} 1.0' in text
    assert 'keycensus_hsm_mfk_matches_ceremony{hsm="dal-01",source="auth-prod"} 0.0' in text
    assert 'keycensus_hsm_pending_mfk_loaded{hsm="phx-01",source="auth-prod"} 1.0' in text
    assert 'keycensus_hsm_pending_mfk_loaded{hsm="dal-01",source="auth-prod"} 0.0' in text
    assert 'keycensus_hsm_self_test_ok{hsm="dal-01",source="auth-prod"} 0.0' in text
    assert 'keycensus_hsm_working_keys{reconciled="no",source="auth-prod",usage="PIN encryption key"} 1.0' in text
    assert 'keycensus_hsm_working_keys{reconciled="unknown",source="auth-prod",usage="MAC key"} 1.0' in text
    assert ('keycensus_hsm_working_key_reconciled{hsm="dal-01",key="zpk-visa",source="auth-prod",status="rejected",'
            'usage="PIN encryption key"} 0.0') in text  # fmt: skip
    assert "keycensus_hsm_" not in _exported(Inventory(generated_at=utcnow(), sources=[]))


def test_every_metric_the_dashboard_queries_is_exported(cert_dir):
    res = build(source("certs", "files", paths=[str(cert_dir)])).run()
    inv = Inventory(generated_at=utcnow(), sources=[res, _atalla_result()])
    inv.findings = evaluate(inv.assets, Policy.default())
    col = InventoryCollector()
    col.inventory = inv
    col.record_changes([])
    reg = CollectorRegistry()
    reg.register(col)
    exported = set(re.findall(r"^# TYPE (keycensus_\w+) (\w+)", generate_latest(reg).decode(), re.M))
    names = {n for n, _ in exported} | {f"{n}_total" for n, t in exported if t == "counter"}
    # only exported when applications, audit logs or a policy pack are part of the scan
    optional = {"keycensus_application_assets", "keycensus_application_worst_finding", "keycensus_assets_unlinked",
                "keycensus_assets_usage_covered", "keycensus_assets_not_used",
                "keycensus_policy_review_overdue"}  # fmt: skip
    queried = set()
    for p in _panels(_dashboard()):
        for t in p["targets"]:
            queried |= set(re.findall(r"keycensus_\w+", t["expr"]))
    missing = queried - names - optional
    assert not missing, missing
    source_text = (ROOT / "keycensus" / "exporters" / "prometheus.py").read_text()
    for name in optional & queried:  # emitted only in some cases: the name must at least be in the exporter
        suffix = name.removeprefix("keycensus_")
        assert f'f"{{NS}}_{suffix}"' in source_text or f'("{suffix}",' in source_text, name


def test_tables_ask_for_one_row_per_series_and_the_layout_does_not_overlap():
    d = _dashboard()
    for p in _panels(d):
        if p["type"] == "table":
            assert all(t.get("format") == "table" and t.get("instant") for t in p["targets"]), p["title"]
    cells = set()
    for p in d["panels"]:
        g = p["gridPos"]
        assert g["x"] + g["w"] <= 24, p["title"]
        for x in range(g["x"], g["x"] + g["w"]):
            for y in range(g["y"], g["y"] + g["h"]):
                assert (x, y) not in cells, f"{p['title']} overlaps at {(x, y)}"
                cells.add((x, y))
    assert d["time"]["from"] == "now-24h"
    assert [v["name"] for v in d["templating"]["list"]] == ["source"]
