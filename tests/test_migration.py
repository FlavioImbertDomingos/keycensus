"""Risk-based post-quantum migration order per application (Mosca's X + Y > Z)."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

import pytest
from click.testing import CliRunner

from keycensus.analysis.migration import plan, render_text
from keycensus.cli import main
from keycensus.exporters import html_report
from keycensus.linking import LinkingError, load_applications
from keycensus.mcp_server import InventoryStore, Server
from keycensus.model import KIND_CERTIFICATE, KIND_KEY, KIND_PROTOCOL, Application, Inventory, SourceResult

from .conftest import make_asset

TODAY = date(2026, 12, 17)


def _inv(risk_pay=None, risk_auth=None):
    assets = [
        make_asset(name="pan-kek", native_id="1", kind=KIND_KEY, algorithm="RSA", key_size=2048,
                   key_type="private-key", purposes=["decrypt", "unwrap"], source="x", source_type="pkcs11"),
        make_asset(name="pay.example.com:443", native_id="2", kind=KIND_PROTOCOL, protocol="TLS",
                   protocol_version="TLSv1.3", key_exchange="x25519", source="x", source_type="ct"),
        make_asset(name="jwt", native_id="3", kind=KIND_KEY, algorithm="EC", curve="P-256", key_size=256,
                   key_type="private-key", purposes=["sign"], source="x", source_type="aws-kms"),
        make_asset(name="new.example.com:443", native_id="4", kind=KIND_PROTOCOL, protocol="TLS",
                   protocol_version="TLSv1.3", key_exchange="X25519MLKEM768", source="x", source_type="tls"),
        make_asset(name="stray", native_id="5", kind=KIND_CERTIFICATE, algorithm="RSA", key_size=2048, source="x"),
    ]  # fmt: skip
    inv = Inventory(generated_at=datetime(2026, 12, 17, tzinfo=UTC), sources=[SourceResult(name="x", type="t",
                    assets=assets)], policy_name="default")  # fmt: skip
    inv.applications = [
        Application(name="payments-api", owner="payments-team", pci_scope=True, risk=risk_pay or {},
                    asset_ids=[assets[0].id, assets[1].id, assets[3].id]),
        Application(name="auth-service", owner="identity", risk=risk_auth or {}, asset_ids=[assets[2].id]),
    ]  # fmt: skip
    return inv


def test_mosca_ranking_and_reasons():
    p = plan(_inv(), today=TODAY)
    assert p["z_years"] == 6.0 and p["crqc_year"] == 2032 and p["unassigned_vulnerable"] == 1
    pay, auth = p["applications"]
    assert (pay["application"], pay["rank"], pay["classification"]) == ("payments-api", 1, "pci")
    assert pay["mosca"] == {"x": 7.0, "y": 2.0, "z": 6.0, "at_risk": True, "margin_years": -3.0, "applies": True}
    assert pay["late_for_nist"] and pay["nist_disallowed_after"] == "2027-12-31"  # x25519, a two-year move
    assert not pay["late_for_2030"]
    assert pay["priority"] == "start now" and pay["exposure"] == "internet"  # seen in CT logs
    assert pay["effort"] == "medium"  # an HSM key makes a small move medium
    assert pay["key_establishment"] == 2 and pay["already_post_quantum"] == 1 and pay["replacement"] == "supported"
    assert "classification" in pay["assumed"] and "pci data (assumed: declare risk.classification)" in pay["why"]
    assert auth["mosca"]["applies"] is False and auth["priority"] == "later" and not auth["late_for_nist"]
    assert "no key establishment to harvest" in render_text(p)


def test_declared_risk_and_a_nearer_quantum_computer():
    p = plan(_inv({"classification": "Cardholder", "confidential_years": 10, "exposure": "internet"}), today=TODAY)
    pay = p["applications"][0]
    assert pay["mosca"]["at_risk"] and pay["priority"] == "start now" and "harvest now" in pay["why"][0]
    assert "classification" not in pay["assumed"] and pay["classification"] == "pci"
    late = plan(_inv({"migration_years": 5}), today=TODAY)["applications"][0]
    assert late["late_for_2030"] and late["priority"] == "start now"
    assert plan(_inv(), today=TODAY, crqc_year=2030)["applications"][0]["mosca"]["at_risk"]


def test_risk_block_is_checked():
    with pytest.raises(LinkingError, match="unknown key"):
        load_applications([{"name": "a", "risk": {"clasification": "pci"}}])
    with pytest.raises(LinkingError, match="number of years"):
        load_applications([{"name": "a", "risk": {"confidential_years": "long"}}])
    (a,) = load_applications([{"name": "a", "risk": {"confidential_years": "7", "replacement": "planned"}}])
    assert a.risk == {"confidential_years": 7.0, "replacement": "planned"}


def test_cli_report_and_mcp(tmp_path):
    inv = _inv({"classification": "pci"})
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inv.to_dict(), default=str))
    r = CliRunner().invoke(main, ["pqc-plan", "-i", str(path)])
    assert r.exit_code == 0 and " 1. payments-api  [start now]" in r.output, r.output
    r = CliRunner().invoke(main, ["pqc-plan", "-i", str(path), "--crqc-year", "2030", "-f", "json"])
    assert json.loads(r.output)["applications"][0]["priority"] == "start now"
    assert "Migration order by application" in html_report.render(inv)
    srv = Server(InventoryStore(path))
    res = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "pqc_plan", "arguments": {"by": "application"}}})  # fmt: skip
    body = json.loads(res["result"]["content"][0]["text"])
    assert body["applications"][0]["application"] == "payments-api"
