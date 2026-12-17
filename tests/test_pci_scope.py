"""PCI DSS scope: what carries PAN (4.2.1.1, 12.3.3), and what nobody tagged."""

from __future__ import annotations

import json

from click.testing import CliRunner

from keycensus.analysis.pci_scope import compute, declared
from keycensus.cli import main
from keycensus.collectors import build
from keycensus.exporters import html_report
from keycensus.linking import load_applications
from keycensus.mcp_server import InventoryStore, Server
from keycensus.model import Inventory

from .conftest import source


def test_sources_and_endpoints_are_tagged_in_or_out():
    edge = build(source("edge", "tls", endpoints=["pay.example.com:443"], pci_scope_endpoints=["pay.example.com:*"]))
    assert edge.asset(kind="protocol", name="pay.example.com:443", native_id="x",
                      location="pay.example.com:443").tags["pci_scope"] == "in"  # fmt: skip
    assert "pci_scope" not in edge.asset(kind="protocol", name="www.example.com:443", native_id="y",
                                         location="www.example.com:443").tags  # fmt: skip
    hsm = build(source("luna", "pem", paths=["/nonexistent"], pci_scope=True))
    assert hsm.asset(kind="key", name="k", native_id="k").tags == {"pci_scope": "in"}
    web = build(source("marketing", "pem", paths=["/nonexistent"], pci_scope=False, tags={"site": "phx"}))
    assert web.asset(kind="key", name="k", native_id="k").tags == {"site": "phx", "pci_scope": "out"}


def _a(aid, kind, tag=None, apps=(), **kw):
    return {"id": aid, "name": aid, "kind": kind, "source": kw.pop("source", "s"), "applications": list(apps),
            "tags": {"pci_scope": tag} if tag else {}, **kw}  # fmt: skip


def test_scope_lists_keys_certificates_protocols_and_counts_the_untagged():
    d = {
        "assets": [
            _a(
                "cert",
                "certificate",
                "in",
                display_algorithm="RSA-2048",
                location="pay:443",
                expires="2027-01-01T00:00:00Z",
                extra={"is_ca": False},
            ),
            _a(
                "pay:443",
                "protocol",
                "in",
                location="pay:443",
                protocol="TLS",
                protocol_version="TLSv1.3",
                cipher_suites=["TLS_AES_256_GCM_SHA384"],
                key_exchange="X25519MLKEM768",
            ),
            _a("pan-kek", "key", None, apps=["payments-api"], display_algorithm="AES-256", purposes=["wrap"]),
            _a("www:443", "protocol", "out", location="www:443"),
            _a("ldap:389", "protocol", None, location="ldap:389", extra={"starttls": "ldap"}),
            _a("md5", "algorithm", "in", display_algorithm="MD5", purposes=["digest"], location="/src/pay"),
        ],
        "applications": [{"name": "payments-api", "pci_scope": True}],
        "findings": [{"asset_id": "cert", "severity": "info"}, {"asset_id": "md5", "severity": "medium"}],
    }
    s = compute(d)
    assert (s["in_scope"], s["out_of_scope"], s["untagged"]) == (4, 1, 1)
    assert [r["name"] for r in s["keys_and_certificates"]] == ["cert", "pan-kek"]
    kek = s["keys_and_certificates"][1]
    assert kek["purpose"] == "wrap" and kek["applications"] == ["payments-api"]
    assert s["keys_and_certificates"][0]["purpose"] == "server or client certificate"
    assert s["keys_and_certificates"][0]["worst_finding"] is None  # info findings do not count
    proto = {r["name"]: r for r in s["protocols_and_algorithms"]}
    assert proto["pay:443"]["purpose"] == "TLS server" and proto["pay:443"]["key_exchange"] == "X25519MLKEM768"
    assert proto["md5"]["algorithm"] == "MD5" and proto["md5"]["worst_finding"] == "medium"
    assert s["untagged_endpoints"] == 1 and s["untagged_endpoint_names"] == ["ldap:389"] and not s["complete"]
    assert s["algorithms_in_scope"] == {"AES-256": 1, "RSA-2048": 1}
    assert s["sources"] == {"s": {"in": 4, "out": 1, "untagged": 1}}


def test_nothing_tagged_means_no_scope_section():
    assert not declared({"assets": [_a("x", "key")], "applications": [{"name": "a"}]})
    assert compute({"assets": [_a("x", "key")]}) is None


def test_applications_take_pci_scope():
    apps = load_applications([{"name": "payments-api", "pci_scope": True, "uses": [{"source": "luna"}]},
                              {"name": "site", "pci_scope": "yes"}])  # fmt: skip
    assert [a.pci_scope for a in apps] == [True, None]


def test_scan_report_inventory_and_mcp(cert_dir, tmp_path):
    cfg = tmp_path / "keycensus.yml"
    cfg.write_text(f"""sources:
  - name: payment-certs
    type: pem
    paths: [{cert_dir}]
    pci_scope: true
  - name: edge
    type: tls
    endpoints: ["127.0.0.1:1"]
    timeout: 1
""")
    out = tmp_path / "out"
    r = CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(out)])
    assert "pci:" in r.output and "1 endpoint(s) not tagged in or out" in r.output, r.output
    d = json.loads((out / "inventory.json").read_text())
    s = d["pci_scope"]
    assert s["in_scope"] > 0 and s["untagged_endpoints"] == 1 and s["complete"] is False
    assert all(r["source"] == "payment-certs" for r in s["keys_and_certificates"])
    html = (out / "report.html").read_text()
    assert "PCI DSS scope" in html and "4.2.1.1 Trusted keys and certificates" in html and "not complete" in html

    inv = Inventory.from_dict(d)
    assert inv.to_dict()["pci_scope"]["in_scope"] == s["in_scope"]
    assert "PCI DSS scope" in html_report.render(inv)

    srv = Server(InventoryStore(out / "inventory.json"))
    res = srv.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "summary", "arguments": {}}}
    )
    summ = json.loads(res["result"]["content"][0]["text"])
    assert summ["pci_scope"]["untagged_endpoints"] == 1
