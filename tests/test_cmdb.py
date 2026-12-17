"""Owners from a ServiceNow CMDB export, and the report's link helper."""

from __future__ import annotations

import html
import json
import re

import pytest
import yaml
from click.testing import CliRunner

from keycensus.analysis.policy import Policy
from keycensus.cli import main
from keycensus.cmdb import CmdbError, apply, read
from keycensus.exporters import html_report
from keycensus.linking import apply as link_apply
from keycensus.model import Inventory, SourceResult, utcnow

from .conftest import make_asset

CSV = """name,number,owned_by,support_group,host_name,u_cloud_account
Payments API,APM0001,Dana Reyes,payments-team,"pay.example.com, api.example.com",111122223333
Reporting,APM0002,,reporting-team,reports.example.com,
Shared Edge,APM0003,Lee Wong,,api.example.com,
"""


def _inv():
    assets = [
        make_asset(name="pay.example.com:443", native_id="pay.example.com:443", kind="protocol", source="edge",
                   location="pay.example.com:443"),
        make_asset(name="reports.example.com", native_id="c1", kind="certificate", source="certs",
                   subject="CN=reports.example.com", extra={"sans": ["reports.example.com"]}),
        make_asset(name="api.example.com:443", native_id="api.example.com:443", kind="protocol", source="edge",
                   location="api.example.com:443"),
        make_asset(name="payments-cmk", native_id="arn:aws:kms:eu-west-1:111122223333:key/abc", kind="key",
                   source="aws", key_type="secret-key"),
        make_asset(name="ledger-key", native_id="ledger", kind="key", source="vault", key_type="secret-key",
                   tags={"app": "apm0002"}),
        make_asset(name="orphan", native_id="o", kind="key", source="files", key_type="private-key"),
    ]  # fmt: skip
    return Inventory(generated_at=utcnow(), sources=[SourceResult(name="x", type="pem", assets=assets)],
                     policy_name="default")  # fmt: skip


@pytest.fixture
def export(tmp_path):
    p = tmp_path / "cmdb.csv"
    p.write_text(CSV)
    return p


def test_read_csv_and_servicenow_json(export, tmp_path):
    rows = read(export)
    assert [(r.name, r.owner, r.ids, r.hosts) for r in rows][:2] == [
        ("Payments API", "Dana Reyes", ["APM0001"], ["pay.example.com", "api.example.com"]),
        ("Reporting", "reporting-team", ["APM0002"], ["reports.example.com"])]  # fmt: skip
    j = tmp_path / "cmdb.json"
    j.write_text(json.dumps({"result": [{"name": {"display_value": "Payments API", "value": "x"},
                                         "owned_by": {"display_value": "Dana Reyes", "value": "6816f79c"},
                                         "fqdn": "pay.example.com"}]}))  # fmt: skip
    (r,) = read(j)
    assert (r.name, r.owner, r.hosts) == ("Payments API", "Dana Reyes", ["pay.example.com"])
    assert read(export, {"owner": "support_group"})[0].owner == "payments-team"
    with pytest.raises(CmdbError):
        read(export, {"colour": ["x"]})


def test_match_by_hostname_account_and_tag_and_never_pick_an_ambiguous_one(export):
    inv = _inv()
    s = apply(inv, {"file": str(export)})
    by = {a.name: a.applications for a in inv.assets}
    assert by["pay.example.com:443"] == ["Payments API"]
    assert by["reports.example.com"] == ["Reporting"]
    assert by["payments-cmk"] == ["Payments API"]  # account 111122223333 in the ARN
    assert by["ledger-key"] == ["Reporting"]  # tag app=apm0002 (case-insensitive)
    assert by["api.example.com:443"] == []  # two rows claim it: left for a person
    assert (s["matched"], s["ambiguous"], s["unmatched"]) == (4, 1, 1)
    amb = s["ambiguous_assets"][0]
    assert [c["application"] for c in amb["candidates"]] == ["Payments API", "Shared Edge"]
    assert amb["candidates"][0]["why"] == ["hostname api.example.com"]
    assert s["unmatched_assets"] == [{"asset_id": inv.assets[5].id, "name": "orphan", "kind": "key",
                                      "source": "files"}]  # fmt: skip
    apps = {a.name: a for a in inv.applications}
    assert apps["Payments API"].owner == "Dana Reyes" and apps["Reporting"].owner == "reporting-team"
    assert apps["Payments API"].matches[inv.assets[0].id] == ["cmdb:hostname pay.example.com"]


def test_scan_link_and_report(export, tmp_path, cert_dir):
    cfg = tmp_path / "keycensus.yml"
    cfg.write_text(f"sources:\n  - name: certs\n    type: pem\n    paths: [{cert_dir}]\n"
                   f"cmdb:\n  file: {export.name}\n")  # fmt: skip
    out = tmp_path / "out"
    r = CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(out)])
    assert "cmdb:     3 applications;" in r.output, r.output
    d = json.loads((out / "inventory.json").read_text())
    assert d["cmdb"]["rows"] == 3 and d["cmdb"]["unmatched"] > 0
    page = (out / "report.html").read_text()
    assert "Owners from the CMDB" in page and "Link an asset to its application" in page
    assert Inventory.from_dict(d).cmdb == d["cmdb"]

    bad = tmp_path / "bad.yml"
    bad.write_text(f"sources:\n  - name: certs\n    type: pem\n    paths: [{cert_dir}]\ncmdb:\n  file: nope.csv\n")
    r = CliRunner().invoke(main, ["scan", "-c", str(bad), "-o", str(tmp_path / "o2")])
    d = json.loads((tmp_path / "o2" / "inventory.json").read_text())
    assert "cannot read" in d["cmdb"]["error"]


def test_the_link_helper_entry_clears_the_unlinked_finding():
    inv = _inv()
    p = Policy.default()
    link_apply(inv, [{"name": "other", "uses": [{"source": "nothing"}]}], p)
    target = next(a for a in inv.assets if a.name == "orphan")
    assert any(f.rule_id == "unlinked-asset" and f.asset_id == target.id for f in inv.findings)

    page = html_report.render(inv)
    templates = [html.unescape(t) for t in re.findall(r'data-template="([^"]*)"', page)]
    tpl = next(t for t in templates if target.id in t)
    entry = tpl.replace("__APP__", json.dumps('payments "core"')).replace("__OWNER__", json.dumps("Dana: team"))
    loaded = yaml.safe_load(entry)["applications"]
    assert loaded[0]["name"] == 'payments "core"' and loaded[0]["owner"] == "Dana: team"

    link_apply(inv, [{"name": "other", "uses": [{"source": "nothing"}]}, *loaded], p)
    assert target.applications == ['payments "core"']
    assert not any(f.rule_id == "unlinked-asset" and f.asset_id == target.id for f in inv.findings)
