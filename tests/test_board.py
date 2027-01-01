"""The one-page board summary and the vendor list behind it."""

import json
from datetime import date

import pytest
from click.testing import CliRunner

from keycensus import board, vendors
from keycensus.analysis.policy import Policy
from keycensus.cli import main
from keycensus.config import Config
from keycensus.exporters import render_format
from keycensus.model import CryptoAsset, SourceResult
from keycensus.scanner import finish

DAY = date(2027, 1, 4)


def key(name, algorithm="RSA", size=2048, **kw):
    return CryptoAsset(source="hsm", source_type="pkcs11", kind="key", name=name, native_id=name, algorithm=algorithm,
                       key_size=size, **kw)  # fmt: skip


def inventory(*assets, **source):
    return finish(Config(sources=[]), Policy.default(), [SourceResult("hsm", "pkcs11", list(assets), **source)])


def listed(tmp_path, text):
    p = tmp_path / "vendors.yml"
    p.write_text(text)
    return vendors.load(p)


def row(tmp_path, body, assets=(), today=DAY, top=""):
    vs = listed(tmp_path, f"{top}\nvendors:\n  - {{name: Acme, {body}}}\n")
    return vendors.assess(vs.vendors[0], list(assets), today, vs)


@pytest.mark.parametrize(("body", "status"), [
    ("owner: Ana", "not-asked"),
    ("asked: 2026-12-20, replace_months: 6", "waiting"),
    ("asked: 2026-12-05, replace_months: 6", "escalate"),  # 30 days
    ("asked: 2026-11-05, replace_months: 6", "silent"),  # 60 days
    ("asked: 2027-01-03, replace_months: 18", "silent"),  # a day old, but a replacement had to start already
    ("asked: 2027-01-03, notice: 2027-01-04, replace_months: 1", "silent"),  # the contract notice is today
    ("asked: 2026-12-01, answered: 2026-12-02, can_change: no", "cannot"),
    ("asked: 2026-12-01, answered: 2026-12-02, can_change: yes", "no-date"),
    ("asked: 2026-12-01, answered: 2026-12-02, can_change: yes, committed: 2027-12-31", "on-track"),
    ("asked: 2026-12-01, answered: 2026-12-02, can_change: yes, committed: 2028-01-01", "late"),
])  # fmt: skip
def test_status(tmp_path, body, status):
    r = row(tmp_path, body + ", devices: 7")
    assert r["status"] == status
    assert r["unknown"] == (7 if status in vendors.UNKNOWN else 0)


def test_the_earlier_of_the_two_dates_is_the_deadline(tmp_path):
    r = row(tmp_path, "notice: 2027-06-30, replace_months: 12")  # 12 months before 31 Dec 2027
    assert (r["start_replacing"], r["deadline"], r["deadline_is"]) == ("2026-12-31", "2026-12-31", "start replacing")
    r = row(tmp_path, "notice: 2027-06-30, replace_months: 1")
    assert (r["start_replacing"], r["deadline"], r["deadline_is"]) == ("2027-11-30", "2027-06-30", "contract notice")
    assert vendors.months_before(date(2028, 3, 31), 1) == date(2028, 2, 29)


def test_the_date_comes_from_what_the_scan_found(tmp_path):
    rsa, p256 = key("pay-rsa"), key("pay-ec", "EC", 256, curve="P-256")
    assert row(tmp_path, "covers: [pay-rsa]", [rsa, p256])["need_by"] == "2032-12-31"
    r = row(tmp_path, "covers: ['PAY-*']", [rsa, p256])
    assert r["need_by"] == "2027-12-31" and r["found"] == 2
    assert row(tmp_path, "covers: ['PAY-*'], need_by: 2029-01-01", [p256])["need_by"] == "2029-01-01"


@pytest.mark.parametrize(("text", "error"), [
    ("vendors: [{owner: Ana}]", "needs a name"),
    ("vendors: [{name: A, asked: soon}]", "must be a date"),
    ("vendors: [{name: A, onwer: Ana}]", "unknown field"),
    ("vendors: [{name: A, answered: 2027-01-01}]", "needs can_change"),
    ("vendors: [{name: A, can_change: yes}]", "needs the date of the answer"),
    ("vendors: [{name: A, can_change: maybe}]", "yes or no"),
    ("vendors: [{name: A, answered: 2027-01-01, can_change: no, committed: 2027-02-01}]", "can_change: yes"),
    ("vendors: [{name: A, devices: -1}]", "whole number"),
    ("vendors: [{name: A}, {name: a}]", "listed twice"),
    ("vendors: {name: A}", "'vendors' list"),
    ("escalate_after_days: 90\nvendors: []", "must not be less"),
])  # fmt: skip
def test_a_mistake_in_the_file_is_named(tmp_path, text, error):
    with pytest.raises(vendors.VendorError, match=error):
        listed(tmp_path, text)


def test_unknown_is_a_number_of_its_own():
    dsa = key("old", "DSA", 2048)
    inv = inventory(key("blob", "unknown", None), key("sign", "EC", 256, curve="P-256"), dsa)
    b = board.build(inv, None, DAY)
    assert b["unknown"]["total"] == b["unknown"]["no_algorithm"] == 1 and b["immediate"] == 1
    assert b["small_curves"]["total"] == b["small_curves"]["yours"] == 1
    assert any("without delay" in d for d in b["decide"])


def test_a_missed_source_is_said_and_never_counted_as_fine():
    b = board.build(inventory(key("k"), error="access denied"), None, DAY)
    assert b["unknown"]["sources_missed"] == ["hsm"] and any("Give the scan access" in d for d in b["decide"])
    assert "Not fully scanned, so not counted: hsm" in board.render_html(b)


def test_the_page_says_when_the_number_does_not_go_down(tmp_path):
    inv_path, out = tmp_path / "inventory.json", tmp_path / "board"
    inv_path.write_text(render_format("json", inventory(key("blob", "unknown", None))))
    (tmp_path / "vendors.yml").write_text("vendors: [{name: '<b>Acme</b>', asked: 2027-01-02, replace_months: 1}]\n")

    def run(day):
        return CliRunner().invoke(main, ["board", "-i", str(inv_path), "--vendors", str(tmp_path / "vendors.yml"),
                                         "-o", str(out), "--as-of", day])  # fmt: skip

    first = run("2027-01-04")
    assert (
        first.exit_code == 0
        and "We don't know yet: 2\n" in first.output
        and "at least 1 of the 1 device in the vendor list" in first.output
    )
    run("2027-01-04")  # twice in a day is one line of history
    second = run("2027-02-01")
    assert "(was 2 on 2027-01-04)" in second.output and "has not gone down since 2027-01-04" in second.output
    assert [h["date"] for h in json.loads((out / "board.json").read_text())["history"]] == ["2027-01-04", "2027-02-01"]
    html = (out / "board.html").read_text()
    assert "&lt;b&gt;Acme" in html and "<b>Acme" not in html and "Is it going down?" in html
    assert "already has numbers" in run("2027-01-15").output  # an older date would drop the newer line
    (out / "board.json").write_text("{}")
    assert run("2027-03-01").exit_code == 1 and (out / "board.json").read_text() == "{}"


def test_a_passed_deadline_says_why(tmp_path):
    vs = listed(tmp_path, "vendors: [{name: Relay, devices: 340, asked: 2026-11-02, replace_months: 18}, "
                          "{name: HSM, devices: 4, answered: 2026-12-01, can_change: yes, "
                          "committed: 2027-09-30}]")  # fmt: skip
    b = board.build(inventory(key("k")), vs, DAY)
    assert b["unknown"]["text"].startswith("340 of the 344 devices")
    r = b["vendors"][0]
    assert r["passed"] and r["deadline_why"] == "to start replacing: it takes 18 months and is needed by 2027-12-31"
    html = board.render_html(b)
    assert "30 Jun 2026, passed" in html and "needed by 31 Dec 2027" in html and "are minimums" in html


def test_an_assistant_gets_the_same_numbers(tmp_path):
    from keycensus.mcp_server import InventoryStore, Server

    (tmp_path / "inventory.json").write_text(render_format("json", inventory(key("blob", "unknown", None))))
    store = InventoryStore(tmp_path / "inventory.json")

    def ask():
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "board_summary", "arguments": {}}}
        return Server(store).handle(msg)["result"]

    got = json.loads(ask()["content"][0]["text"])
    assert got["unknown"]["total"] == 1 and "vendors are missing" in got["next"]
    store.vendors = tmp_path / "vendors.yml"
    store.vendors.write_text("vendors: [{name: Acme, devices: 5}]")
    assert json.loads(ask()["content"][0]["text"])["unknown"]["total"] == 6
    store.vendors.write_text("vendors: [{devices: 5}]")
    assert ask()["isError"] and "needs a name" in ask()["content"][0]["text"]
