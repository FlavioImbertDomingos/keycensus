"""The plain-language executive summary: calm when nothing is wrong, never calm because nothing was checked."""

from __future__ import annotations

import re

import pytest

from keycensus.analysis.brief import SOURCE_LABELS
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import REGISTRY
from keycensus.exporters.html_report import render
from keycensus.model import KIND_CERTIFICATE, KIND_PROTOCOL, Inventory, SourceResult, utcnow

from .conftest import make_asset


def _inv(assets, *more):
    inv = Inventory(generated_at=utcnow(), sources=[SourceResult(name="t", type="tls", assets=assets), *more])
    inv.findings = evaluate(inv.assets, Policy.default())
    return inv


def _lines(inv):
    return {b["id"]: b for b in inv.executive()["brief"]}


def _cert(name="www", **kw):
    return make_asset(kind=KIND_CERTIFICATE, name=name, native_id=name, **{
        "algorithm": "RSA", "key_size": 2048, "key_type": "public-key", "signature_hash": "SHA256", **kw})  # fmt: skip


def _tls(name, kex):
    return make_asset(kind=KIND_PROTOCOL, name=name, native_id=name, protocol="TLS", key_exchange=kex)


def _website():
    return [_cert(), _cert("ca", extra={"is_ca": True}), _cert("root", extra={"is_ca": True}),
            _tls("www:443", "X25519MLKEM768")]  # fmt: skip


def test_a_healthy_website_is_calm():
    inv = _inv(_website())
    b = _lines(inv)
    assert b["now"]["title"] == "Nothing needs fixing today" and b["now"]["tone"] == "good"
    assert (
        "The one key or certificate found uses RSA" in b["plan"]["text"]
        and "2 CA certificates are" in b["plan"]["text"]
    )
    assert b["traffic"]["title"] == "Already done"
    assert b["coverage"]["text"] == "The one source scanned in full."
    html = render(inv)
    section = html[html.index('id="executive-summary"') :]
    section = section[: section.index("</section>")]
    assert "%" not in section and "tone-bad" not in section


def test_a_failed_source_is_named_in_plain_words():
    ct = SourceResult(name="my-ct", type="ct", error="gave up after retries (HTTP 429)")
    b = _lines(_inv(_website(), ct))
    assert b["now"]["title"] == "Nothing needs fixing today in what was scanned" and b["now"]["tone"] == "neutral"
    assert b["coverage"]["title"] == "Not checked"
    assert b["coverage"]["text"] == ("public certificate logs (my-ct): the service's request limit was reached. "
                                     "This report is incomplete.")  # fmt: skip


def test_a_scan_that_failed_is_not_an_all_clear():
    inv = Inventory(generated_at=utcnow(), sources=[SourceResult(name="v", type="vault", error="HTTP 403")])
    b = _lines(inv)
    assert b["now"]["title"] == "Nothing could be checked" and b["now"]["tone"] == "attention"
    assert "HashiCorp Vault (v): access was denied" in b["coverage"]["text"]


def test_an_empty_scan_is_not_an_all_clear():
    assert _lines(_inv([]))["now"]["title"] == "Nothing was found"


def test_critical_and_high_come_first_and_are_red():
    old = utcnow().replace(year=2020)
    inv = _inv([_cert("gone", expires=old), _cert("gone-too", expires=old), _cert("short", key_size=1024)])
    now = _lines(inv)["now"]
    assert now["tone"] == "bad" and now["title"] == "3 problems to fix now"
    assert now["text"].startswith("2 critical and 1 high. Most serious: Certificate has EXPIRED (gone, and 1 more")
    html = render(inv)
    assert 'class="exec tone-bad"' in html and html.count('class="brief tone-bad') == 1  # only the first line is red


def test_quantum_findings_do_not_set_the_tone():
    key = make_asset(name="wrap", algorithm="RSA", key_size=3072, key_type="private-key", purposes=["wrap"],
                     created=utcnow())  # fmt: skip
    inv = _inv([key, _tls("a:443", "x25519")])
    assert {f.severity for f in inv.findings} >= {"medium"}
    b = _lines(inv)
    assert b["now"]["title"] == "Nothing needs fixing today"
    assert "apart from the quantum planning below" in b["now"]["text"]
    assert "Start with the one that encrypts" in b["plan"]["text"]
    assert b["traffic"]["title"] == "Plan first"


@pytest.mark.parametrize(
    ("kex", "title"),
    [(["X25519MLKEM768", "x25519"], "Partly done"), (["x25519", "x25519"], "Plan first"), ([None], "Traffic")],
)
def test_traffic(kex, title):
    b = _lines(_inv([_tls(f"h{i}:443", k) for i, k in enumerate(kex)]))
    assert b["traffic"]["title"] == title


def test_every_source_type_has_a_plain_name():
    assert set(REGISTRY) <= set(SOURCE_LABELS)


def test_lines_are_sentences():
    for b in _inv(_website()).executive()["brief"]:
        assert b["text"].endswith(".") and not re.search(r"  |\.\.|quantum-vulnerable|hybrid", b["text"])
