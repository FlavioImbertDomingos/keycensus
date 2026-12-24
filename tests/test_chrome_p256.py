"""Chrome 164's distrust of ECDSA P-256 CA keys (2027-03-15): the CCADB-derived list, chains walked through the
inventory and through what a TLS server sends, public versus private CAs, and the dated severity."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import sys
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from keycensus.analysis import chrome_p256
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors.tls_endpoint import TlsCollector
from keycensus.collectors.x509util import certificate_fields
from keycensus.model import CryptoAsset

from .conftest import source

TODAY = dt.date(2026, 12, 5)
NOW = dt.datetime(2026, 12, 5, tzinfo=dt.UTC)
DATA = chrome_p256.data()
WE1 = next(e for e in DATA["p256_cas"] if e["name"] == "WE1")
P256_ROOT = next(e for e in DATA["p256_cas"] if e["type"] == "root")
P256_SKIS = {e["ski"] for e in DATA["p256_cas"]}
TRUSTED_NOT_P256 = next(s for s in DATA["trusted_skis"]["chrome"] if s not in P256_SKIS)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(cn, key, issuer_key, *, issuer_cn="Issuer", ca=False, aki=None, ski=True, days=200):
    b = (
        x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer_cn)).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )  # fmt: skip
    if ski:
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    if aki is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier(bytes.fromhex(aki), None, None), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def asset(c, src="files", **extra):
    f = certificate_fields(c)
    f["extra"].update(extra)
    return CryptoAsset(source=src, source_type="pem", native_id=f["fingerprint_sha256"], location="/etc/ssl/x.pem",
                       **f)  # fmt: skip


def chrome(assets, today=TODAY, policy=None):
    return [f for f in evaluate(assets, policy or Policy.default(), today=today) if f.rule_id == "chrome-p256-ca"]


def p256():
    return ec.generate_private_key(ec.SECP256R1())


def test_the_list_comes_from_ccadb_and_matches_the_announcement():
    assert DATA["enforcement"] == "2027-03-15" and DATA["chrome_version"] == 164
    assert len(DATA["p256_cas"]) > 300 and {e["type"] for e in DATA["p256_cas"]} == {"root", "intermediate"}
    assert all(len(e["ski"]) == 40 for e in DATA["p256_cas"])
    assert all(len(e["spki_sha256"]) == 64 for e in DATA["p256_cas"] if e["key_from"] != "ccadb")
    assert WE1["owner"] == "Google Trust Services LLC" and WE1["key_from"] == "certificate"
    for prog in DATA["programs"]:
        assert {e["ski"] for e in DATA["p256_cas"] if prog in e["programs"]} <= set(DATA["trusted_skis"][prog])
    assert chrome_p256.listed(spki_sha256=WE1["spki_sha256"])["name"] == "WE1"


def test_a_certificate_issued_by_a_listed_p256_ca_is_found_and_graded_up_on_the_date():
    leaf = asset(cert("shop.example.com", p256(), p256(), aki=WE1["ski"]))
    [f] = chrome([leaf])
    assert f.severity == "high" and "WE1 (Google Trust Services LLC)" in f.detail and "2027-03-15" in f.title
    assert f.policy == "default@2026.12.24" and DATA["announcement"] in f.references
    [g] = chrome([leaf], today=dt.date(2027, 3, 15))
    assert g.severity == "critical"


def test_a_leaf_that_expires_before_the_date_is_still_flagged_for_its_renewal():
    leaf = asset(cert("short.example.com", p256(), p256(), aki=WE1["ski"], days=30))
    [f] = chrome([leaf])
    assert "before that date, but a renewal from the same CA will be affected" in f.detail


def test_the_walk_goes_through_inventory_intermediates_to_a_p256_root():
    inter_key = ec.generate_private_key(ec.SECP384R1())
    inter = cert("Example P-384 Issuing CA", inter_key, p256(), ca=True, aki=P256_ROOT["ski"])
    leaf = cert("api.example.com", rsa.generate_private_key(65537, 2048), inter_key,
                aki=x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()).digest.hex())  # fmt: skip
    found = chrome([asset(inter), asset(leaf)])
    assert [f.asset_name for f in found] == ["api.example.com"] and P256_ROOT["name"] in found[0].detail


def test_private_p256_chains_are_outside_chromes_rule():
    root_key, inter_key = p256(), p256()
    root = cert("Corp Root", root_key, root_key, issuer_cn="Corp Root", ca=True)
    root_ski = x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()).digest.hex()
    inter = cert("Corp Issuing", inter_key, root_key, issuer_cn="Corp Root", ca=True, aki=root_ski)
    leaf = cert("intranet.corp", p256(), inter_key, issuer_cn="Corp Issuing",
                aki=x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()).digest.hex())  # fmt: skip
    assert chrome([asset(root), asset(inter), asset(leaf)]) == []


def test_a_new_public_p256_ca_not_on_the_list_is_caught_from_the_inventory():
    inter_key = p256()
    inter = cert("Brand New ECC CA", inter_key, p256(), ca=True, aki=TRUSTED_NOT_P256)
    leaf = cert("new.example.com", p256(), inter_key,
                aki=x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()).digest.hex())  # fmt: skip
    found = {f.asset_name: f for f in chrome([asset(inter), asset(leaf)])}
    assert set(found) == {"Brand New ECC CA", "new.example.com"}
    assert "issued under a publicly trusted CA" in found["new.example.com"].detail
    assert "Stop deploying this CA certificate" in found["Brand New ECC CA"].remediation


def test_p384_and_rsa_chains_under_trusted_roots_are_fine():
    leaf = asset(cert("ok.example.com", p256(), p256(), aki=TRUSTED_NOT_P256))
    assert chrome([leaf]) == []


def test_the_rule_can_be_turned_off():
    leaf = asset(cert("shop.example.com", p256(), p256(), aki=WE1["ski"]))
    off = Policy({"name": "x", "rules": {"chrome-p256-ca": {"enabled": False}}})
    assert chrome([leaf], policy=off) == []


@pytest.fixture
def chain_server(tmp_path):
    """A TLS server sending leaf + a P-256 intermediate issued under a Chrome-trusted (non-P-256) CA."""
    inter_key, leaf_key = p256(), p256()
    inter = cert("Served ECC CA", inter_key, p256(), ca=True, aki=TRUSTED_NOT_P256)
    leaf = cert("localhost", leaf_key, inter_key, issuer_cn="Served ECC CA",
                aki=x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key()).digest.hex())  # fmt: skip
    (tmp_path / "c.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM)
                                     + inter.public_bytes(serialization.Encoding.PEM))  # fmt: skip
    (tmp_path / "k.pem").write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(tmp_path / "c.pem"), str(tmp_path / "k.pem"))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(10)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


@pytest.mark.skipif(sys.version_info < (3, 13), reason="the served chain needs Python 3.13")
def test_the_chain_a_tls_server_sends_is_inventoried_and_checked(chain_server):
    res = TlsCollector(source("edge", "tls", endpoints=[f"127.0.0.1:{chain_server}"], timeout=3,
                              probe_legacy=False, probe_pqc=False)).run()  # fmt: skip
    certs = [a for a in res.assets if a.kind == "certificate"]
    leaf = next(a for a in certs if not a.extra.get("is_ca"))
    inter = next(a for a in certs if a.extra.get("is_ca"))
    assert inter.name == "Served ECC CA" and inter.curve == "P-256"
    assert inter.extra["served_chain_of"] == leaf.fingerprint_sha256 and inter.extra["chain_position"] == 1
    found = chrome(res.assets)
    assert [f.asset_name for f in found] == ["localhost"]  # on the server's certificate, not on the intermediate


def test_without_the_served_chain_older_pythons_still_see_the_leaf(chain_server, monkeypatch):
    monkeypatch.delattr(ssl.SSLSocket, "get_unverified_chain", raising=False)
    res = TlsCollector(source("edge", "tls", endpoints=[f"127.0.0.1:{chain_server}"], timeout=3,
                              probe_legacy=False, probe_pqc=False)).run()  # fmt: skip
    assert [a.name for a in res.assets if a.kind == "certificate"] == ["localhost"]


# --------------------------------------------------------------------- every root program, on a list we control
@pytest.fixture
def fake_list(monkeypatch):
    """Replace the CCADB list with CAs whose root programs the test chooses."""

    def install(cas, trusted):
        d = {"as_of": "2026-12-22", "announcement": DATA["announcement"], "programs": list(chrome_p256.PROGRAMS),
             "p256_cas": cas, "trusted_skis": trusted}  # fmt: skip
        monkeypatch.setattr(chrome_p256, "data", lambda: d)
        chrome_p256._index.cache_clear()

    yield install
    chrome_p256._index.cache_clear()


def _ski(key):
    return x509.SubjectKeyIdentifier.from_public_key(key.public_key()).digest.hex()


def _entry(name, key, kind, programs, issuer=None):
    return {"ski": _ski(key), "name": name, "owner": "Example Trust", "type": kind, "programs": programs,
            "spki_sha256": None, "key_from": "certificate", "issuer_skis": [issuer] if issuer else []}  # fmt: skip


ALL = ["chrome", "microsoft", "mozilla", "apple"]


def test_a_p256_root_in_microsofts_program_breaks_windows_first(fake_list):
    root = p256()
    fake_list([_entry("Example ECC Root", root, "root", ["chrome", "microsoft"])],
              {p: [_ski(root)] for p in ["chrome", "microsoft"]})  # fmt: skip
    leaf = asset(cert("www.example.com", rsa.generate_private_key(65537, 2048), root, aki=_ski(root)))
    [f] = chrome([leaf], today=dt.date(2026, 12, 22))
    assert f.title == ("Chain no longer trusted: Windows on 2027-02-23; Chrome and Edge (and WebView2 apps) on "
                       "2027-03-15")  # fmt: skip
    assert f.severity == "high" and chrome_p256.EDGE_BLOG in f.references and "rebuild it" not in f.detail
    assert chrome([leaf], today=dt.date(2027, 2, 23))[0].severity == "critical"


def test_a_p256_intermediate_is_not_a_windows_root_problem(fake_list):
    rsa_root, inter = rsa.generate_private_key(65537, 2048), p256()
    fake_list([_entry("Example ECC Issuing", inter, "intermediate", ["microsoft", "mozilla", "apple"],
                      issuer=_ski(rsa_root))],
              {p: [_ski(rsa_root), _ski(inter)] for p in ["microsoft", "mozilla", "apple"]})  # fmt: skip
    leaf = asset(cert("shop.example.com", p256(), inter, aki=_ski(inter)))
    [f] = chrome([leaf], today=dt.date(2026, 12, 22))
    assert f.title == ("Chain no longer trusted: Edge (and WebView2 apps), Firefox and Apple (Safari, iOS and macOS "
                       "apps) on 2027-03-15")  # fmt: skip
    assert "Windows" not in f.title and "Chrome" not in f.title
    assert chrome([leaf], today=dt.date(2027, 2, 23))[0].severity == "high"


def test_the_walk_continues_through_the_list_to_a_p256_root_above(fake_list):
    root, inter = p256(), p256()
    fake_list([_entry("Example ECC Root", root, "root", ALL),
               _entry("Example ECC Issuing", inter, "intermediate", ["chrome"], issuer=_ski(root))],
              {p: [_ski(root), _ski(inter)] for p in ALL})  # fmt: skip
    leaf = asset(cert("api.example.com", p256(), inter, aki=_ski(inter)))
    [f] = chrome([leaf], today=dt.date(2026, 12, 22))
    assert f.title.startswith("Chain no longer trusted: Windows on 2027-02-23; Chrome, Edge")
    assert "Example ECC Issuing (Example Trust)" in f.detail and "Above it, Example ECC Root also has" in f.detail


def test_a_root_in_the_windows_store_counts_what_chains_to_it(fake_list):
    root = p256()
    fake_list([_entry("Example ECC Root", root, "root", ["microsoft"])], {"microsoft": [_ski(root)]})
    root_cert = cert("Example ECC Root", root, root, issuer_cn="Example ECC Root", ca=True)
    in_store = asset(root_cert, src="win", store="LocalMachine\\Root")
    in_store.source_type = "windows-certstore"
    leaf = asset(cert("intranet.example.com", p256(), root, aki=_ski(root)))
    found = {f.asset_name: f for f in chrome([in_store, leaf], today=dt.date(2026, 12, 22))}
    assert found["Example ECC Root"].title == ("P-256 root no longer trusted: Windows on 2027-02-23; Edge (and "
                                               "WebView2 apps) on 2027-03-15")  # fmt: skip
    assert "1 certificate(s) in this inventory chain to it" in found["Example ECC Root"].detail


def test_a_private_p256_root_in_a_windows_root_store_is_reported_apart():
    key = p256()
    root_cert = cert("Corp ECC Root", key, key, issuer_cn="Corp ECC Root", ca=True)
    in_store = asset(root_cert, src="win", store="LocalMachine\\Root")
    in_store.source_type = "windows-certstore"
    in_file = asset(root_cert)
    found = [f for f in evaluate([in_store, in_file], Policy.default(), today=TODAY)
             if f.rule_id in ("chrome-p256-ca", "p256-private-root")]  # fmt: skip
    assert [(f.rule_id, f.severity, f.source) for f in found] == [("p256-private-root", "info", "win")]
    assert "Group Policy" in found[0].detail


def test_a_list_built_for_chrome_only_says_so():
    if set(DATA["programs"]) >= set(chrome_p256.PROGRAMS):
        pytest.skip("the list already carries every root program")
    leaf = asset(cert("shop.example.com", p256(), p256(), aki=WE1["ski"]))
    [f] = chrome([leaf])
    assert "rebuild it with packaging/chrome/update_p256_cas.py" in f.detail


def test_the_schedule_reads_as_a_sentence():
    w, c, e = chrome_p256.CLIENTS[0], chrome_p256.CLIENTS[1], chrome_p256.CLIENTS[2]
    assert chrome_p256.schedule([c]) == "Chrome on 2027-03-15"
    assert chrome_p256.schedule([w, c, e]) == ("Windows on 2027-02-23; Chrome and Edge (and WebView2 apps) on "
                                               "2027-03-15")  # fmt: skip
