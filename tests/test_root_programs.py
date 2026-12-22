"""The P-256 list builder (every root program from CCADB), the triage date for chains Windows rejects first,
and `tls13-not-offered`."""

from __future__ import annotations

import base64
import csv
import datetime as dt
import io
import json
import runpy
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from keycensus.analysis.policy import Policy, evaluate
from keycensus.model import KIND_PROTOCOL, CryptoAsset
from keycensus.triage import plan_for

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 12, 22, tzinfo=dt.UTC)


def _cert(cn, key, signer, ca=True, aki=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=1))
         .not_valid_after(NOW + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))  # fmt: skip
    if aki:
        b = b.add_extension(x509.AuthorityKeyIdentifier(bytes.fromhex(aki), None, None), critical=False)
    return b.sign(signer, hashes.SHA256())


def _ski(c):
    return c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def _row(c, name, kind, statuses, alg=""):
    aki = c.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier if kind != "Root" \
        else None  # fmt: skip
    row = {"CA Owner": "Example Trust", "Certificate Name": name, "Subordinate CA Owner": "",
           "Certificate Record Type": "Root Certificate" if kind == "Root" else "Intermediate Certificate",
           "Revocation Status": "Not Revoked", "Valid To (GMT)": "2036.01.01",
           "Subject Key Identifier": base64.b64encode(_ski(c)).decode(),
           "Authority Key Identifier": base64.b64encode(aki).decode() if aki else "",
           "SHA-256 Fingerprint": c.fingerprint(hashes.SHA256()).hex().upper(),
           "Public Key Algorithm": alg}  # fmt: skip
    for prog in ("Chrome", "Microsoft", "Mozilla", "Apple"):
        row[f"{prog} Status"] = statuses.get(prog, "Not Included")
    return row


def _csv(rows):
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
    return out.getvalue().encode()


def test_the_list_builder_records_every_program(monkeypatch, capsys):
    win_key, rsa_key, inter_key, hidden_key = ec.generate_private_key(ec.SECP256R1()), \
        rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1()), \
        ec.generate_private_key(ec.SECP256R1())  # fmt: skip
    win_root = _cert("Windows-only ECC Root", win_key, win_key)
    rsa_root = _cert("Everyone RSA Root", rsa_key, rsa_key)
    inter = _cert("Apple and Chrome ECC CA", inter_key, rsa_key, aki=_ski(rsa_root).hex())
    hidden = _cert("Key only in CCADB", hidden_key, rsa_key, aki=_ski(rsa_root).hex())
    all_in = {"Chrome": "Included", "Microsoft": "Included", "Mozilla": "Included", "Apple": "Included"}
    records = [
        _row(win_root, "Windows-only ECC Root", "Root", {"Microsoft": "NotBefore"}),
        _row(rsa_root, "Everyone RSA Root", "Root", all_in),
        _row(inter, "Apple and Chrome ECC CA", "Intermediate", {"Chrome": "Trusted", "Apple": "Trusted"}),
        _row(hidden, "Key only in CCADB", "Intermediate", {"Mozilla": "Trusted"}, alg="EC secp256r1"),
    ]
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    replies = {
        "AllCertificateRecordsCSVFormatv4": _csv(records),
        "PublicAllIntermediateCertsWithPEMCSV": _csv([{"PEM Info": "'" + pem(inter) + "'"}]),
        "root_store.certs": base64.b64encode(pem(rsa_root).encode()),
        "IncludedCACertificateReportPEMCSV": _csv([{"PEM Info": "'" + pem(rsa_root) + "'"}]),
        "ctlogs.dev": b"certificate_sha256,spki_sha256\n",
    }

    def get(url):
        if "MSFT" in url:
            raise OSError("not reachable in this test")
        for k, v in replies.items():
            if k in url:
                return v
        raise AssertionError(url)

    mod = runpy.run_path(str(ROOT / "packaging" / "chrome" / "update_p256_cas.py"))
    mod["main"].__globals__["get"] = get
    # the Windows-only root's certificate is in no PEM report here: CCADB's key column must not invent it
    mod["main"]()
    out, err = capsys.readouterr()
    d = json.loads(out)
    by_name = {e["name"]: e for e in d["p256_cas"]}
    assert set(by_name) == {"Apple and Chrome ECC CA", "Key only in CCADB"}
    assert by_name["Apple and Chrome ECC CA"]["programs"] == ["chrome", "apple"]
    assert by_name["Key only in CCADB"]["key_from"] == "ccadb" and by_name["Key only in CCADB"]["programs"] == [
        "mozilla"]  # fmt: skip
    assert d["programs"] == ["chrome", "microsoft", "mozilla", "apple"]
    assert _ski(win_root).hex() in d["trusted_skis"]["microsoft"]
    assert _ski(win_root).hex() not in d["trusted_skis"]["chrome"]
    assert "skipped" in err and "by program" in err and "no P-256 root in Microsoft's program" in err


def test_triage_dates_a_chain_windows_rejects_on_its_own_date():
    title = "Chain no longer trusted: Windows on 2027-02-23; Chrome and Edge (and WebView2 apps) on 2027-03-15"
    inv = {"scanned_at": "2026-12-22T00:00:00Z", "assets": [{"id": "a1", "name": "www.example.com",
           "kind": "certificate", "source": "s"}],
           "findings": [{"rule_id": "chrome-p256-ca", "severity": "medium", "title": title, "detail": "",
                         "remediation": "", "asset_id": "a1", "asset_name": "www.example.com", "source": "s",
                         "controls": [], "verified": True}]}  # fmt: skip
    assert plan_for(inv, "a1")["due"] == {"date": "2027-02-23", "why": "Windows stops trusting P-256 CA keys"}
    inv["findings"][0]["title"] = "Chain no longer trusted: Chrome on 2027-03-15"
    assert plan_for(inv, "a1")["due"]["date"] == "2027-03-15"


def _tls(version, **extra):
    return CryptoAsset(source="t", source_type="tls", kind=KIND_PROTOCOL, name="www.example.com:443",
                       native_id="www.example.com:443", protocol="TLS", protocol_version=version,
                       cipher_suites=["TLS_AES_128_GCM_SHA256"], extra=extra)  # fmt: skip


@pytest.mark.parametrize(("version", "extra", "expected"), [
    ("TLSv1.2", {}, True),
    ("TLSv1.3", {}, False),
    ("TLSv1.2", {"client_offered_tls13": False}, False),
])  # fmt: skip
def test_tls13_not_offered(version, extra, expected):
    found = [f for f in evaluate([_tls(version, **extra)], Policy.default()) if f.rule_id == "tls13-not-offered"]
    assert bool(found) is expected
    if found:
        assert found[0].severity == "info" and "X25519MLKEM768" in found[0].detail
