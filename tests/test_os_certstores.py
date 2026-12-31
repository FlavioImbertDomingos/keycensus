"""keychain and windows-certstore: parsing recorded command output, keys behind certificates, fix owners."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from keycensus.analysis import fix_owner
from keycensus.collectors import keychain, windows_certstore
from keycensus.collectors.keychain import KeychainCollector, parse_identities
from keycensus.collectors.windows_certstore import (
    DEFAULT_STORES,
    WindowsCertStoreCollector,
    exportable,
    hardware,
    script,
)

from .conftest import make_cert, pem, source

REPO = Path(__file__).resolve().parent.parent

_, ROOT = make_cert("Apple Root CA", ca=True)
_, MDM = make_cert("Acme MDM CA", ca=True)
_, DEV = make_cert("Developer ID Application: Acme", key=ec.generate_private_key(ec.SECP256R1()))


def _sha1(cert) -> str:
    return hashlib.sha1(cert.public_bytes(Encoding.DER), usedforsecurity=False).hexdigest().upper()


def _find_certificate(*certs) -> bytes:
    out = b""
    for c in certs:
        out += f"SHA-256 hash: {'0' * 64}\nSHA-1 hash: {_sha1(c)}\n".encode() + pem(c)
    return out


# ---------------------------------------------------------------- macOS keychain
class FakeSecurity:
    def __init__(self, tmp_path: Path):
        self.files = {}
        for name, certs in (("roots", [ROOT]), ("system", [MDM]), ("login", [DEV])):
            path = tmp_path / f"{name}.keychain"
            path.write_bytes(b"kych")
            self.files[str(path)] = certs

    def __call__(self, argv, **kw):
        cmd, path = argv[1], argv[-1]
        certs = self.files[path]
        if cmd == "find-certificate":
            return subprocess.CompletedProcess(argv, 0, _find_certificate(*certs), b"")
        idents = "".join(f'  {i + 1}) {_sha1(c)} "{c.subject.rfc4514_string()[3:]}"\n'
                         for i, c in enumerate(certs) if c is DEV)  # fmt: skip
        out = f"Policy: X509 Basic\n  Matching identities\n{idents}     {idents.count(')')} identities found\n"
        return subprocess.CompletedProcess(argv, 0, out.encode(), b"")


def test_parse_identities():
    out = "  1) 3F2A" + "0" * 36 + ' "Developer ID Application: Acme (TEAM)"\n     1 valid identities found\n'
    assert parse_identities(out) == {"3F2A" + "0" * 36: "Developer ID Application: Acme (TEAM)"}


def test_keychain(tmp_path, monkeypatch):
    fake = FakeSecurity(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/security")
    monkeypatch.setattr(subprocess, "run", fake)
    paths = list(fake.files)
    c = KeychainCollector(source("mac", "keychain", keychains=[*paths, "missing-name"]))
    assets = c.collect()
    names = sorted((a.kind, a.name) for a in assets)
    assert names == [("certificate", "Acme MDM CA"), ("certificate", "Apple Root CA"),
                     ("certificate", "Developer ID Application: Acme"),
                     ("key", "Developer ID Application: Acme (private key)")]  # fmt: skip
    key = next(a for a in assets if a.kind == "key")
    cert = next(a for a in assets if a.name == "Developer ID Application: Acme")
    assert key.public_key_sha256 == cert.public_key_sha256 and key.curve == cert.curve
    cov = c.coverage.to_dict()["scopes"]["keychains"]
    assert cov["scanned"] == 3 and [g["kind"] for g in cov["gaps"]] == ["unavailable"]


def test_keychain_off_macos(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    c = KeychainCollector(source("mac", "keychain"))
    assert c.collect() == []
    assert len(c.coverage.to_dict()["scopes"]["keychains"]["gaps"]) == len(keychain.DEFAULT)


def test_keychain_fix_owner(tmp_path, monkeypatch):
    fake = FakeSecurity(tmp_path)
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/security")
    monkeypatch.setattr(subprocess, "run", fake)
    assets = KeychainCollector(source("mac", "keychain", keychains=list(fake.files))).collect()
    for a in assets:  # the real paths, as security reports them
        a.location = {"Apple Root CA": keychain.NAMED["system-roots"], "Acme MDM CA": keychain.NAMED["system"]}.get(
            a.name, a.location
        )
    who = {a.name: fix_owner.classify(a)[0] for a in assets}
    assert who["Apple Root CA"] == "os-vendor"
    assert who["Acme MDM CA"] == "you"
    assert who["Developer ID Application: Acme"] == "you"


# ---------------------------------------------------------------- Windows certificate store
def _row(store, cert, **kw):
    return {"store": store, "der": base64.b64encode(cert.public_bytes(Encoding.DER)).decode(), "has_key": False,
            "provider": None, "export": None, "key_error": None, "friendly": None, **kw}  # fmt: skip


ROWS = [
    _row("LocalMachine\\My", DEV, has_key=True, provider="Microsoft Software Key Storage Provider",
         export="AllowExport, AllowPlaintextExport", friendly="web01"),
    _row("LocalMachine\\My", MDM, has_key=True, provider="Microsoft Platform Crypto Provider", export="None"),
    _row("LocalMachine\\Root", ROOT),
    _row("LocalMachine\\Root", MDM),
    {"store": "LocalMachine\\WebHosting", "error": "Cannot find path 'Cert:\\LocalMachine\\WebHosting'"},
]  # fmt: skip


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_windows_from_file(tmp_path, encoding):
    path = tmp_path / "certstore.json"
    path.write_bytes(json.dumps(ROWS).encode(encoding))
    c = WindowsCertStoreCollector(source("win", "windows-certstore", from_file=str(path),
                                         stores=["LocalMachine\\My", "LocalMachine\\Root",
                                                 "LocalMachine\\WebHosting"]))  # fmt: skip
    assets = c.collect()
    keys = {a.name: a for a in assets if a.kind == "key"}
    soft = keys["Developer ID Application: Acme (private key)"]
    tpm = keys["Acme MDM CA (private key)"]
    assert (soft.exportable, soft.hardware_backed) == (True, False)
    assert (tpm.exportable, tpm.hardware_backed) == (False, True)
    assert len([a for a in assets if a.kind == "certificate"]) == 4
    cov = c.coverage.to_dict()["scopes"]["stores"]
    assert cov["scanned"] == 2 and [g["kind"] for g in cov["gaps"]] == ["unavailable"]
    who = {(a.location, a.name): fix_owner.classify(a)[0] for a in assets if a.kind == "certificate"}
    assert who[("Cert:\\LocalMachine\\Root", "Apple Root CA")] == "os-vendor"
    assert who[("Cert:\\LocalMachine\\Root", "Acme MDM CA")] == "you"


def test_windows_runs_powershell(monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, json.dumps(ROWS[0]).encode(), b"")  # one row: not a list

    monkeypatch.setattr(shutil, "which", lambda n: "C:\\Windows\\powershell.exe" if n == "powershell" else None)
    monkeypatch.setattr(subprocess, "run", run)
    assets = WindowsCertStoreCollector(source("win", "windows-certstore", stores=["LocalMachine\\My"])).collect()
    assert len(assets) == 2
    assert "'LocalMachine\\My'" in seen["argv"][-1] and "-NonInteractive" in seen["argv"]


def test_windows_without_powershell(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    c = WindowsCertStoreCollector(source("win", "windows-certstore"))
    assert c.collect() == []
    assert len(c.coverage.to_dict()["scopes"]["stores"]["gaps"]) == len(DEFAULT_STORES)


@pytest.mark.parametrize(
    "policy,want", [("AllowExport, AllowPlaintextExport", True), ("AllowArchiving", False), ("None", False),
                    ("True", True), ("False", False), (None, None)])  # fmt: skip
def test_exportable(policy, want):
    assert exportable(policy) is want


@pytest.mark.parametrize(
    "provider,want",
    [("Microsoft Platform Crypto Provider", True), ("Microsoft Smart Card Key Storage Provider", True),
     ("SafeNet Key Storage Provider", True), ("Microsoft Software Key Storage Provider", False),
     ("Microsoft Enhanced RSA and AES Cryptographic Provider", False), ("Something Else", None),
     (None, None)])  # fmt: skip
def test_hardware(provider, want):
    assert hardware(provider) is want


def test_shipped_script_is_current():
    text = (REPO / "deploy" / "windows" / "certstore.ps1").read_text()
    assert text.endswith(script(DEFAULT_STORES))
    assert windows_certstore.SCRIPT.count("Get-ChildItem") == 1 and "Export-" not in windows_certstore.SCRIPT


def test_serial_not_positive_is_recorded_without_warnings(tmp_path):
    import datetime as dt

    from cryptography import x509 as cx
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    import keycensus  # noqa: F401  (installs the warning filter)
    from keycensus.collectors.x509util import certificate_fields

    key = ec.generate_private_key(ec.SECP256R1())
    name = cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "old root")])
    now = dt.datetime.now(dt.UTC)
    cert = (cx.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .sign(key, hashes.SHA256()))  # fmt: skip
    der = bytearray(cert.public_bytes(Encoding.DER))
    i = der.find(b"\x02\x01\x01")  # the serial INTEGER 1 -> 0
    der[i + 2] = 0
    zero = cx.load_der_x509_certificate(bytes(der))
    assert certificate_fields(zero)["extra"]["serial_not_positive"] is True
    assert "serial_not_positive" not in certificate_fields(cert)["extra"]
    # pytest resets warning filters per test, so check the CLI's behaviour in a fresh interpreter
    import sys

    (tmp_path / "zero.der").write_bytes(bytes(der))
    path = str(tmp_path / "zero.der")
    code = (
        "import keycensus\nfrom cryptography import x509\nfrom keycensus.collectors.x509util import "
        f"certificate_fields\ncertificate_fields(x509.load_der_x509_certificate(open({path!r}, 'rb').read()))"
    )
    res = subprocess.run([sys.executable, "-W", "default", "-c", code], capture_output=True, text=True, check=True)
    assert "serial number" not in res.stderr


def test_offline_allows_local_host_sources():
    from keycensus.config import Config, SourceConfig
    from keycensus.offline import problems

    ok = Config(
        sources=[
            SourceConfig("k", "keychain"),
            SourceConfig("w", "windows-certstore", {"from_file": "x"}),
            SourceConfig("l", "crypto-libs", {"paths": ["/usr/lib"], "image_archives": ["a.tar"]}),
        ]
    )
    assert problems(ok) == []
    bad = Config(sources=[SourceConfig("l", "crypto-libs", {"images": ["ghcr.io/acme/api:1"]})])
    assert "image_archives" in problems(bad)[0]


def _root_with_malformed_policy(cn="Old Public Root"):
    """A CA certificate whose policy notice is a VisibleString holding a (c) sign, which the type does not allow:
    some old public roots in the Windows store are like this, and `cert.extensions` raises for every extension."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    def tlv(tag, body):
        return bytes([tag, len(body)]) + body

    notice = tlv(0x30, tlv(0x06, bytes.fromhex("2b06010505070202")) + tlv(0x30, tlv(0x1A, b"\xa9 1999 Example Inc.")))
    policies = tlv(0x30, tlv(0x30, tlv(0x06, bytes.fromhex("2a0304")) + tlv(0x30, notice)))
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    usage = dict.fromkeys(
        ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
         "encipher_only", "decipher_only"), False)  # fmt: skip
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("2.5.29.32"), policies), critical=False)
        .add_extension(x509.KeyUsage(key_cert_sign=True, crl_sign=True, **usage), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )


def test_a_malformed_extension_hides_neither_the_certificate_nor_the_store(tmp_path):
    bad = _root_with_malformed_policy()
    with pytest.raises(ValueError):
        list(bad.extensions)
    _, good = make_cert("good")
    f = tmp_path / "store.json"
    f.write_text(json.dumps([_row("LocalMachine\\Root", bad), _row("LocalMachine\\Root", good)]))
    c = WindowsCertStoreCollector(source("w", "windows-certstore", stores=["LocalMachine\\Root"], from_file=str(f)))
    r = c.run()
    assert r.error is None
    a = {x.name: x for x in r.assets}
    assert set(a) == {"Old Public Root", "good"}
    old = a["Old Public Root"]
    assert old.extra["is_ca"] is True and old.purposes == ["sign"] and old.extra["ski"]
    assert old.extra["unreadable_extensions"] == 1
    assert old.fingerprint_sha256 == hashlib.sha256(bad.public_bytes(Encoding.DER)).hexdigest()
    assert "unreadable_extensions" not in a["good"].extra


def test_a_certificate_that_cannot_be_described_is_a_gap_not_a_failed_store(tmp_path, monkeypatch):
    _, one = make_cert("one")
    _, two = make_cert("two")
    real = windows_certstore.certificate_fields

    def fields(cert):
        if cert == one:
            raise ValueError("malformed")
        return real(cert)

    monkeypatch.setattr(windows_certstore, "certificate_fields", fields)
    f = tmp_path / "store.json"
    f.write_text(json.dumps([_row("LocalMachine\\My", one), _row("LocalMachine\\My", two)]))
    r = WindowsCertStoreCollector(source("w", "windows-certstore", stores=["LocalMachine\\My"], from_file=str(f))).run()
    assert [x.name for x in r.assets] == ["two"] and r.error is None
    assert r.coverage.to_dict()["scopes"]["certificates"]["gaps"]
