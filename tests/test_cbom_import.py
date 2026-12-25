"""The cbom source: CycloneDX CBOMs from other tools, and from keycensus itself.

tests/fixtures/cbom/theia-estate.cdx.json.gz is what CBOMkit-theia (PQCA, built from its repository in December
2026) wrote for a folder holding the four certificates in tests/fixtures/cbom/estate/, their private keys, an
Ed25519 key and an OpenSSL configuration: CycloneDX 1.7, with public keys as linked components and signature
algorithms linked to their parts through `dependencies`. The other CBOMs are built in the tests, in the
shapes the CycloneDX examples and IBM's cbomkit use (1.6 `*Ref` links, `securedBy`, a hybrid combiner).
"""

from __future__ import annotations

import gzip
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

from keycensus import identity
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.cbom import algorithm_of, curve_name
from keycensus.exporters import cbom as cbom_out
from keycensus.model import Inventory

from .conftest import source

FIX = Path(__file__).parent / "fixtures"
THEIA = FIX / "cbom" / "theia-estate.cdx.json.gz"


def _import(*paths):
    res = build(source("other-tool", "cbom", paths=[str(p) for p in paths])).run()
    assert res.error is None
    return res


def _write(tmp_path, name, components, spec="1.6", **extra):
    bom = {"bomFormat": "CycloneDX", "specVersion": spec, "serialNumber": "urn:uuid:1", "version": 1,
           "metadata": {"tools": {"components": [{"name": "scanner", "version": "2.1"}]}},
           "components": components, **extra}  # fmt: skip
    p = tmp_path / name
    p.write_text(json.dumps(bom))
    return p


def test_cbomkit_theia_output(tmp_path):
    res = _import(THEIA)
    assets = res.assets
    assert Counter(a.kind for a in assets) == {"certificate": 4, "key": 4, "protocol": 1}
    certs = {a.name: a for a in assets if a.kind == "certificate"}
    ca, web = certs["Lab-VPN-CA"], certs["web.example.test"]
    assert (ca.algorithm, ca.key_size, ca.curve) == ("EC", 256, "P-256")
    assert ca.signature_algorithm == "ecdsa-with-SHA256" and ca.signature_hash == "SHA256" and ca.self_signed
    assert (web.algorithm, web.key_size, web.signature_algorithm) == ("RSA", 2048, "sha256WithRSAEncryption")
    assert web.location == "etc/ssl/web.crt" and web.extra["cbom"]["tool"] == "cbomkit-theia edge"
    keys = {a.location: a for a in assets if a.kind == "key"}
    assert (keys["etc/ssl/client.key"].algorithm, keys["etc/ssl/client.key"].curve) == ("EC", "P-256")
    assert keys["app/signing.pem"].algorithm == "Ed25519" and keys["etc/ssl/server.key"].key_size == 2048
    assert all(k.key_type == "private-key" for k in keys.values())
    proto = next(a for a in assets if a.kind == "protocol")
    assert proto.name == "TLSv1.2 (etc/ssl/openssl.cnf)" and proto.protocol_version == "TLSv1.2"
    assert len(proto.cipher_suites) > 20
    # the signature algorithms, their parts and the cipher suites' algorithms are graded through the
    # certificates and the protocol, so none is an asset of its own
    assert not [a for a in assets if a.kind == "algorithm"]
    found = Counter(f.rule_id for f in evaluate(assets, Policy.default()))
    assert found["quantum-vulnerable"] == 8 and found["cert-self-signed"] == 2


def test_imported_certificates_join_the_ones_keycensus_finds():
    imported = _import(THEIA).assets
    own = build(source("disk", "files", paths=[str(FIX / "cbom" / "estate")])).run().assets
    merged = [g for g in identity.group(imported + own) if len(g.asset_ids) > 1]
    assert sorted(g.name for g in merged) == ["Lab-VPN-CA", "alice", "vpn.lab.test", "web.example.test"]
    assert all({o["source_type"] for o in g.observations} == {"cbom", "files"} for g in merged)


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_keycensus_cbom_reads_back(tmp_path, version):
    srcs = [source("disk", "files", paths=[str(FIX / "cbom" / "estate")]),
            source("code", "code", paths=[str(FIX / "nccoe" / "java")]),
            source("wire", "capture", paths=[str(FIX / "capture")])]  # fmt: skip
    results = [build(s).run() for s in srcs]
    inv = Inventory(generated_at=datetime.now(UTC), sources=results)
    out = tmp_path / f"own-{version}.cdx.json"
    out.write_text(json.dumps(cbom_out.build(inv, version)))
    back = _import(out).assets
    by_id = {a.id: a for a in inv.assets}
    assert len(back) == len(by_id)
    fields = ("kind", "algorithm", "key_size", "curve", "protocol", "key_exchange", "signature_algorithm",
              "signature_hash", "subject", "issuer", "cipher_suites", "hardware_backed")  # fmt: skip
    for b in back:
        a = by_id[b.extra["cbom"]["bom_ref"]]
        assert {f: getattr(b, f) for f in fields} == {f: getattr(a, f) for f in fields}, a.name
        assert b.extra["cbom"]["keycensus_source"] == a.source
    rules = Counter(f.rule_id for f in evaluate(back, Policy.default()))
    assert rules["cleartext-credentials"] == 0  # counts are not in a CBOM; the protocols still are
    assert {a.protocol for a in back if a.kind == "protocol"} >= {"OpenVPN", "WireGuard", "HTTP", "SNMP"}


def test_links_in_the_1_6_shape(tmp_path):
    p = _write(tmp_path, "x.cdx.json", [
        {"type": "cryptographic-asset", "bom-ref": "crt", "name": "www.example.test", "cryptoProperties": {
            "assetType": "certificate", "certificateProperties": {
                "subjectName": "CN = www.example.test", "issuerName": "CN = Issuing CA",
                "notValidBefore": "2026-01-01T00:00:00Z", "notValidAfter": "2027-01-01T00:00:00Z",
                "signatureAlgorithmRef": "sig", "subjectPublicKeyRef": "pub"}}},
        {"type": "cryptographic-asset", "bom-ref": "sig", "name": "SHA1withRSA",
         "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.5",
                              "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "160"}}},
        {"type": "cryptographic-asset", "bom-ref": "pub", "name": "RSA-1024", "cryptoProperties": {
            "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                "type": "public-key", "size": 1024, "algorithmRef": "rsa",
                "securedBy": {"mechanism": "Software", "algorithmRef": "aes"}}}},
        {"type": "cryptographic-asset", "bom-ref": "rsa", "name": "RSA-1024",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}},
        {"type": "cryptographic-asset", "bom-ref": "aes", "name": "AES-256-GCM",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae"}}},
        {"type": "cryptographic-asset", "bom-ref": "hsm-key", "name": "payments-kek", "cryptoProperties": {
            "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                "type": "secret-key", "size": 128, "algorithmRef": "3des", "state": "active",
                "creationDate": "2015-03-01T00:00:00Z", "securedBy": {"mechanism": "HSM"}}}},
        {"type": "cryptographic-asset", "bom-ref": "3des", "name": "3DES",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher"}}},
        {"type": "cryptographic-asset", "bom-ref": "pw", "name": "db-password",
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {"type": "password"}}},
        {"type": "library", "bom-ref": "bc", "name": "bcprov-jdk18on", "version": "1.78",
         "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"},
        {"type": "library", "bom-ref": "log", "name": "log4j-core", "version": "2.24.0"},
    ])  # fmt: skip
    assets = _import(p).assets
    by = {a.kind + ":" + a.name: a for a in assets}
    assert set(by) == {"certificate:www.example.test", "key:payments-kek", "library:bcprov-jdk18on 1.78"}
    cert = by["certificate:www.example.test"]
    assert (cert.algorithm, cert.key_size, cert.signature_algorithm, cert.signature_hash) == (
        "RSA",
        1024,
        "sha1WithRSAEncryption",
        "SHA1",
    )
    kek = by["key:payments-kek"]
    assert (kek.algorithm, kek.hardware_backed, kek.state) == ("3DES", True, "active")
    assert kek.native_id == "urn:uuid:1#hsm-key" and kek.extra["cbom"]["tool"] == "scanner 2.1"
    found = {(f.rule_id, f.asset_name) for f in evaluate(assets, Policy.default())}
    assert ("deprecated-signature-hash", "www.example.test") in found and ("weak-key-size", "www.example.test") in found
    assert ("weak-algorithm", "payments-kek") in found


def test_code_findings_and_tls_groups(tmp_path):
    p = _write(tmp_path, "code.cdx.json", [
        {"type": "cryptographic-asset", "bom-ref": "md5", "name": "MD5", "evidence": {"occurrences": [
            {"location": "src/Hash.java", "line": 7}, {"location": "src/Sign.java", "line": 40}]},
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}},
        {"type": "cryptographic-asset", "bom-ref": "ecb", "name": "AES-128-ECB", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher", "mode": "ecb"}}},
        {"type": "cryptographic-asset", "bom-ref": "hyb", "name": "draft-ietf-tls-hybrid-design-13",
         "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.101.110",
                              "algorithmProperties": {"primitive": "combiner"}}},
        {"type": "cryptographic-asset", "bom-ref": "tls", "name": "TLS",
         "evidence": {"occurrences": [{"location": "src/Tls.java", "line": 21}]},
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
             "type": "tls", "version": "1.3", "cipherSuites": [{"name": "TLS_AES_128_GCM_SHA256",
                                                                "tlsGroups": ["X25519MLKEM768", "x25519"]}]}}},
    ], spec="1.7")  # fmt: skip
    assets = {a.name: a for a in _import(p).assets}
    md5 = assets["MD5"]
    assert md5.kind == "algorithm" and md5.location == "src/Hash.java:7 (+1 more)"
    assert md5.extra["cbom"]["occurrences"] == ["src/Hash.java:7", "src/Sign.java:40"]
    assert assets["AES-128-ECB"].extra["mode"] == "ECB"
    assert assets["draft-ietf-tls-hybrid-design-13"].algorithm == "draft-ietf-tls-hybrid-design-13"
    tls = assets["TLS (src/Tls.java:21)"]
    assert (tls.protocol_version, tls.key_exchange) == ("TLSv1.3", "X25519MLKEM768")
    rules = {(f.rule_id, f.asset_name) for f in evaluate(list(assets.values()), Policy.default())}
    assert {
        ("weak-hash", "MD5"),
        ("weak-cipher-mode", "AES-128-ECB"),
        ("hybrid-key-exchange", "TLS (src/Tls.java:21)"),
    } <= rules


def test_folders_gzip_and_files_that_are_not_cboms(tmp_path):
    good = _write(tmp_path, "a.cdx.json", [{"type": "cryptographic-asset", "bom-ref": "k", "name": "RSA-2048",
        "cryptoProperties": {"assetType": "related-crypto-material",
                             "relatedCryptoMaterialProperties": {"type": "private-key", "size": 2048}}}])  # fmt: skip
    (tmp_path / "sub").mkdir()
    with gzip.open(tmp_path / "sub" / "b.cdx.json.gz", "wt") as fh:
        fh.write(good.read_text())
    (tmp_path / "package.json").write_text('{"name": "not a bom"}')
    res = _import(tmp_path)
    assert len(res.assets) == 2 and res.coverage.scope("files").scanned == 2
    old = _write(tmp_path, "old.json", [], spec="1.5")
    res = _import(old, tmp_path / "gone.json", tmp_path / "package.json")
    gaps = {g["id"].split("/")[-1]: g["reason"] for g in res.coverage.to_dict()["scopes"]["files"]["gaps"]}
    assert "1.6 or 1.7" in gaps["old.json"] and gaps["gone.json"] == "no such path"
    assert "not a CycloneDX" in gaps["package.json"]


def test_names():
    assert curve_name("nist/P-384") == "P-384" and curve_name("secg/secp256r1") == "P-256"
    assert curve_name("x962/prime256v1") == "P-256" and curve_name("brainpoolP256r1") == "brainpoolP256r1"
    for name, family, want in (("ML-DSA-65", None, ("ML-DSA", 65)), ("Kyber768", None, ("ML-KEM", 768)),
                               ("SLH-DSA-SHA2-128s", None, ("SLH-DSA", None)), ("DESede", None, ("3DES", None)),
                               ("Ed448", None, ("Ed448", None)), ("FFDHE-2048", None, ("DH", 2048)),
                               ("SHA-256", "SHA-2", ("SHA-256", None))):  # fmt: skip
        comp = {"name": name, "cryptoProperties": {"assetType": "algorithm",
                                                   "algorithmProperties": {"algorithmFamily": family}}}  # fmt: skip
        got = algorithm_of(comp)
        assert (got["algorithm"], got["key_size"]) == want, name
