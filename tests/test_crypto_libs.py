"""crypto-libs: versions read from library strings, image archives, post-quantum and end-of-support rules."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import shutil
import tarfile
from datetime import date
from pathlib import Path

import pytest

from keycensus.analysis import fix_owner
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors.crypto_libs import CryptoLibsCollector, end_of_support, pq_support, scan_bytes, scan_stream
from keycensus.exporters import cbom
from keycensus.model import KIND_LIBRARY, Inventory, SourceResult, utcnow

from .conftest import cdx_validator, source  # noqa: F401

ELF = b"\x7fELF\x02\x01\x01\x00"
LIBCRYPTO_30 = ELF + b"\x00" * 64 + b"OpenSSL 3.0.13 30 Jan 2024\x00" + b'OPENSSLDIR: "/usr/lib/ssl"\x00'
LIBCRYPTO_35 = ELF + b"\x00" * 64 + b"OpenSSL 3.5.4 30 Sep 2025\x00" + b'OPENSSLDIR: "/etc/ssl"\x00'
LINKS_OPENSSL = ELF + b"\x00" * 64 + b"OpenSSL 3.0.13 30 Jan 2024\x00"  # header text only, no library
GO_124 = ELF + b"\x00Go buildinf:\x08\x02" + b"\x00" * 16 + b"\x08go1.24.7\xfa" + b"\x00crypto/tls\x00"
GO_NO_TLS = ELF + b"\x00Go buildinf:\x08\x02" + b"\x00" * 16 + b"\x08go1.21.0\xfa\x00"


def _collector(tmp_path: Path, **opt) -> CryptoLibsCollector:
    return CryptoLibsCollector(source("libs", "crypto-libs", **opt))


def _inv(assets) -> Inventory:
    return Inventory(
        generated_at=utcnow(), sources=[SourceResult(name="libs", type="crypto-libs", assets=list(assets))]
    )


# ---------------------------------------------------------------- version strings
@pytest.mark.parametrize(
    "data,name,want",
    [
        (b"OpenSSL 3.0.13 30 Jan 2024", "", [("OpenSSL", "3.0.13")]),
        (b"OpenSSL 3.0.13+quic 30 Jan 2024", "", [("OpenSSL", "3.0.13")]),
        (b"OpenSSL 1.1.1w  11 Sep 2023", "", [("OpenSSL", "1.1.1w")]),
        (b"LibreSSL 4.3.2\x00OpenSSL 2.0.0 compat 1 Jan 2020", "", [("LibreSSL", "4.3.2")]),
        (b"\x00BoringSSL\x00", "", [("BoringSSL", None)]),
        (b"isBoringSSL", "", []),
        (b"Enabled GnuTLS 3.8.3 logging...", "", [("GnuTLS", "3.8.3")]),
        (b"Mbed TLS 2.28.8", "", [("Mbed TLS", "2.28.8")]),
        (b"mbed TLS 3.6.1", "", [("Mbed TLS", "3.6.1")]),
        (b"wolfSSL 5.8.0", "", [("wolfSSL", "5.8.0")]),
        (b"wolfSSL_CTX_new", "app", [("wolfSSL", None)]),
        (b"NSS_3.90\x003.98\x00", "libnss3.so", [("NSS", "3.98")]),
        (b"\x003.98\x00", "libother.so", []),
        (b"Go buildinf:\x08\x02" + b"\x00" * 16 + b"\x08go1.26.1\xfa", "gh", [("Go crypto/tls", "1.26.1")]),
    ],
)
def test_scan_bytes(data, name, want):
    assert scan_bytes(data, name) == want


def test_scan_stream_needs_the_library_not_the_headers():
    assert scan_stream(io.BytesIO(LIBCRYPTO_30), "libcrypto.so.3") == [("OpenSSL", "3.0.13")]
    assert scan_stream(io.BytesIO(LINKS_OPENSSL), "libssh.so.4") == []


def test_scan_stream_go_only_with_crypto_tls():
    assert scan_stream(io.BytesIO(GO_124), "api") == [("Go crypto/tls", "1.24.7")]
    assert scan_stream(io.BytesIO(GO_NO_TLS), "tool") == []


def test_scan_stream_skips_non_binaries():
    assert scan_stream(io.BytesIO(b"#!/bin/sh\necho OpenSSL 3.0.13 30 Jan 2024 OPENSSLDIR: "), "x.sh") == []


def test_scan_stream_across_chunks(monkeypatch):
    import keycensus.collectors.crypto_libs as cl

    monkeypatch.setattr(cl, "CHUNK", 32)
    data = ELF + b"\x00" * 100 + b"OpenSSL 3.5.4 30 Sep 2025\x00" + b"\x00" * 100 + b"OPENSSLDIR: x"
    assert scan_stream(io.BytesIO(data), "libcrypto.so.3") == [("OpenSSL", "3.5.4")]


# ---------------------------------------------------------------- what the versions mean
@pytest.mark.parametrize(
    "lib,ver,want",
    [
        ("OpenSSL", "3.0.13", "no"),
        ("OpenSSL", "3.5.0", "default"),
        ("OpenSSL", "4.0.1", "default"),
        ("Go crypto/tls", "1.23.4", "no"),
        ("Go crypto/tls", "1.24", "default"),
        ("NSS", "3.98", "no"),
        ("NSS", "3.110", "supported"),
        ("NSS", "3.118", "default"),
        ("LibreSSL", "4.2.0", "no"),
        ("LibreSSL", "4.3.1", "supported"),
        ("GnuTLS", "3.8.3", "no"),
        ("GnuTLS", "3.8.9", "build-dependent"),
        ("wolfSSL", "5.8.0", "build-dependent"),
        ("Mbed TLS", "3.6.1", "no"),
        ("BoringSSL", None, "unknown"),
        ("wolfSSL", None, "unknown"),
    ],
)
def test_pq_support(lib, ver, want):
    assert pq_support(lib, ver)[0] == want


def test_end_of_support():
    assert end_of_support("OpenSSL", "3.0.13") == "2026-09-07"
    assert end_of_support("OpenSSL", "3.5.4") == "2030-04-08"
    assert end_of_support("OpenSSL", "1.1.1w") == "2023-09-11"
    assert end_of_support("GnuTLS", "3.8.3") is None


# ---------------------------------------------------------------- files on disk
def test_collect_paths(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "libcrypto.so.3").write_bytes(LIBCRYPTO_30)
    (tmp_path / "lib" / "libssh.so.4").write_bytes(LINKS_OPENSSL)
    (tmp_path / "lib" / "README").write_text("OpenSSL 3.0.13 30 Jan 2024 OPENSSLDIR: ")
    (tmp_path / "api").write_bytes(GO_124)
    c = _collector(tmp_path, paths=[str(tmp_path / "lib"), str(tmp_path / "api"), str(tmp_path / "missing")])
    assets = c.collect()
    got = sorted((a.name, a.location) for a in assets)
    assert got == [("Go crypto/tls 1.24.7", str(tmp_path / "api")),
                   ("OpenSSL 3.0.13", str(tmp_path / "lib" / "libcrypto.so.3"))]  # fmt: skip
    assert all(a.kind == KIND_LIBRARY for a in assets)
    ossl = next(a for a in assets if a.algorithm == "OpenSSL")
    assert ossl.extra["pq_hybrid"] == "no" and ossl.extra["end_of_support"] == "2026-09-07"
    gaps = c.coverage.to_dict()["scopes"]["paths"]["gaps"]
    assert [g["kind"] for g in gaps] == ["unavailable"]


def test_needs_something_to_scan(tmp_path):
    with pytest.raises(ValueError):
        _collector(tmp_path).collect()


def test_max_file_mb(tmp_path):
    (tmp_path / "libcrypto.so.3").write_bytes(LIBCRYPTO_30 + b"\x00" * (2 << 20))
    c = _collector(tmp_path, paths=[str(tmp_path)], max_file_mb=1)
    assert c.collect() == [] and c.skipped_large == 1


# ---------------------------------------------------------------- container images
def _layer(files: dict[str, bytes | None]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            data = data or b""
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _add(t: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))


LAYERS = [
    _layer({"usr/lib/libcrypto.so.3": LIBCRYPTO_30, "opt/old/libcrypto.so.1.1": LIBCRYPTO_30}),
    _layer({"usr/lib/libcrypto.so.3": LIBCRYPTO_35, "opt/.wh.old": None, "app/api": GO_124}),
]


def _want(assets):
    return sorted((a.name, a.location) for a in assets)


def test_docker_save_archive(tmp_path):
    path = tmp_path / "api.tar"
    with tarfile.open(path, "w") as t:
        names = []
        for i, layer in enumerate(LAYERS):
            names.append(f"l{i}/layer.tar")
            _add(t, names[-1], gzip.compress(layer) if i else layer)
        _add(t, "manifest.json", json.dumps([{"Config": "c.json", "RepoTags": ["api:1"], "Layers": names}]).encode())
    assets = _collector(tmp_path, image_archives=[str(path)]).collect()
    assert _want(assets) == [("Go crypto/tls 1.24.7", "api.tar:/app/api"),
                             ("OpenSSL 3.5.4", "api.tar:/usr/lib/libcrypto.so.3")]  # fmt: skip
    assert {a.extra["image"] for a in assets} == {"api.tar"}


def test_oci_layout_archive(tmp_path):
    path = tmp_path / "oci.tar"

    def blob(t, data: bytes) -> str:
        d = "sha256:" + hashlib.sha256(data).hexdigest()
        _add(t, f"blobs/sha256/{d[7:]}", data)
        return d

    with tarfile.open(path, "w") as t:
        layers = [{"digest": blob(t, gzip.compress(x)), "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}
                  for x in LAYERS]  # fmt: skip
        manifest = blob(t, json.dumps({"schemaVersion": 2, "layers": layers}).encode())
        index = blob(t, json.dumps({"schemaVersion": 2, "manifests": [{"digest": manifest}]}).encode())
        _add(t, "index.json", json.dumps({"schemaVersion": 2, "manifests": [{"digest": index}]}).encode())
        _add(t, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    assets = _collector(tmp_path, image_archives=[str(path)]).collect()
    assert _want(assets) == [("Go crypto/tls 1.24.7", "oci.tar:/app/api"),
                             ("OpenSSL 3.5.4", "oci.tar:/usr/lib/libcrypto.so.3")]  # fmt: skip


def test_bad_archive_is_a_gap(tmp_path):
    (tmp_path / "x.tar").write_bytes(b"not a tar")
    c = _collector(tmp_path, image_archives=[str(tmp_path / "x.tar")])
    assert c.collect() == []
    assert c.coverage.to_dict()["scopes"]["images"]["gaps"][0]["kind"] == "error"


def test_images_without_docker_is_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    c = _collector(tmp_path, images=["ghcr.io/acme/api:1"])
    assert c.collect() == []
    assert c.coverage.to_dict()["scopes"]["images"]["gaps"][0]["kind"] == "unavailable"


# ---------------------------------------------------------------- rules, owner, CBOM
def _assets(tmp_path):
    (tmp_path / "usr" / "lib").mkdir(parents=True)
    (tmp_path / "usr" / "lib" / "libcrypto.so.3").write_bytes(LIBCRYPTO_30)
    (tmp_path / "new").write_bytes(LIBCRYPTO_35)
    (tmp_path / "boring").write_bytes(ELF + b"\x00BoringSSL\x00")
    return _collector(tmp_path, paths=[str(tmp_path)]).collect()


def test_policy_rules(tmp_path):
    pol = Policy.load(None)
    findings = evaluate(_assets(tmp_path), pol, date(2026, 12, 17))
    got = sorted((f.rule_id, f.title) for f in findings)
    assert got == [
        ("crypto-library-end-of-support", "OpenSSL 3.0.13 is past its end of support"),
        ("crypto-library-no-pq-hybrid", "OpenSSL 3.0.13 cannot offer post-quantum key exchange"),
        (
            "crypto-library-pq-not-default",
            "BoringSSL (version unknown): post-quantum key exchange is not on by default",
        ),
    ]
    assert "crypto-library-end-of-support" not in {
        f.rule_id for f in evaluate(_assets(tmp_path / "b"), pol, date(2026, 9, 1))
    }


def test_fix_owner():
    from keycensus.model import CryptoAsset

    def lib(file, image=None):
        return CryptoAsset(source="libs", source_type="crypto-libs", kind=KIND_LIBRARY, name="OpenSSL 3.0.13",
                           native_id="x", location=file, extra={"file": file, "image": image})  # fmt: skip

    assert fix_owner.classify(lib("/usr/lib/x86_64-linux-gnu/libcrypto.so.3"))[0] == "os-vendor"
    assert fix_owner.classify(lib("/usr/bin/node"))[0] == "os-vendor"
    assert fix_owner.classify(lib("/usr/lib/libcrypto.so.3", image="api:1"))[0] == "you"
    assert fix_owner.classify(lib("/opt/payments/bin/api"))[0] == "you"


def test_cbom_library_component(tmp_path, cdx_validator):  # noqa: F811
    doc = cbom.build(_inv(_assets(tmp_path)))
    assert [e.message[:160] for e in cdx_validator.iter_errors(doc)] == []
    libs = [c for c in doc["components"] if c["type"] == "library"]
    by_name = {(c["name"], c.get("version")): c for c in libs}
    assert ("OpenSSL", "3.0.13") in by_name and ("BoringSSL", None) in by_name
    c = by_name[("OpenSSL", "3.0.13")]
    assert c["purl"] == "pkg:generic/openssl@3.0.13"
    props = {p["name"]: p["value"] for p in c["properties"]}
    assert props["keycensus:pqHybridKeyExchange"] == "no" and props["keycensus:endOfSupport"] == "2026-09-07"


def test_report_shows_pq_tls_for_libraries(tmp_path):
    from keycensus.exporters import html_report

    page = html_report.render(_inv(_assets(tmp_path)))
    assert "PQ TLS: no" in page and "PQ TLS: default" in page and "PQ TLS: unknown" in page
    assert "past end of support" in page


def test_expiry_titles_read_well():
    from datetime import UTC, datetime, timedelta

    from keycensus.model import CryptoAsset

    def cert(days):
        return CryptoAsset(source="x", source_type="pem", kind="certificate", name="c", native_id="c",
                           expires=datetime.now(UTC) + timedelta(days=days, hours=1))  # fmt: skip

    titles = {d: [f.title for f in evaluate([cert(d)], Policy.load(None)) if f.rule_id.startswith("cert-exp")]
              for d in (0, 1, 5)}  # fmt: skip
    assert titles == {0: ["Certificate expires in less than a day"], 1: ["Certificate expires in 1 day"],
                      5: ["Certificate expires in 5 days"]}  # fmt: skip
