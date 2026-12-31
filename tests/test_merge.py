"""`keycensus merge`: several inventory.json files as one, with nothing lost."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime

import pytest
from click.testing import CliRunner

from keycensus.analysis.policy import Policy, evaluate
from keycensus.cli import main
from keycensus.collectors.crypto_libs import end_of_support, pq_support
from keycensus.exporters import cbom as cbom_out
from keycensus.exporters import render_format
from keycensus.merge import merge, parse_part
from keycensus.model import Coverage, Inventory, SourceResult

from .conftest import make_asset, source


def _library(name, version, location, image=None):
    support, why = pq_support(name, version)
    return make_asset(source="programs", source_type="crypto-libs", kind="library", name=f"{name} {version}",
                      native_id=location, algorithm=name, key_size=None, location=location,
                      extra={"library": name, "version": version, "file": location.split(":", 2)[-1], "image": image,
                             "pq_hybrid": support, "pq_hybrid_why": why,
                             "end_of_support": end_of_support(name, version)})  # fmt: skip


def _root(path="/etc/ssl/certs/Old_Root.pem", src="files", **extra):
    return make_asset(source=src, source_type="files", kind="certificate", name="Old Root", native_id=path,
                      algorithm="RSA", key_size=2048, key_type="public-key", location=path, subject="CN=Old Root",
                      issuer="CN=Old Root", self_signed=True, signature_hash="SHA1", fingerprint_sha256="ab" * 32,
                      signature_algorithm="sha1WithRSAEncryption", extra=extra)  # fmt: skip


def _server():
    ssh = make_asset(source="files", source_type="ssh", kind="protocol", name="web:22", native_id="web:22",
                     algorithm="unknown", key_size=None, protocol="SSH", key_exchange="mlkem768x25519-sha256",
                     extra={"ssh": {"host_key_algorithms": ["ssh-ed25519"]},
                            "host_key": {"pq_offered": [], "experimental": []},
                            "key_exchange": {"negotiated": "mlkem768x25519-sha256"}})  # fmt: skip
    files = [_root(is_ca=True), _root("/etc/ssl/certs/ca-certificates.crt", is_ca=True), ssh]
    libs = [_library("Go crypto/tls", "1.23.8", "traefik:v3.3:/usr/local/bin/traefik", "traefik:v3.3"),
            _library("OpenSSL", "3.3.3", "traefik:v3.3:/usr/lib/libcrypto.so.3", "traefik:v3.3")]  # fmt: skip
    partial = Coverage()
    partial.expect("paths", 2)
    partial.gap("paths", "/etc/nginx", "does not exist", "unavailable")
    return [SourceResult("files", "files", files, coverage=partial), SourceResult("programs", "crypto-libs", libs)]


def _write(folder, sources):
    inv = Inventory(generated_at=datetime.now(UTC), sources=sources)
    inv.findings = evaluate(inv.assets, Policy.default())
    folder.mkdir()
    (folder / "inventory.json").write_text(render_format("json", inv))
    return inv


def _counts(findings):
    return Counter((f.rule_id, f.severity, f.fix_owner) for f in findings)


def test_every_asset_and_finding_of_the_parts_is_in_the_merged_inventory(tmp_path):
    parts = [_write(tmp_path / "web1", _server()), _write(tmp_path / "web2", _server())]
    inv = merge([parse_part(str(tmp_path / "web1")), parse_part(f"second={tmp_path / 'web2' / 'inventory.json'}")],
                Policy.default())  # fmt: skip
    assert [s.name for s in inv.sources] == ["web1: files", "web1: programs", "second: files", "second: programs"]
    assert len(inv.assets) == sum(len(p.assets) for p in parts) == len({a.id for a in inv.assets})
    assert _counts(inv.findings) == _counts(parts[0].findings) + _counts(parts[1].findings)
    rules = {f.rule_id for f in inv.findings}
    assert {"crypto-library-end-of-support", "crypto-library-no-pq-hybrid", "quantum-vulnerable-host-key"} <= rules
    assert inv.sources[0].status == "partial" and "/etc/nginx" in str(inv.sources[0].coverage.to_dict())


def test_the_command_and_its_refusals(tmp_path):
    _write(tmp_path / "web1", _server())
    other = tmp_path / "x"
    other.mkdir()
    _write(other / "web1", _server())
    out = tmp_path / "all"
    r = CliRunner().invoke(main, ["merge", str(tmp_path / "web1"), f"b={other / 'web1'}", "-o", str(out)])
    assert r.exit_code == 0, r.output
    assert json.loads((out / "inventory.json").read_text())["summary"]["assets"] == 10
    assert all((out / f).stat().st_size for f in ("report.html", "cbom.json", "inventory.csv"))
    r = CliRunner().invoke(main, ["merge", str(tmp_path / "web1"), str(other / "web1"), "-o", str(out)])
    assert r.exit_code == 1 and "two parts are named 'web1'" in r.output
    (tmp_path / "bad.json").write_text("[]")
    for bad in ("bad.json", "missing.json"):
        r = CliRunner().invoke(main, ["merge", str(tmp_path / bad), "-o", str(out)])
        assert r.exit_code == 1 and "Error" in r.output and "Traceback" not in r.output, r.output


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_our_own_cbom_keeps_go_programs_support_dates_and_paths(tmp_path, version):
    from keycensus.collectors import build

    inv = Inventory(generated_at=datetime.now(UTC), sources=_server())
    (tmp_path / "cbom.json").write_text(json.dumps(cbom_out.build(inv, version)))
    back = build(source("back", "cbom", paths=[str(tmp_path / "cbom.json")])).run().assets
    go = next(a for a in back if a.name == "Go crypto/tls 1.23.8")
    assert go.extra["pq_hybrid"] == "no" and go.extra["image"] == "traefik:v3.3"
    assert go.extra["file"] == "/usr/local/bin/traefik"
    root = next(a for a in back if a.kind == "certificate")
    assert root.location.startswith("/etc/ssl/certs/Old_Root.pem")
    found = evaluate(back, Policy.default())
    assert "crypto-library-end-of-support" in {f.rule_id for f in found}
    assert {f.fix_owner for f in found if f.asset_id == root.id} == {"os-vendor"}


def test_a_root_is_not_reported_for_its_own_signature():
    def rules(a):
        return {f.rule_id for f in evaluate([a], Policy.default())}

    assert "deprecated-signature-hash" not in rules(_root(is_ca=True))
    assert "deprecated-signature-hash" in rules(_root(is_ca=False))
    issued = _root(is_ca=True)
    issued.self_signed = False
    assert "deprecated-signature-hash" in rules(issued)


def test_a_server_with_only_the_kyber_draft_is_told_to_upgrade():
    def fix(pq):
        a = make_asset(kind="protocol", algorithm="unknown", key_size=None, protocol="TLS", key_exchange="x25519",
                       extra={"key_exchange": {"negotiated": "x25519", "pq_supported": pq}})  # fmt: skip
        return next(f.remediation for f in evaluate([a], Policy.default())
                    if f.rule_id == "quantum-vulnerable-key-exchange")  # fmt: skip

    draft = fix(["X25519Kyber768Draft00"])
    assert "Upgrade" in draft and "put the hybrid first" not in draft
    assert "put the hybrid first" in fix(["X25519MLKEM768", "X25519Kyber768Draft00"])
