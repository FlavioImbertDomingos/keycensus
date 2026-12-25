#!/usr/bin/env python3
"""The cbom source on a CBOM CBOMkit-theia writes, checked against what keycensus finds in the same folder.

Makes a folder of keys and certificates with OpenSSL (an EC CA and a server certificate it signs, a
self-signed RSA certificate, an Ed25519 key, an OpenSSL configuration), has CBOMkit-theia write a CBOM of it,
imports the CBOM, scans the folder with the files source, and requires the two to agree: every certificate
the same identity with the same algorithm, size and signature hash, every private key the same algorithm.

    python tests/integration/cbom_check.py /path/to/cbomkit-theia
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from keycensus import identity  # noqa: E402
from keycensus.collectors import build  # noqa: E402
from keycensus.config import SourceConfig  # noqa: E402


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_estate(d: Path) -> None:
    ssl = d / "etc" / "ssl"
    ssl.mkdir(parents=True)
    (d / "app").mkdir()
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout",
            f"{ssl}/ca.key", "-out", f"{ssl}/ca.crt", "-subj", "/CN=Check CA", "-days", "3650")  # fmt: skip
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{ssl}/api.key",
            "-out", f"{ssl}/api.csr", "-subj", "/CN=api.check.test")  # fmt: skip
    openssl("x509", "-req", "-in", f"{ssl}/api.csr", "-CA", f"{ssl}/ca.crt", "-CAkey", f"{ssl}/ca.key",
            "-CAcreateserial", "-days", "397", "-sha384", "-out", f"{ssl}/api.crt")  # fmt: skip
    (ssl / "api.csr").unlink()
    openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", f"{ssl}/web.key", "-out", f"{ssl}/web.crt",
            "-subj", "/CN=web.check.test", "-days", "90", "-sha256")  # fmt: skip
    openssl("genpkey", "-algorithm", "ed25519", "-out", f"{d}/app/signing.pem")
    (ssl / "openssl.cnf").write_text("openssl_conf = d\n[d]\nssl_conf = s\n[s]\nsystem_default = t\n[t]\n"
                                     "MinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=2\n")  # fmt: skip


def main() -> None:
    theia = sys.argv[1]
    d = Path(tempfile.mkdtemp(prefix="kc-cbom-"))
    estate = d / "estate"
    make_estate(estate)
    out = d / "theia.cdx.json"
    with out.open("w") as fh:
        subprocess.run([theia, "dir", str(estate)], check=True, stdout=fh, stderr=subprocess.DEVNULL)
    imported = build(SourceConfig(name="theia", type="cbom", options={"paths": [str(out)]})).run()
    assert imported.error is None, imported.error
    own = build(SourceConfig(name="disk", type="files", options={"paths": [str(estate)]})).run()
    assert own.error is None, own.error
    fields = ("algorithm", "key_size", "curve", "signature_hash", "public_key_sha256")
    certs = {a.name: a for a in imported.assets if a.kind == "certificate"}
    mine = {a.name: a for a in own.assets if a.kind == "certificate"}
    assert set(certs) == set(mine) == {"Check CA", "api.check.test", "web.check.test"}, (set(certs), set(mine))
    for name, a in certs.items():
        got, want = {f: getattr(a, f) for f in fields}, {f: getattr(mine[name], f) for f in fields}
        assert got == want, (name, got, want)
    groups = [g for g in identity.group(imported.assets + own.assets) if len(g.asset_ids) > 1]
    assert sorted(g.name for g in groups if g.kind == "certificate") == sorted(certs), groups
    keys = {a.location.split("/")[-1]: a for a in imported.assets if a.kind == "key"}
    disk = {a.location.split("/")[-1]: a for a in own.assets if a.kind == "key" and a.key_type == "private-key"}
    assert set(keys) == set(disk), (set(keys), set(disk))
    for name, a in keys.items():
        assert (a.algorithm, a.curve) == (disk[name].algorithm, disk[name].curve), name
    protocols = [a for a in imported.assets if a.kind == "protocol"]
    assert len(protocols) == 1 and protocols[0].protocol_version == "TLSv1.2", protocols
    print(f"cbom: {len(certs)} certificates, {len(keys)} keys and the OpenSSL configuration from CBOMkit-theia "
          "match the files source")  # fmt: skip


if __name__ == "__main__":
    main()
