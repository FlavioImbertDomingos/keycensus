"""The findings as steps: what repeats is one step, and what nobody has to act on does not lead the report."""

from __future__ import annotations

import io
import json
import subprocess
import tarfile
from datetime import UTC, datetime, timedelta

from click.testing import CliRunner

from keycensus.analysis.image_advice import advise
from keycensus.analysis.policy import Policy
from keycensus.cli import main
from keycensus.collectors import build
from keycensus.collectors.crypto_libs import end_of_support, pq_support
from keycensus.config import Config
from keycensus.exporters import html_report
from keycensus.model import CryptoAsset, SourceResult
from keycensus.redact import collect_paths
from keycensus.scanner import finish

from .conftest import make_asset, source

EOL = "crypto-library-end-of-support"


def _lib(src, version, image, file="/usr/lib/libcrypto.so.3", **extra):
    support, why = pq_support("OpenSSL", version)
    return make_asset(source=src, source_type="crypto-libs", kind="library", name=f"OpenSSL {version}",
                      native_id=f"{version}|{image}:{file}", algorithm="OpenSSL", key_size=None,
                      location=f"{image}:{file}",
                      extra={"library": "OpenSSL", "version": version, "file": file, "image": image,
                             "pq_hybrid": support, "pq_hybrid_why": why,
                             "end_of_support": end_of_support("OpenSSL", version), **extra})  # fmt: skip


def _finish(**sources):
    return finish(Config(sources=[]), Policy.default(), [SourceResult(n, "x", a) for n, a in sources.items()])


def test_the_same_old_library_in_many_images_is_one_step():
    used = {"image_in_use": True, "containers": ["site"]}
    a, b = "web1: libs", "web2: libs"
    inv = _finish(**{
        a: [_lib(a, "3.3.3", "nginx:1.27", **used), _lib(a, "1.1.1f", "kibana:8.12"),
            _lib(a, "3.0.10", "kibana:8.12", "/usr/share/kibana/node")],
        b: [_lib(b, "3.3.3", "nginx:1.27", image_in_use=True, containers=["blog"]),
            _lib(b, "3.3.3", "old:1", image_in_use=False, containers=[])],
    })  # fmt: skip
    urgent, unused = inv.executive()["fixes"]
    assert urgent["rule_id"] == EOL and urgent["findings"] == 4 and urgent["title"].startswith("Update 2 Docker images")
    kibana, nginx = urgent["places"]
    assert kibana["details"] == ["OpenSSL 1.1.1f", "OpenSSL 3.0.10"] and kibana["in_use"] is None
    assert nginx["on"] == ["web1", "web2"] and nginx["containers"] == ["site", "blog"]
    assert unused["rule_id"] == "crypto-library-unused-image" and unused["severity"] == "low"
    assert [p["name"] for p in unused["places"]] == ["old:1"]
    now = inv.executive()["brief"][0]
    assert now["title"] == "2 problems to fix now" and "4 high findings, in 1 step" in now["text"]
    assert all("the image " in f.detail for f in inv.findings if f.rule_id == EOL)
    page = html_report.render(inv)
    assert page.index("What to fix, step by step") < page.index("At a glance")
    assert "site, blog" in page and "no container" in page


def test_an_expired_root_in_someone_elses_bundle_is_not_critical():
    def rules(path, **kw):
        old = datetime.now(UTC) - timedelta(days=30)
        a = make_asset(source="f", source_type="files", kind="certificate", name="Entrust Root", native_id=path,
                       location=path, subject="O=Entrust,CN=Entrust Root", self_signed=True, expires=old,
                       extra={"is_ca": True}, **kw)  # fmt: skip
        return {f.rule_id: f.severity for f in _finish(f=[a]).findings}

    for path in ("/etc/ssl/certs/ca-certificates.crt", "/srv/.venv/lib/python3.14/site-packages/stripe/data/ca.crt"):
        assert rules(path)["ca-bundle-expired-root"] == "low" and "cert-expired" not in rules(path)
    a = make_asset(source="f", source_type="files", kind="certificate", name="My CA", location="/opt/ca.pem",
                   subject="CN=My CA", self_signed=True, expires=datetime.now(UTC) - timedelta(days=1),
                   extra={"is_ca": True})  # fmt: skip
    assert "cert-expired" in {f.rule_id for f in _finish(f=[a]).findings}


def test_ssh_host_key_is_not_told_to_be_non_exportable():
    def rules(path):
        a = make_asset(
            source="f", source_type="files", name="k", location=path, key_type="private-key", exportable=True
        )
        return {f.rule_id for f in _finish(f=[a]).findings}

    assert "key-exportable" not in rules("/etc/ssh/ssh_host_rsa_key")
    assert "key-exportable" in rules("/opt/app/server.key")


def _docker(monkeypatch, rows, ids, fail=False):
    def run(cmd, **kw):
        if fail:
            raise subprocess.CalledProcessError(1, cmd)
        args = cmd[1:]
        out = {"ps": "c1\nc2\n", "inspect": "\n".join(rows)}.get(args[0]) or ids.get(args[-1], "")
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr("keycensus.collectors.crypto_libs.shutil.which", lambda _: "docker")
    monkeypatch.setattr("keycensus.collectors.crypto_libs.subprocess.run", run)


def test_containers_are_matched_by_id_then_by_name(monkeypatch):
    c = build(source("s", "crypto-libs", images=["a:1", "site:latest", "b:2"], containers=True))
    ids = {"a:1": "sha256:aa", "site:latest": "sha256:bb", "b:2": "sha256:cc"}
    _docker(
        monkeypatch,
        [
            "sha256:aa\trenamed\t/one\ttrue\t<no value>\t<no value>\t<no value>",
            "sha256:zz\tsite\t/two\tfalse\tweb\t/opt/s\t/opt/s/docker-compose.yml",
        ],
        ids,
    )
    assert c._containers(list(ids)) == {
        "a:1": (["one"], []),
        "site:latest": (["two (stopped)"], [{"service": "web", "folder": "/opt/s", "files": []}]),
        "b:2": ([], []),
    }
    _docker(monkeypatch, [], ids, fail=True)
    assert c._containers(list(ids)) is None


def test_each_image_gets_its_own_advice():
    def do(image, file="/usr/lib/libcrypto.so.3", **extra):
        return advise(_lib("s", "3.3.3", image, file, **extra))

    web = {"service": "web", "folder": "/opt/my sites", "files": []}
    r = do("site:latest", image_env={"NGINX_VERSION": "1.27.5"}, compose=[web])
    assert "Built on nginx 1.27.5" in r["do"] and "nginx:stable-alpine" in r["do"]
    assert r["commands"] == [
        "# after you change the FROM line in the Dockerfile; without that, nothing is updated\n"
        "cd '/opt/my sites' && docker compose build --pull web && docker compose up -d --no-deps web"
    ]
    assert "node:24-alpine" in do("api:latest", "/usr/local/bin/node")["do"]
    for bad in ({"service": "--help"}, {"service": "a b"}, {"folder": "opt"}, {"folder": "/opt/a\nb"}):
        assert do("nginx:1", compose=[web | bad])["commands"] == [], bad
    two = web | {"files": ["a.yml", "b.yml"]}
    assert "docker compose -f a.yml -f b.yml pull web" in do("nginx:1.27-alpine", compose=[two])["commands"][0]
    for image, word in (("ankane/pgvector:latest", "pg15"), ("docker.elastic.co/kibana/kibana:8.12.2", "snapshot"),
                        ("ghcr.io/zalando/spilo-16:3.3-p3", "replicas"), ("docker.io/library/mongo:7", "Ubuntu"),
                        ("redis@sha256:ab", "volume")):  # fmt: skip
        r = do(image, image_env={"PG_MAJOR": "15"}, compose=[web])
        assert word in r["do"] and r["commands"] == [], image  # data: a backup first, so no ready-made command
    assert "holds data" in do("my/db:1", image_env={"PG_MAJOR": "15"})["do"]
    assert "If you build it" in do("acme/thing:1")["do"]


def test_only_version_variables_are_read_from_an_image(tmp_path):
    def put(tar, name, data):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    path = tmp_path / "i.tar"
    env = ["NGINX_VERSION=1.27.5", "DB_PASSWORD=hunter2"]
    with tarfile.open(path, "w") as tar:
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as inner:
            put(
                inner,
                "usr/lib/libcrypto.so.3",
                b"\x7fELF" + b"\0" * 64 + b'OpenSSL 3.3.3 11 Feb 2025\0OPENSSLDIR: "/etc/ssl"\0',
            )
        put(tar, "l.tar", layer.getvalue())
        put(tar, "c.json", json.dumps({"config": {"Env": env}}).encode())
        put(tar, "manifest.json", json.dumps([{"Config": "c.json", "Layers": ["l.tar"]}]).encode())
    (a,) = build(source("s", "crypto-libs", image_archives=[str(path)])).run().assets
    assert a.extra["image_env"] == {"NGINX_VERSION": "1.27.5"} and "hunter2" not in json.dumps(a.to_dict())


def test_ssh_keys_are_told_when_they_can_move():
    a = make_asset(source="f", source_type="files", name="me", algorithm="Ed25519", key_size=256,
                   key_type="public-key", location="/root/.ssh/authorized_keys")  # fmt: skip
    (f,) = [f for f in _finish(f=[a]).findings if f.rule_id == "quantum-vulnerable"]
    assert "OpenSSH 10.6" in f.remediation


def test_a_weak_call_in_code_has_its_file_and_line(tmp_path):
    (tmp_path / "pay.py").write_text("import hashlib\n\nhashlib.md5(b'x')\n")
    cfg = tmp_path / "k.yml"
    cfg.write_text(f"sources:\n  - {{name: shop, type: code, paths: [{tmp_path}]}}\n")
    r = CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(tmp_path / "out"), "-f", "json"])
    assert ": pay.py:3\n" in r.output, r.output


def test_redacted_commands_do_not_show_the_folder():
    a = CryptoAsset(source="libs", source_type="crypto-libs", kind="library", name="OpenSSL 3.3.3", native_id="x",
                    algorithm="OpenSSL", extra={"compose": [{"service": "web", "folder": "/opt/secret-client",
                                                             "files": ["/opt/secret-client/c.yml"]}]})  # fmt: skip
    inv = finish(Config(sources=[]), Policy.default(), [SourceResult("libs", "crypto-libs", [a])])
    assert collect_paths(inv) == {"/opt/secret-client", "/opt/secret-client/c.yml"}
