"""The dependencies source: cryptography packages pinned in lockfiles and SBOMs, and what they mean."""

from __future__ import annotations

import json
import textwrap

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.dependencies import catalogue, version_key

from .conftest import source


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip())


@pytest.fixture
def repos(tmp_path):
    web = tmp_path / "web"
    write(web / "package.json", '{"name": "storefront"}')
    write(web / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "storefront"},
        "node_modules/jsonwebtoken": {"version": "9.0.2"},
        "node_modules/crypto-js": {"version": "4.2.0"},
        "node_modules/@noble/post-quantum": {"version": "0.4.1"},
        "node_modules/left-pad": {"version": "1.3.0"},
    }}))  # fmt: skip
    write(
        tmp_path / "admin" / "yarn.lock",
        """
        # yarn lockfile v1
        "node-forge@^1.3.0":
          version "1.3.1"
          resolved "https://registry.yarnpkg.com/node-forge/-/node-forge-1.3.1.tgz"
        """,
    )
    write(
        tmp_path / "admin2" / "yarn.lock",
        """
        __metadata:
          version: 8
        "jose@npm:^5.2.0":
          version: 5.2.4
        """,
    )
    write(
        tmp_path / "ui" / "pnpm-lock.yaml",
        """
        lockfileVersion: '9.0'
        packages:
          elliptic@6.5.7:
            resolution: {integrity: sha512-x}
          /tweetnacl@1.0.3:
            resolution: {integrity: sha512-y}
        """,
    )
    api = tmp_path / "api"
    write(api / "pyproject.toml", '[project]\nname = "payments-api"\n')
    write(
        api / "poetry.lock",
        """
        [[package]]
        name = "cryptography"
        version = "46.0.3"

        [[package]]
        name = "PyJWT"
        version = "2.9.0"
        """,
    )
    write(tmp_path / "legacy" / "requirements.txt", "pycrypto==2.6.1\nrequests>=2\nPyCryptodome==3.20.0  # pinned\n")
    write(tmp_path / "tool" / "Pipfile.lock", json.dumps({"default": {"paramiko": {"version": "==3.4.0"}}}))
    write(
        tmp_path / "svc" / "gradle.lockfile",
        textwrap.dedent("""
        # This is a Gradle generated file
        org.bouncycastle:bcprov-jdk18on:1.80=compileClasspath,runtimeClasspath
        com.nimbusds:nimbus-jose-jwt:9.37.3=runtimeClasspath
        empty=
        """),
    )
    write(
        tmp_path / "old" / "pom.xml",
        """
        <project xmlns="http://maven.apache.org/POM/4.0.0">
          <properties><bc.version>1.70</bc.version></properties>
          <dependencies>
            <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId>
              <version>${bc.version}</version></dependency>
            <dependency><groupId>org.bouncycastle</groupId><artifactId>bctls-jdk18on</artifactId>
              <version>1.78.1</version></dependency>
          </dependencies>
        </project>
        """,
    )
    write(
        tmp_path / "gosvc" / "go.mod",
        """
        module example.com/acme/gateway

        go 1.24

        require (
            github.com/dgrijalva/jwt-go v3.2.0+incompatible
            github.com/cloudflare/circl v1.6.1 // indirect
        )
        require golang.org/x/crypto v0.36.0
        """,
    )
    write(tmp_path / "dotnet" / "packages.lock.json", json.dumps({"version": 1, "dependencies": {
        "net8.0": {"Portable.BouncyCastle": {"type": "Direct", "resolved": "1.9.0"}}}}))  # fmt: skip
    write(
        tmp_path / "dotnet2" / "App.csproj",
        """
        <Project Sdk="Microsoft.NET.Sdk">
          <ItemGroup><PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="7.5.1" /></ItemGroup>
        </Project>
        """,
    )
    write(
        tmp_path / "rust" / "Cargo.lock",
        """
        [[package]]
        name = "rsa"
        version = "0.9.6"

        [[package]]
        name = "ml-kem"
        version = "0.2.1"
        """,
    )
    write(tmp_path / "web" / "node_modules" / "x" / "package-lock.json", "{not json")  # never read
    sbom = tmp_path / "sboms" / "billing.cdx.json"
    write(sbom, json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                            "metadata": {"component": {"name": "billing"}},
                            "components": [{"purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78"},
                                           {"purl": "pkg:npm/lodash@4.17.21"}]}))  # fmt: skip
    return tmp_path, sbom


def scan(root, sbom):
    r = build(source("deps", "dependencies", paths=[str(root)], sboms=[str(sbom)])).run()
    return r, {a.native_id: a for a in r.assets}


def test_every_ecosystem_is_read(repos):
    root, sbom = repos
    r, by = scan(root, sbom)
    assert r.status == "complete"
    assert set(by) == {
        "npm:jsonwebtoken@9.0.2", "npm:crypto-js@4.2.0", "npm:@noble/post-quantum@0.4.1", "npm:node-forge@1.3.1",
        "npm:jose@5.2.4", "npm:elliptic@6.5.7", "npm:tweetnacl@1.0.3",
        "pypi:cryptography@46.0.3", "pypi:pyjwt@2.9.0", "pypi:pycrypto@2.6.1", "pypi:pycryptodome@3.20.0",
        "pypi:paramiko@3.4.0",
        "maven:org.bouncycastle:bcprov-jdk18on@1.80", "maven:com.nimbusds:nimbus-jose-jwt@9.37.3",
        "maven:org.bouncycastle:bcprov-jdk15on@1.70", "maven:org.bouncycastle:bctls-jdk18on@1.78.1",
        "maven:org.bouncycastle:bcprov-jdk18on@1.78",
        "go:github.com/dgrijalva/jwt-go@v3.2.0+incompatible", "go:github.com/cloudflare/circl@v1.6.1",
        "go:golang.org/x/crypto@v0.36.0",
        "nuget:portable.bouncycastle@1.9.0", "nuget:system.identitymodel.tokens.jwt@7.5.1",
        "cargo:rsa@0.9.6", "cargo:ml-kem@0.2.1",
    }  # fmt: skip
    jwt = by["npm:jsonwebtoken@9.0.2"]
    assert (
        jwt.kind == "library"
        and jwt.used_by == [{"type": "application", "id": "storefront", "via": "lockfile"}]
        and "RSA" in jwt.extra["algorithms"]
    )
    assert by["pypi:cryptography@46.0.3"].used_by == [{"type": "application", "id": "payments-api", "via": "lockfile"}]
    assert by["go:golang.org/x/crypto@v0.36.0"].used_by == [{"type": "application", "id": "gateway", "via": "lockfile"}]
    assert by["maven:org.bouncycastle:bcprov-jdk18on@1.78"].used_by == [
        {"type": "application", "id": "billing", "via": "lockfile"}
    ]


def test_post_quantum_status(repos):
    root, sbom = repos
    _, by = scan(root, sbom)
    pq = {k: a.extra["pq"] for k, a in by.items()}
    assert pq["maven:org.bouncycastle:bcprov-jdk18on@1.80"] == "yes"
    assert pq["maven:org.bouncycastle:bcprov-jdk18on@1.78"] == "upgrade"
    assert pq["maven:org.bouncycastle:bctls-jdk18on@1.78.1"] == "upgrade"
    assert pq["pypi:cryptography@46.0.3"] == "upgrade"
    assert pq["npm:@noble/post-quantum@0.4.1"] == pq["cargo:ml-kem@0.2.1"] == "provides"
    assert pq["npm:jsonwebtoken@9.0.2"] == "none"


def test_findings(repos):
    root, sbom = repos
    r, by = scan(root, sbom)
    found = {(f.rule_id, f.asset_name) for f in evaluate(r.assets, Policy.default())}
    rules = {rid for rid, _ in found}
    assert ("crypto-dependency-unmaintained", "pycrypto 2.6.1") in found
    assert ("crypto-dependency-unmaintained", "github.com/dgrijalva/jwt-go v3.2.0+incompatible") in found
    assert ("crypto-dependency-unmaintained", "crypto-js 4.2.0") in found
    assert ("crypto-dependency-pq-upgrade", "cryptography 46.0.3") in found
    assert ("crypto-dependency-quantum-vulnerable", "jsonwebtoken 9.0.2") in found
    assert not any(n.startswith(("@noble/post-quantum", "ml-kem", "bcprov-jdk18on 1.80")) for _, n in found)
    assert not {"crypto-library-no-pq-hybrid", "crypto-library-pq-not-default"} & rules  # those are crypto-libs'


def test_a_broken_lockfile_is_a_gap(tmp_path):
    write(tmp_path / "a" / "package-lock.json", "{broken")
    r = build(source("deps", "dependencies", paths=[str(tmp_path)])).run()
    assert r.status != "complete" and r.assets == []


def test_catalogue_and_versions():
    cat = catalogue()
    assert set(cat) == {"npm", "pypi", "maven", "go", "nuget", "cargo"}
    for eco, pkgs in cat.items():
        for name, info in pkgs.items():
            assert info.get("does") and info.get("algorithms"), (eco, name)
            assert "public_key" in info, (eco, name)
    assert version_key("1.78.1") < version_key("1.79") < version_key("1.80")
    assert version_key("v3.2.0+incompatible") == (3, 2, 0)


def test_every_output_renders(repos, tmp_path):
    from keycensus.exporters import FORMATS, render_format
    from keycensus.model import Inventory, utcnow

    root, sbom = repos
    r, _ = scan(root, sbom)
    inv = Inventory(generated_at=utcnow(), sources=[r])
    inv.findings = evaluate(inv.assets, Policy.default())
    for fmt in FORMATS:
        assert render_format(fmt, inv)


def test_a_missing_path_counts_as_a_gap(repos, tmp_path):
    root, sbom = repos
    r = build(source("deps", "dependencies", paths=[str(root), str(tmp_path / "gone")], sboms=[str(sbom)])).run()
    cov = r.coverage.to_dict()["scopes"]["files"]
    assert cov["expected"] == cov["scanned"] + 1 and [g["id"] for g in cov["gaps"]] == [f"files:{tmp_path / 'gone'}"]


def test_pairing_packages_get_their_own_finding(tmp_path):
    write(
        tmp_path / "chain" / "go.mod",
        """
        module example.com/chain

        go 1.24

        require github.com/supranational/blst v0.3.13
        """,
    )
    r = build(source("deps", "dependencies", paths=[str(tmp_path)])).run()
    found = {f.rule_id: f for f in evaluate(r.assets, Policy.default())}
    assert found["pairing-based-crypto"].severity == "high" and "blst" in found["pairing-based-crypto"].title
    assert "crypto-dependency-quantum-vulnerable" not in found
