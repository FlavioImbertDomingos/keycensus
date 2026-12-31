"""NCCoE SP 1800-38B (preliminary draft, December 2023), Appendix C, rebuilt as a qualification set.

Each test below is one of the guide's use cases, with the data it describes made here by the tools it names
where that data is not public. The results are summarised in docs/QUALIFICATION.md.

* C.1, TLS 1.2 from replayed traffic: real OpenSSL TLS 1.2 handshakes with each key exchange and signature
  family in its Table 3, written to a pcap. tests/integration/capture_check.sh records live traffic with
  tcpdump and reads it through Zeek too.
* C.2, SSH 2.0 from replayed traffic: one recorded session per RFC 9142 key exchange method; OpenSSH itself
  in capture_check.sh.
* C.3 and C.4, keystores on Windows and Linux: made by openssl, keytool, ssh-keygen and gpg for each Table 3
  algorithm; CI runs this on Ubuntu and on Windows.
* C.5 and C.6, executables: the `crypto-libs` source on the TLS libraries the host's own programs ship.
* C.7, source code in an IDE: the dataset in fixtures/nccoe/java, scanned from the command line (keycensus
  has no IDE plug-in).
* C.8, source code in a pull request: the same dataset in a git repository, a "hello world" change and a
  change that adds RSA, through the merge request gate.

With KEYCENSUS_REQUIRE_LAB_TOOLS=1 (set in CI) a missing tool fails a test instead of skipping it.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from keycensus.analysis import strength
from keycensus.analysis.policy import Policy, evaluate
from keycensus.cli import main
from keycensus.collectors import build

from .conftest import FIXTURES, source
from .pcapwriter import connection, write_pcap
from .test_capture import _kexinit

REQUIRE = bool(os.environ.get("KEYCENSUS_REQUIRE_LAB_TOOLS"))
JAVA = FIXTURES / "nccoe" / "java"


def need(*tools: str) -> dict[str, str]:
    found = {t: shutil.which(t) for t in tools}
    missing = [t for t, p in found.items() if not p]
    if missing:
        if REQUIRE:
            pytest.fail(f"KEYCENSUS_REQUIRE_LAB_TOOLS is set and {', '.join(missing)} is not on PATH")
        pytest.skip(f"needs {', '.join(missing)}")
    return found  # type: ignore[return-value]


def need_openssl3(path: str) -> None:
    """genpkey's DH groups, X448 and -traditional need OpenSSL 3 or later; macOS's /usr/bin/openssl is LibreSSL."""
    out = subprocess.run([path, "version"], capture_output=True, text=True).stdout
    m = re.match(r"OpenSSL (\d+)\.", out)
    if not m or int(m.group(1)) < 3:
        if REQUIRE:
            pytest.fail(f"KEYCENSUS_REQUIRE_LAB_TOOLS is set and {path} is {out.strip() or 'not OpenSSL'}")
        pytest.skip(f"needs OpenSSL 3, not {out.strip()}")


def run(*cmd, **kw):
    env = {**os.environ, "JAVA_TOOL_OPTIONS": ""}
    try:
        return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, env=env, **kw)
    except subprocess.CalledProcessError as exc:  # say what the tool said, not only its exit status
        err = (exc.stderr or b"").decode("utf-8", "replace").strip()
        raise AssertionError(f"{' '.join(str(c) for c in cmd)} exited {exc.returncode}: {err}") from None


def quantum_rules(assets) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in evaluate(assets, Policy.default()):
        if f.rule_id.startswith("quantum-vulnerable"):
            out.setdefault(f.asset_id, set()).add(f.rule_id)
    return out


# ---------------------------------------------------------------- C.1
def _cert(kind: str):
    key = rsa.generate_private_key(65537, 2048) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())
    nm = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, f"{kind}.lab.test")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
            .sign(key, hashes.SHA256()))  # fmt: skip
    return key, cert


def _tls12(tmp: Path, kind: str, cipher: str, dhparams: Path | None) -> tuple[bytes, bytes]:
    key, cert = _cert(kind)
    (tmp / f"{kind}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / f"{kind}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))  # fmt: skip
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp / f"{kind}.crt", tmp / f"{kind}.key")
    sctx.maximum_version = ssl.TLSVersion.TLSv1_2
    sctx.set_ciphers(cipher)
    if dhparams:
        sctx.load_dh_params(str(dhparams))
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname, cctx.verify_mode = False, ssl.CERT_NONE
    cctx.set_ciphers(cipher)
    cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    cli, srv = cctx.wrap_bio(cin, cout, server_hostname="lab.test"), sctx.wrap_bio(sin, sout, server_side=True)
    cs = sc = b""
    for _ in range(10):
        for end in (cli, srv):
            try:
                end.do_handshake()
            except ssl.SSLWantReadError:
                pass
        a, b = cout.read(), sout.read()
        cs, sc = cs + a, sc + b
        sin.write(a)
        cin.write(b)
        if not a and not b:
            break
    assert cli.cipher()[0] == cipher, cli.cipher()
    return cs, sc


# OpenSSL suite, certificate key, the IANA name the capture reports, the key exchange
C1 = [
    ("ECDHE-RSA-AES128-GCM-SHA256", "rsa", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ("x25519", "secp256r1")),
    ("ECDHE-ECDSA-AES256-GCM-SHA384", "ec", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", ("x25519", "secp256r1")),
    ("DHE-RSA-AES128-GCM-SHA256", "rsa", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", ("ffdhe-2048",)),
    ("AES128-GCM-SHA256", "rsa", "TLS_RSA_WITH_AES_128_GCM_SHA256", ("RSA",)),
]


def test_c1_tls12_key_exchange_and_authentication_from_traffic(tmp_path):
    tools = need("openssl")
    need_openssl3(tools["openssl"])
    dhparams = tmp_path / "dh.pem"
    run(tools["openssl"], "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048", "-out", dhparams)
    ips = []
    for n, (suite, kind, _iana, _kex) in enumerate(C1):
        cs, sc = _tls12(tmp_path, kind, suite, dhparams if suite.startswith("DHE") else None)
        ips += connection(("192.0.2.10", 50000 + n), ("192.0.2.20", 8441 + n), cs, sc)
    r = build(source("c1", "capture", paths=[str(write_pcap(tmp_path / "c1.pcap", ips))])).run()
    by = {a.native_id: a for a in r.assets}
    q = quantum_rules(r.assets)
    for n, (_suite, kind, iana, kex) in enumerate(C1):
        ep = by[f"192.0.2.20:{8441 + n}"]
        assert ep.protocol_version == "TLSv1.2" and ep.cipher_suites == [iana], ep
        assert ep.key_exchange in kex, (iana, ep.key_exchange)
        assert "quantum-vulnerable-key-exchange" in q[ep.id], iana  # vulnerable key exchange: detected
        if "ECDHE" in iana or "DHE" in iana:  # the server signs its key exchange with the certificate's key
            sig = next(iter(ep.extra["capture"]["server_signatures"]))
            assert sig.startswith("ecdsa" if kind == "ec" else "rsa"), sig
    certs = [a for a in r.assets if a.kind == "certificate"]
    assert {c.algorithm for c in certs} == {"RSA", "EC"}  # vulnerable authentication: detected
    assert all("quantum-vulnerable" in q[c.id] for c in certs)


# ---------------------------------------------------------------- C.2
# RFC 9142 key exchange method names, and whether keycensus calls them weak (SHA-1, or SHOULD NOT / MUST NOT)
RFC9142 = {
    "curve25519-sha256": False, "curve448-sha512": False, "diffie-hellman-group-exchange-sha1": True,
    "diffie-hellman-group-exchange-sha256": False, "diffie-hellman-group1-sha1": True,
    "diffie-hellman-group14-sha1": True, "diffie-hellman-group14-sha256": False,
    "diffie-hellman-group15-sha512": False, "diffie-hellman-group16-sha512": False,
    "diffie-hellman-group17-sha512": False, "diffie-hellman-group18-sha512": False, "ecdh-sha2-nistp256": False,
    "ecdh-sha2-nistp384": False, "ecdh-sha2-nistp521": False, "ecmqv-sha2": True,
    "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==": True, "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==": True,
    "gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==": False, "gss-nistp256-sha256-toWM5Slw5Ew8Mqkay+al2g==": False,
    "gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==": False, "rsa1024-sha1": True, "rsa2048-sha256": False,
}  # fmt: skip


def test_c2_every_rfc9142_key_exchange_from_traffic(tmp_path):
    ips = []
    names = [*RFC9142, "mlkem768x25519-sha256", "sntrup761x25519-sha512"]
    for n, kex in enumerate(names):
        client = b"SSH-2.0-OpenSSH_9.9\r\n" + _kexinit([kex], ["ssh-ed25519"], ["aes256-gcm@openssh.com"],
                                                       ["hmac-sha2-256"])  # fmt: skip
        server = b"SSH-2.0-OpenSSH_9.6\r\n" + _kexinit([kex, "curve25519-sha256"], ["ssh-ed25519"],
                                                       ["aes256-gcm@openssh.com"], ["hmac-sha2-256"])  # fmt: skip
        ips += connection(("192.0.2.10", 51000 + n), ("192.0.2.30", 2200 + n), client, server)
    r = build(source("c2", "capture", paths=[str(write_pcap(tmp_path / "c2.pcap", ips))])).run()
    by = {a.native_id: a for a in r.assets}
    found = {(f.rule_id, f.asset_name) for f in evaluate(r.assets, Policy.default())}
    for n, kex in enumerate(names):
        ep = by[f"192.0.2.30:{2200 + n}"]
        assert ep.key_exchange == kex
        pq = kex.startswith(("mlkem", "sntrup"))
        assert ("quantum-vulnerable-key-exchange", ep.name) in found or pq, kex
        assert ("hybrid-key-exchange", ep.name) in found or not pq, kex
        assert (("ssh-weak-algorithm", ep.name) in found) == RFC9142.get(kex, False), kex


# ---------------------------------------------------------------- C.3 and C.4
def _gpg_path(gpg: str, path: Path) -> str:
    """Git for Windows' gpg is an MSYS program: it reads C:/Users/x as a relative path and wants /c/Users/x.
    A native Windows gpg (Gpg4win) takes the Windows path."""
    if os.name == "nt" and "usr" in [part.lower() for part in Path(gpg).parts]:
        return f"/{path.drive.rstrip(':').lower()}{path.as_posix()[len(path.drive) :]}"
    return str(path)


def make_keystores(d: Path) -> dict[str, list[tuple[str, str, int | None]]]:
    """Every keystore format in C.3 / C.4 for every Table 3 algorithm the format can hold. Returns
    file name -> the (kind, algorithm, size) each must give."""
    t = need("openssl", "keytool", "ssh-keygen", "gpg")
    o, kt, sk, g = t["openssl"], t["keytool"], t["ssh-keygen"], t["gpg"]
    need_openssl3(o)
    want: dict[str, list[tuple[str, str, int | None]]] = {}
    p8 = {"rsa2048": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "RSA", 2048),
          "rsa3072": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"], "RSA", 3072),
          "ecp256": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "EC", 256),
          "ecp384": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "EC", 384),
          "ed25519": (["-algorithm", "ED25519"], "Ed25519", 256), "ed448": (["-algorithm", "ED448"], "Ed448", 448),
          "x25519": (["-algorithm", "X25519"], "X25519", 256), "x448": (["-algorithm", "X448"], "X448", 448),
          "dh2048": (["-algorithm", "DH", "-pkeyopt", "group:ffdhe2048"], "DH", 2048)}  # fmt: skip
    for n, (args, alg, size) in p8.items():  # PKCS#8 (ECDH and DH keys are X25519, X448 and DH here)
        run(o, "genpkey", *args, "-out", d / f"{n}.pkcs8.pem")
        want[f"{n}.pkcs8.pem"] = [("key", alg, size)]
    run(o, "genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048", "-out", d / "dsa.prm")
    run(o, "genpkey", "-paramfile", d / "dsa.prm", "-out", d / "dsa2048.pkcs8.pem")
    (d / "dsa.prm").unlink()
    want["dsa2048.pkcs8.pem"] = [("key", "DSA", 2048)]
    run(o, "pkcs8", "-topk8", "-in", d / "rsa2048.pkcs8.pem", "-v2", "aes-256-cbc", "-passout", "pass:lab-secret",
        "-out", d / "rsa2048-encrypted.pkcs8.pem")  # fmt: skip
    want["rsa2048-encrypted.pkcs8.pem"] = [("key", "RSA", 2048)]
    run(o, "pkey", "-in", d / "ecp256.pkcs8.pem", "-outform", "DER", "-out", d / "ecp256.p8")
    want["ecp256.p8"] = [("key", "EC", 256)]
    run(o, "rsa", "-in", d / "rsa2048.pkcs8.pem", "-traditional", "-out", d / "rsa2048.pkcs1.pem")  # PKCS#1
    run(o, "rsa", "-in", d / "rsa3072.pkcs8.pem", "-RSAPublicKey_out", "-out", d / "rsa3072-public.pkcs1.pem")
    want["rsa2048.pkcs1.pem"], want["rsa3072-public.pkcs1.pem"] = [("key", "RSA", 2048)], [("key", "RSA", 3072)]
    for n, alg, size in (
        ("rsa2048", "RSA", 2048),
        ("ecp256", "EC", 256),
        ("ed25519", "Ed25519", 256),
    ):  # X.509, PKCS#12
        run(o, "req", "-x509", "-new", "-key", d / f"{n}.pkcs8.pem", "-subj", f"/CN={n}.lab.test", "-days", "365",
            "-out", d / f"{n}.crt")  # fmt: skip
        run(o, "pkcs12", "-export", "-inkey", d / f"{n}.pkcs8.pem", "-in", d / f"{n}.crt", "-passout", "pass:changeit",
            "-out", d / f"{n}.p12")  # fmt: skip
        want[f"{n}.crt"] = [("certificate", alg, size)]
        want[f"{n}.p12"] = [("key", alg, size), ("certificate", alg, size)]
    run(o, "x509", "-in", d / "rsa2048.crt", "-outform", "DER", "-out", d / "rsa2048.der")
    want["rsa2048.der"] = [("certificate", "RSA", 2048)]
    jks = {
        "rsa": (["-keyalg", "RSA", "-keysize", "2048"], "RSA", 2048),
        "ec": (["-keyalg", "EC", "-groupname", "secp256r1"], "EC", 256),
        "dsa": (["-keyalg", "DSA", "-keysize", "2048"], "DSA", 2048),
        "ed25519": (["-keyalg", "Ed25519"], "Ed25519", 256),
    }
    for alias, (args, alg, size) in jks.items():  # Java keystore
        run(
            kt,
            "-genkeypair",
            "-alias",
            alias,
            *args,
            "-dname",
            f"CN={alias}.jks.lab.test",
            "-validity",
            "365",
            "-storetype",
            "JKS",
            "-keystore",
            d / "lab.jks",
            "-storepass",
            "changeit",
            "-keypass",
            "changeit",
        )
        want.setdefault("lab.jks", []).extend([("key", alg, size), ("certificate", alg, size)])
    for n, args, alg, size in (("rsa", ["-t", "rsa", "-b", "3072"], "RSA", 3072),  # OpenSSH
                               ("ecdsa", ["-t", "ecdsa", "-b", "256"], "EC", 256),
                               ("ed25519", ["-t", "ed25519"], "Ed25519", 256)):  # fmt: skip
        run(sk, "-q", *args, "-N", "", "-C", f"{n}@lab", "-f", d / f"id_{n}")
        want[f"id_{n}"] = [("key", alg, size)]
    run(sk, "-q", "-t", "ed25519", "-N", "lab pass", "-f", d / "id_ed25519_protected")
    want["id_ed25519_protected"] = [("key", "Ed25519", 256)]
    base = "/tmp" if os.name != "nt" and Path("/tmp").is_dir() else None  # gpg-agent's socket path is short
    home = Path(tempfile.mkdtemp(prefix="g", dir=base)).resolve()  # resolve: no RUNNER~1 short names on Windows
    home.chmod(0o700)
    homedir = _gpg_path(g, home)
    gp = [g, "--homedir", homedir, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    try:
        for uid, algo in (("Lab RSA <rsa@lab.test>", "rsa3072"), ("Lab Ed25519 <ed@lab.test>", "ed25519"),
                          ("Lab P-256 <p256@lab.test>", "nistp256")):  # fmt: skip
            run(*gp, "--quick-gen-key", uid, algo, "sign,cert", "never")
        (d / "lab-public.asc").write_bytes(run(*gp, "--armor", "--export").stdout)  # OpenPGP
        (d / "lab-secret.gpg").write_bytes(run(*gp, "--export-secret-keys").stdout)
    finally:
        if shutil.which("gpgconf"):
            subprocess.run([shutil.which("gpgconf"), "--homedir", homedir, "--kill", "all"], capture_output=True)
        shutil.rmtree(home, ignore_errors=True)
    pgp = [("key", "RSA", 3072), ("key", "Ed25519", 256), ("key", "EC", 256)]
    want["lab-public.asc"], want["lab-secret.gpg"] = pgp, pgp
    return want


def test_c3_c4_every_keystore_format_and_algorithm(tmp_path, monkeypatch):
    d = tmp_path / "keystores"
    d.mkdir()
    want = make_keystores(d)
    monkeypatch.setenv("LAB_STORE_PW", "changeit")
    monkeypatch.setenv("LAB_KEY_PW", "lab-secret")
    passwords = [{"password_env": "LAB_STORE_PW"}, {"password_env": "LAB_KEY_PW"}]
    r = build(source("c34", "files", paths=[str(d)], keystore_passwords=passwords)).run()
    assert r.error is None
    q = quantum_rules(r.assets)
    got: dict[str, list] = {}
    for a in r.assets:
        name = Path(a.location.split(" ")[0].split("#")[0].split("!")[0]).name
        got.setdefault(name, []).append(a)
    missing = sorted(set(want) - set(got))
    assert not missing, f"not found: {missing}"
    for name, expected in want.items():
        seen = sorted((a.kind, a.algorithm, a.key_size) for a in got[name])
        assert seen == sorted(expected), (name, seen)
        for a in got[name]:
            assert strength.assess(a).quantum_class == "quantum-vulnerable", (name, a.algorithm)
    # every file gets a quantum finding; the exported public keys share an identity with the secret export,
    # which carries it
    flagged = {Path(a.location.split(" ")[0].split("#")[0].split("!")[0]).name for a in r.assets if a.id in q}
    # DSA is reported as disallowed today (weak-algorithm, high), which stands in for the quantum finding
    assert set(want) - {"lab-public.asc", "dsa2048.pkcs8.pem"} <= flagged, sorted(set(want) - flagged)
    dsa = {a.id for a in got["dsa2048.pkcs8.pem"]}
    assert "weak-algorithm" in {f.rule_id for f in evaluate(r.assets, Policy.default()) if f.asset_id in dsa}


# ---------------------------------------------------------------- C.5 and C.6
def _libraries(paths: list[Path]):
    r = build(source("c56", "crypto-libs", paths=[str(p) for p in paths])).run()
    assert r.error is None, r.error
    return r.assets


@pytest.mark.skipif(sys.platform != "linux", reason="C.6 is the Linux case; C.5 runs on Windows")
def test_c6_tls_libraries_in_a_linux_host():
    o = need("openssl")["openssl"]
    version = run(o, "version").stdout.decode().split()[1]  # the system OpenSSL, as its own CLI reports it
    libdirs = [Path(p) for p in ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib")]
    patterns = ("libcrypto.so.*", "libssl.so.*", "libgnutls.so.*", "libnss3.so")
    files = [f for d in libdirs if d.is_dir() for pat in patterns for f in d.glob(pat)]
    if not files and REQUIRE:
        pytest.fail("no system TLS library found")
    assets = _libraries(files + [Path(o)])
    names = {(a.algorithm, a.extra.get("version")) for a in assets}
    assert ("OpenSSL", version) in names, names


@pytest.mark.skipif(sys.platform != "win32", reason="C.5 is the Windows case")
def test_c5_tls_libraries_in_windows_programs():
    git = Path(shutil.which("git") or "").resolve()
    roots = [p for p in (git.parent.parent / "mingw64" / "bin", Path(sys.base_prefix) / "DLLs") if p.is_dir()]
    files = [f for r in roots for f in r.glob("libcrypto*.dll")]
    if not files:
        if REQUIRE:
            pytest.fail(f"no libcrypto DLL under {roots}")
        pytest.skip("no Git for Windows or Python DLLs here")
    assets = _libraries(files)
    assert {a.algorithm for a in assets} == {"OpenSSL"}
    assert all(a.extra.get("version") for a in assets) and len(assets) >= len(files)


# ---------------------------------------------------------------- C.7 and C.8
def _getinstance_lines(root: Path) -> set[tuple[str, int]]:
    return {(p.name, n) for p in root.rglob("*.java") for n, line in enumerate(p.read_text().splitlines(), 1)
            if ".getInstance(" in line}  # fmt: skip


def _occurrences(assets) -> set[tuple[str, int]]:
    out = set()
    for a in assets:
        for o in a.extra.get("occurrences") or []:
            out.add((Path(o["file"]).name, int(o["line"])))
    return out


def test_c7_rsa_and_ecdsa_calls_in_the_dataset(tmp_path):
    repo = tmp_path / "lab"
    shutil.copytree(JAVA, repo)
    if shutil.which("javac"):  # the dataset is real Java
        run(shutil.which("javac"), "-d", tmp_path / "classes", *sorted(repo.rglob("*.java")))
    r = build(source("c7", "code", paths=[str(repo)])).run()
    calls = [a for a in r.assets if a.kind == "algorithm"]
    assert _occurrences(calls) == _getinstance_lines(repo)  # every KeyPairGenerator, KeyFactory, Signature, Cipher
    assert {a.algorithm for a in calls} == {"RSA", "EC"}
    q = quantum_rules(r.assets)
    assert all(q.get(a.id) for a in calls)
    text = (repo / "src/main/java/lab/EcdsaExample.java").read_text().splitlines()
    exc = next(n for n, line in enumerate(text, 1) if "catch (SignatureException" in line)
    assert ("EcdsaExample.java", exc) not in _occurrences(calls)  # an exception class is not a crypto call


def test_c8_pull_request_scan(tmp_path):
    git = need("git")["git"]
    repo = tmp_path / "lab"
    shutil.copytree(JAVA, repo)
    g = [git, "-C", repo, "-c", "user.name=Lab", "-c", "user.email=lab@example.test", "-c", "commit.gpgsign=false"]
    run(git, "init", "-q", "-b", "main", repo)
    run(*g, "add", "-A")
    run(*g, "commit", "-q", "-m", "dataset")
    cfg = tmp_path / "c.yml"
    cfg.write_text(f"sources:\n  - name: lab\n    type: code\n    paths: ['{repo.as_posix()}']\n")

    def scan(out, *extra):
        return CliRunner().invoke(main, ["scan", "-c", str(cfg), "-o", str(tmp_path / out), "-f", "json", "-f",
                                         "sarif", *map(str, extra)])  # fmt: skip

    assert scan("main").exit_code == 0
    base = tmp_path / "main" / "inventory.json"
    run(*g, "checkout", "-q", "-b", "hello")
    main_java = repo / "src/main/java/lab/Main.java"
    main_java.write_text(main_java.read_text().replace('System.out.println(new', 'System.out.println("hello world");\n'
                                                       '        System.out.println(new'))  # fmt: skip
    run(*g, "commit", "-q", "-am", "hello world")
    r = scan("pr1", "--baseline", base, "--fail-on-quantum-increase")
    assert r.exit_code == 0, r.output  # the change adds no crypto: the gate passes

    results = json.loads((tmp_path / "pr1" / "keycensus.sarif").read_text())["runs"][0]["results"]
    where = [loc["physicalLocation"] for x in results for loc in x.get("locations") or [] if "physicalLocation" in loc]
    lines = {(Path(w["artifactLocation"]["uri"]).name, w["region"]["startLine"]) for w in where}
    assert _getinstance_lines(repo) <= lines  # every call is reported at its file and line
    (repo / "src/main/java/lab/Extra.java").write_text(
        "package lab;\n\nimport java.security.KeyPairGenerator;\n\nfinal class Extra {\n"
        '    static Object make() throws Exception {\n        return KeyPairGenerator.getInstance("RSA");\n    }\n}\n'
    )
    run(*g, "add", "-A")
    run(*g, "commit", "-q", "-m", "another RSA key")
    r = scan("pr2", "--baseline", base, "--fail-on-quantum-increase")
    assert r.exit_code == 3 and "1 more quantum-vulnerable crypto call(s)" in r.output, r.output
    assert "Extra.java:7`" in (tmp_path / "pr2" / "review.md").read_text()
