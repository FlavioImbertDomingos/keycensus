"""Signed scan records: proof that a CBOM or report existed on a date and has not changed since.

    signing:
      private_key_file: /run/secrets/keycensus-signing.pem    # or _env, _vault, _aws_secret, ...

After writing its outputs, `keycensus scan` writes `manifest.json` next to them, listing the SHA-256
of every output file, the scan time, the keycensus version, the config and policy hashes and the
signing keys' fingerprints, then one signature over the exact bytes of manifest.json per key:

* `manifest.json.sig`: Ed25519
* `manifest.json.mldsa.sig`: ML-DSA-65 (FIPS 204), a post-quantum signature

`keycensus keygen` makes both keys, in one private key file and one public key file (two PEM blocks
each), so the scan record stays verifiable after Ed25519 can be forged by a quantum computer, and stays
verifiable today by tools that only know Ed25519. A key file with only one of the two keys works too;
keys made by keycensus before 0.24 are Ed25519 only. `keycensus serve` signs each rescan the same way
and serves the signatures at /manifest.json.sig and /manifest.json.mldsa.sig.

    keycensus keygen --out keycensus-signing              # writes keycensus-signing.pem + .pub.pem
    keycensus verify ./out --public-key keycensus-signing.pub.pem [--require-ml-dsa]

`verify` checks a signature for every key in the public key file, and fails if one is missing or
wrong. An assessor needs the public key file and the folder. Keep the private key where the scanner
can read it and nobody else can; anyone holding it can sign a different inventory. For evidence that
must also prove *when* it was signed against a party you do not control, add an RFC 3161 timestamp:
this signature proves who, the manifest's timestamp is the signer's own claim. `signing.timestamp`
adds exactly that: an RFC 3161 timestamp over the Ed25519 signature (the ML-DSA-65 one when the key
has no Ed25519 half), stored as manifest.json.tsr (see keycensus.timestamp).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from . import __version__, secrets
from .model import iso, utcnow

MANIFEST = "manifest.json"
SIGNATURE = "manifest.json.sig"
MLDSA_SIGNATURE = "manifest.json.mldsa.sig"
TIMESTAMP = "manifest.json.tsr"
ED25519 = "ed25519"
MLDSA65 = "ml-dsa-65"
ALGORITHMS = (ED25519, MLDSA65)
SIG_FILES = {ED25519: SIGNATURE, MLDSA65: MLDSA_SIGNATURE}
LABELS = {ED25519: "Ed25519", MLDSA65: "ML-DSA-65"}
_PEM = re.compile(rb"-----BEGIN ([A-Z ]+)-----.+?-----END \1-----\s*", re.S)


class SigningError(Exception):
    pass


@dataclass
class SigningKeys:
    """The signing key pair(s): Ed25519, ML-DSA-65 or both. Private or public halves."""

    keys: dict[str, Any]

    @property
    def primary(self) -> str:
        """The algorithm whose signature the RFC 3161 timestamp covers."""
        return ED25519 if ED25519 in self.keys else MLDSA65

    def public(self) -> SigningKeys:
        return SigningKeys({alg: k.public_key() if hasattr(k, "public_key") else k for alg, k in self.keys.items()})

    def fingerprints(self) -> dict[str, str]:
        return {alg: fingerprint(k) for alg, k in self.public().keys.items()}


def _alg(key) -> str | None:
    if isinstance(key, Ed25519PrivateKey | Ed25519PublicKey):
        return ED25519
    if isinstance(key, MLDSA65PrivateKey | MLDSA65PublicKey):
        return MLDSA65
    return None


def keygen(prefix: str | Path, algorithms: tuple[str, ...] = ALGORITHMS) -> tuple[Path, Path]:
    """PREFIX.pem (private, mode 0600) and PREFIX.pub.pem, with one PEM block per algorithm."""
    gen = {ED25519: Ed25519PrivateKey.generate, MLDSA65: MLDSA65PrivateKey.generate}
    keys = [gen[a]() for a in ALGORITHMS if a in algorithms]
    if not keys:
        raise SigningError(f"keygen: choose from {', '.join(ALGORITHMS)}")
    key_path, pub_path = Path(f"{prefix}.pem"), Path(f"{prefix}.pub.pem")
    if key_path.exists():
        raise SigningError(f"{key_path} already exists; refusing to overwrite a signing key")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        for k in keys:
            fh.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))  # fmt: skip
    pub_path.write_bytes(b"".join(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                              serialization.PublicFormat.SubjectPublicKeyInfo)
                                  for k in keys))  # fmt: skip
    return key_path, pub_path


def fingerprint(pub) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _blocks(pem: bytes) -> list[bytes]:
    return [m.group(0) for m in _PEM.finditer(pem)]


def _collect(objs: list, what: str) -> SigningKeys:
    keys: dict[str, Any] = {}
    for obj in objs:
        alg = _alg(obj)
        if alg is None:
            raise SigningError(f"{what} must be Ed25519 or ML-DSA-65 (create one with `keycensus keygen`)")
        if alg in keys:
            raise SigningError(f"{what} holds two {LABELS[alg]} keys; keep one")
        keys[alg] = obj
    if not keys:
        raise SigningError(f"{what} holds no PEM key")
    return SigningKeys(keys)


def load_private_key(block: dict[str, Any]) -> SigningKeys:
    pem = secrets.resolve(block, "private_key", owner="signing", required=True, allow_inline=False)
    try:
        objs = [serialization.load_pem_private_key(b, password=None) for b in _blocks(pem.encode())]
    except (ValueError, TypeError) as exc:
        raise SigningError("signing: private key is not an unencrypted PEM key") from exc
    return _collect(objs, "signing: the private key")


def load_public_key(path: str | Path) -> SigningKeys:
    try:
        objs = [serialization.load_pem_public_key(b) for b in _blocks(Path(path).read_bytes())]
    except ValueError as exc:
        raise SigningError(f"{path}: not a PEM public key ({exc})") from exc
    return _collect(objs, f"{path}")


def _as_keys(key) -> SigningKeys:
    return key if isinstance(key, SigningKeys) else _collect([key], "signing key")


def build_manifest(files: dict[str, bytes], key, meta: dict[str, Any] | None = None
                   ) -> tuple[bytes, dict[str, bytes]]:  # fmt: skip
    """(manifest bytes, {signature file name: base64 signature}) for these outputs."""
    keys = _as_keys(key)
    fps = keys.fingerprints()
    manifest = {
        "tool": "keycensus",
        "version": __version__,
        "signed_at": iso(utcnow()),
        "key": fps[keys.primary],
        "keys": fps,
        **(meta or {}),
        "files": {name: hashlib.sha256(body).hexdigest() for name, body in sorted(files.items())},
    }
    body = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    sigs = {SIG_FILES[alg]: base64.b64encode(k.sign(body)) + b"\n" for alg, k in keys.keys.items()}
    return body, sigs


def stamp_signature(sig_b64: bytes, ts_cfg: dict[str, Any] | None) -> tuple[bytes | None, dict | None]:
    """RFC 3161 timestamp over the raw signature, if `signing.timestamp` is configured.
    Returns (DER reply, stamp info) or (None, error info); raises when `required` and it failed."""
    if not ts_cfg or not ts_cfg.get("urls"):
        return None, None
    from .timestamp import TimestampError, request  # noqa: PLC0415

    raw = base64.b64decode(sig_b64.strip())
    try:
        der, stamp, url = request(raw, [str(u) for u in ts_cfg["urls"]], ts_cfg.get("ca_file"),
                                  float(ts_cfg.get("timeout", 10)))  # fmt: skip
    except TimestampError as exc:
        if ts_cfg.get("required"):
            raise SigningError(f"signing.timestamp is required and failed: {exc}") from exc
        return None, {"error": str(exc)}
    return der, {**stamp.to_dict(), "url": url}


def sign_dir(out_dir: str | Path, names: list[str], key, meta: dict[str, Any] | None = None,
             ts_cfg: dict[str, Any] | None = None) -> dict[str, Any]:  # fmt: skip
    out = Path(out_dir)
    keys = _as_keys(key)
    files = {n: (out / n).read_bytes() for n in names if (out / n).is_file()}
    body, sigs = build_manifest(files, keys, meta)
    (out / MANIFEST).write_bytes(body)
    for name in SIG_FILES.values():
        (out / name).unlink(missing_ok=True)  # never leave a signature from an older key next to a new manifest
    for name, sig in sigs.items():
        (out / name).write_bytes(sig)
    fps = keys.fingerprints()
    result: dict[str, Any] = {"manifest_sha256": hashlib.sha256(body).hexdigest(), "key": fps[keys.primary],
                              "keys": fps, "files": len(files)}  # fmt: skip
    tsr, info = stamp_signature(sigs[SIG_FILES[keys.primary]], ts_cfg)
    (out / TIMESTAMP).unlink(missing_ok=True)  # never leave a stale timestamp next to a new signature
    if tsr:
        (out / TIMESTAMP).write_bytes(tsr)
    if info:
        result["timestamp"] = info
    return result


def verify_dir(out_dir: str | Path, pub, tsa_ca_file: str | None = None, require_timestamp: bool = False,
               require_ml_dsa: bool = False) -> tuple[bool, list[str]]:  # fmt: skip
    """(ok, report lines). Checks a signature for every public key given, the RFC 3161 timestamp if there
    is one, then every file."""
    out = Path(out_dir)
    pubs = _as_keys(pub).public()
    lines: list[str] = []
    try:
        body = (out / MANIFEST).read_bytes()
    except FileNotFoundError as exc:
        return False, [f"missing {exc.filename}"]
    manifest = json.loads(body)
    signed_keys = manifest.get("keys") or {ED25519: manifest.get("key")}  # a manifest from before 0.24
    sigs: dict[str, bytes] = {}
    for alg, key in pubs.keys.items():
        label = LABELS[alg]
        try:
            sig = base64.b64decode((out / SIG_FILES[alg]).read_bytes().strip())
        except FileNotFoundError:
            return False, lines + [f"missing {SIG_FILES[alg]} (the public key file has a {label} key)"]
        try:
            key.verify(sig, body)
        except InvalidSignature:
            return False, lines + [f"{label} signature INVALID: manifest.json was changed, or signed with a "
                                   "different key"]  # fmt: skip
        if signed_keys.get(alg) != fingerprint(key):
            return False, lines + [f"manifest names {label} key {signed_keys.get(alg)}, not this public key"]
        sigs[alg] = sig
        lines.append(f"{label} signature ok: key {fingerprint(key)}")
    for alg in signed_keys:
        if alg in LABELS and alg not in pubs.keys and signed_keys.get(alg):
            lines.append(f"{LABELS[alg]} signature present, not checked: the public key file has no {LABELS[alg]} "
                         "key")  # fmt: skip
    if require_ml_dsa and MLDSA65 not in sigs:
        return False, lines + ["a verified ML-DSA-65 signature was required"]
    lines.append(f"signed {manifest.get('signed_at')} (scanner's clock), keycensus {manifest.get('version')}")
    stamped = ED25519 if signed_keys.get(ED25519) else MLDSA65
    sig = sigs.get(stamped)
    if sig is None and (out / SIG_FILES[stamped]).exists():
        sig = base64.b64decode((out / SIG_FILES[stamped]).read_bytes().strip())
    ok = True
    tsr = out / TIMESTAMP
    if tsr.exists():
        from .timestamp import TimestampError  # noqa: PLC0415
        from .timestamp import verify as verify_ts  # noqa: PLC0415

        try:
            stamp = verify_ts(tsr.read_bytes(), sig or b"", tsa_ca_file)
        except TimestampError as exc:
            return False, lines + [f"timestamp INVALID: {exc}"]
        trust = "TSA chain verified" if stamp.chain_verified else "TSA NOT verified (pass --tsa-ca-file)"
        lines.append(f"timestamp ok: existed by {stamp.gen_time.isoformat()} per {stamp.tsa} ({trust})")
        if require_timestamp and not stamp.chain_verified:
            ok = False
    elif require_timestamp:
        ok = False
        lines.append("MISSING   manifest.json.tsr (a trusted timestamp was required)")
    for name, digest in manifest.get("files", {}).items():
        p = out / name
        if not p.exists():
            ok = False
            lines.append(f"MISSING   {name}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            ok = False
            lines.append(f"MODIFIED  {name}")
        else:
            lines.append(f"ok        {name}")
    return ok, lines
