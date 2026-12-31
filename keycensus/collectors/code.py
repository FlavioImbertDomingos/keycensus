"""Collector: cryptography in source code. Hard-coded private keys, and which algorithms the code calls.

    - name: payments-api
      type: code
      paths: [/src/payments-api, /src/batch-jobs]
      exclude: ["docs/**"]               # globs on the path relative to each root, added to the defaults
      hardcoded_keys: true               # private keys and keystores committed to the tree
      api_usage: true                    # crypto API calls in Python, Java/Kotlin, Go, JS/TS, C#, C/C++
      skip_tests: false                  # tests often hold throwaway keys; they are flagged, not skipped
      max_file_bytes: 1000000
      keystore_passwords: [{password_env: TEST_KEYSTORE_PASSWORD}]

Hard-coded keys: any file in the tree, including private keys pasted into string literals
("-----BEGIN RSA PRIVATE KEY-----\\nMIIE..." with escaped newlines and string concatenation), OpenSSH
private keys, and committed keystores (.p12, .pfx, .jks ...). Each becomes a `key` asset with
`extra.hardcoded` and the file and line, and gets a `hardcoded-private-key` finding. Placeholders
that do not parse as a key are ignored. The key itself is never stored, only its algorithm, size
and public-key fingerprint, so the inventory does not become a second copy of the leak.

API usage: one `algorithm` asset per algorithm (and size, curve and mode) per root, with every call
site in `extra.occurrences` and in the CBOM as CycloneDX evidence occurrences. That is what a PQC
migration plan needs from code: where RSA and ECDH are used, where MD5, SHA-1, DES or ECB mode still
are. Patterns match the standard APIs of each language, on a view of the code that code_analysis.py
builds: strings and comments are told apart from code, constants and one level of wrapper functions are
followed, and each call site has a confidence. Calls whose algorithm stays a variable are listed in the
source's coverage as unresolved. It reads the working tree, not git history (use gitleaks or trufflehog
for that).

A line containing `keycensus:ignore` (or the line before it) is skipped, for the MD5 that only
computes a cache key. Text after the marker is the reason (`# keycensus:ignore cache key, not security`).
Every skipped line is listed with its reason in the source's coverage and the report. With the policy rule
`ignore-without-reason` enabled, a marker with no reason does not skip the line: it is reported as usual,
with a finding that names the line.
"""

from __future__ import annotations

import base64
import fnmatch
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..model import KIND_KEY, CryptoAsset
from . import code_analysis as ca
from . import keyfiles
from .base import Collector, CollectorError
from .pem_files import keystore_passwords

log = logging.getLogger(__name__)

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist", "build", "target", ".venv", "venv",
    "__pycache__", ".tox", "site-packages", ".mypy_cache", ".pytest_cache", ".idea", ".gradle", "bower_components",
}  # fmt: skip
LANGUAGES = {
    ".py": "python",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
    ".go": "go",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".cs": "csharp",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".m": "c",
}  # fmt: skip
KEYSTORE_FILES = (".p12", ".pfx", ".jks", ".jceks", ".keystore", ".bcfks")
# Plural examples/samples only: com/example is a Java package, not a demo folder.
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|test-data|fixtures?|examples|samples|mocks?)(/|$)"
                       r"|(_test\.go|Test\.java|Tests?\.cs|\.test\.[jt]sx?|\.spec\.[jt]sx?)$|(^|/)test_[^/]*\.py$")  # fmt: skip
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|--)")
IGNORE = "keycensus:ignore"
_IGNORE_REASON = re.compile(r"keycensus:ignore\b[ \t:=\-(]*(.*)")
_COMMENT_END = re.compile(r"(\*/|-->|\)|\s)+$")


CODEOWNERS_PATHS = ("CODEOWNERS", ".github/CODEOWNERS", ".gitlab/CODEOWNERS", "docs/CODEOWNERS")


def read_codeowners(root: Path) -> list[tuple[re.Pattern, list[str]]]:
    """CODEOWNERS rules in file order (the last match wins), as (regex, owners). GitHub's syntax: a leading /
    anchors to the root, a trailing / matches a directory, * stays within a directory, ** crosses them."""
    for name in CODEOWNERS_PATHS:
        path = root / name
        if path.is_file():
            break
    else:
        return []
    rules = []
    for raw in path.read_text(errors="replace", encoding="utf-8").splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        pattern, *owners = line.split()
        anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
        pat = pattern.strip("/")
        rx = re.escape(pat).replace(r"\*\*", "\0").replace(r"\*", "[^/]*").replace(r"\?", "[^/]").replace("\0", ".*")
        rx = ("^" if anchored else "(^|.*/)") + rx + ("(/.*)?$" if not pattern.endswith("*") else "$")
        rules.append((re.compile(rx), owners))
    return rules


def owners_of(rules: list[tuple[re.Pattern, list[str]]], rel: str) -> list[str]:
    found: list[str] = []
    for rx, owners in rules:
        if rx.match(rel):
            found = owners  # the last matching line wins, even with no owners (an explicit "nobody")
    return found


def ignore_marker(lines: list[str], i: int) -> tuple[bool, str | None]:
    """Whether line i is ignored (a marker on it or on the line before), and the reason after the marker."""
    for text in (lines[i], lines[i - 1] if i else ""):
        if IGNORE in text:
            m = _IGNORE_REASON.search(text)
            reason = _COMMENT_END.sub("", m[1]).strip(" \"'#/*;>-") if m else ""
            return True, reason or None
    return False, None


PRIVATE_PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----(.*?)-----END \1-----", re.DOTALL)
_CONCAT = re.compile(r"[\"'`]\s*[+,]?\s*(?:\\\s*)?\n?\s*[\"'`]")


# ----------------------------------------------------------------- algorithm naming
def hash_name(raw: str) -> str | None:
    s = raw.lower().replace("_", "-").replace(" ", "")
    s = re.sub(r"^(?:digest|hash)-?", "", s)
    if s in ("md5", "md-5"):
        return "MD5"
    if s in ("md4", "md2"):
        return s.upper()
    if s in ("sha1", "sha-1", "sha"):
        return "SHA-1"
    m = re.fullmatch(r"sha-?(224|256|384|512)(?:[-/]?(224|256))?", s)
    if m:
        return f"SHA-{m.group(1)}" + (f"/{m.group(2)}" if m.group(2) else "")
    m = re.fullmatch(r"sha3-?(224|256|384|512)", s)
    if m:
        return f"SHA3-{m.group(1)}"
    return None


_BLOCK = {"aes": "AES", "des": "DES", "desede": "3DES", "tripledes": "3DES", "des3": "3DES", "3des": "3DES",
          "rc4": "RC4", "arc4": "RC4", "arcfour": "RC4", "rc2": "RC2", "arc2": "RC2", "bf": "Blowfish",
          "blowfish": "Blowfish", "chacha20": "ChaCha20", "camellia": "Camellia", "idea": "IDEA",
          "rijndael": "AES", "seed": "SEED", "sm4": "SM4", "cast5": "CAST5"}  # fmt: skip
_MODES = {"ecb", "cbc", "gcm", "ctr", "cfb", "ofb", "ccm", "xts", "siv", "ocb", "poly1305", "wrap", "kw"}
STREAM = {"RC4", "ChaCha20"}


def cipher_spec(spec: str, java_default_ecb: bool = False) -> dict | None:
    """'aes-256-gcm', 'AES/CBC/PKCS5Padding', 'des_ede3_cbc', 'DESede' -> {algorithm, key_size, mode}."""
    tokens = [t for t in re.split(r"[-_/ ]+", spec.strip().lower()) if t]
    if not tokens:
        return None
    first = tokens[0]
    size = None
    m = re.fullmatch(r"(aes|camellia)(128|192|256)", first)
    if m:
        first, size = m.group(1), int(m.group(2))
    if first == "des" and len(tokens) > 1 and tokens[1] in ("ede3", "ede"):
        alg, rest = "3DES", tokens[2:]
    elif first == "rsa":
        return dict(_rsa_padding(spec), algorithm="RSA", key_size=None, mode=None, purpose="encrypt")
    elif first in _BLOCK:
        alg, rest = _BLOCK[first], tokens[1:]
    else:
        return None
    mode = None
    for t in rest:
        if t.isdigit() and t in ("128", "192", "256") and size is None:
            size = int(t)
        elif t in _MODES:
            mode = t.upper()
    if alg == "AES" and mode == "WRAP":
        mode = "KW"
    if mode is None and java_default_ecb and alg not in STREAM and len(rest) == 0:
        mode = "ECB"  # Cipher.getInstance("AES") is AES/ECB/PKCS5Padding in SunJCE
    if alg in ("DES", "3DES") and size is None:
        size = 56 if alg == "DES" else 168
    return {"algorithm": alg, "key_size": size, "mode": mode, "purpose": "encrypt"}


_CURVES = {"secp256r1": "P-256", "prime256v1": "P-256", "p256": "P-256", "p-256": "P-256", "nistp256": "P-256",
           "x9-62-prime256v1": "P-256", "secp384r1": "P-384", "p384": "P-384", "p-384": "P-384", "nistp384": "P-384",
           "secp521r1": "P-521", "p521": "P-521", "p-521": "P-521", "nistp521": "P-521", "secp224r1": "P-224", "p224": "P-224",
           "secp256k1": "secp256k1",
           "bls12-381": "BLS12-381", "bls12381": "BLS12-381", "bls12-377": "BLS12-377", "bn254": "BN254",
           "bn256": "BN254", "bn128": "BN254", "alt-bn128": "BN254"}  # fmt: skip


def curve_name(raw: str) -> str | None:
    return _CURVES.get(raw.lower().replace("_", "-"))


def _compared(line: str, name: str) -> bool:
    """True when `name` on this line is only compared with (a case label, == or !=, a switch-expression arm)."""
    return bool(
        re.search(r"(?:\bcase\s+(?:[^:]*,\s*)?|[!=]=\s*)" + name + r"|" + name + r"\s*(?:=>|,[^)]*:\s*$|:\s*$)", line)
    )


def _pk(alg: str, size: int | None = None, curve: str | None = None, purpose: str = "sign") -> dict:
    bits = {"P-256": 256, "P-384": 384, "P-521": 521, "P-224": 224, "secp256k1": 256}.get(curve or "")
    return {"algorithm": alg, "key_size": size or bits, "curve": curve, "mode": None, "purpose": purpose}


def _pairing(name: str) -> dict:
    """A pairing-friendly curve named in an import; BLS12-381, which BLS signature libraries use, when none is."""
    m = re.search(r"bls12[-_]?377|bn(?:128|25[46])", name)
    return _pk("EC", curve=(curve_name(m[0]) if m else None) or "BLS12-381")


def _hash(raw: str) -> dict | None:
    h = hash_name(raw)
    return {"algorithm": h, "key_size": None, "mode": None, "purpose": "digest"} if h else None


def _size_ahead(lines: list[str], i: int, pattern: str, window: int = 6) -> int | None:
    text = "\n".join(lines[i : i + window])
    m = re.search(pattern, text)
    return int(m.group(1)) if m else None


def _hash_ahead(lines: list[str], i: int, pattern: str, window: int = 4) -> str | None:
    m = re.search(pattern, "\n".join(lines[i : i + window]))
    return hash_name(m.group(1)) if m else None


def _curve_ahead(lines: list[str], i: int, pattern: str, window: int = 6) -> str | None:
    m = re.search(pattern, "\n".join(lines[i : i + window]))
    return curve_name(m.group(1)) if m else None


def _java_kpg(alg: str, lines: list[str], i: int) -> dict | None:
    a = alg.upper()
    if a in ("RSA", "RSASSA-PSS"):
        return _pk("RSA", _size_ahead(lines, i, r"\.initialize\(\s*(\d{3,5})"))
    if a in ("EC", "ECDSA"):
        return _pk("EC", curve=_curve_ahead(lines, i, r"ECGenParameterSpec\(\s*\"([\w-]+)\"") or None)
    if a in ("ED25519", "EDDSA"):
        return _pk("Ed25519")
    if a in ("X25519", "XDH"):
        return _pk("X25519", purpose="derive")
    if a in ("DH", "DIFFIEHELLMAN"):
        return _pk("DH", _size_ahead(lines, i, r"\.initialize\(\s*(\d{3,5})"), purpose="derive")
    if a == "DSA":
        return _pk("DSA", _size_ahead(lines, i, r"\.initialize\(\s*(\d{3,5})"))
    m = re.fullmatch(r"ML-(KEM|DSA)(?:-(\d+))?", a)
    if m:
        return _pk(f"ML-{m.group(1)}", int(m.group(2)) if m.group(2) else None,
                   purpose="derive" if m.group(1) == "KEM" else "sign")  # fmt: skip
    return None


def _rsa_padding(spec: str) -> dict:
    """Padding scheme in a Java/OpenSSL transformation: RSA/ECB/OAEPWithSHA-256AndMGF1Padding, RSA/ECB/PKCS1Padding."""
    m = re.search(r"OAEP(?:With(SHA-?\d+|SHA3-\d+))?", spec, re.I)
    if m:
        h = hash_name(m.group(1)) if m.group(1) else None
        return {"scheme": "OAEP", "hash": h or ("SHA-1" if re.search(r"OAEPPadding", spec, re.I) else None)}
    if re.search(r"PKCS1", spec, re.I):
        return {"scheme": "PKCS1"}
    return {}


def _java_sig(spec: str) -> list[dict]:
    if spec.upper() == "RSASSA-PSS":
        return [dict(_pk("RSA"), scheme="PSS")]
    m = re.fullmatch(r"(\w+?)with(RSA|ECDSA|DSA|RSA/PSS|RSAandMGF1)", spec, re.I)
    if not m:
        return {"ed25519": [_pk("Ed25519")], "ml-dsa": [_pk("ML-DSA")]}.get(spec.lower(), [])
    kind = m.group(2).lower()
    pub = {"rsa": "RSA", "ecdsa": "EC", "dsa": "DSA"}.get(kind.split("/")[0].replace("andmgf1", ""), "RSA")
    h = _hash(m.group(1))
    key = _pk(pub)
    if h:
        key["hash"] = h["algorithm"]
    if pub == "RSA":
        key["scheme"] = "PSS" if ("pss" in kind or "mgf1" in kind) else "PKCS1"
    out = [key]
    if h and h["algorithm"] in ("MD5", "SHA-1", "MD2"):
        out.append(dict(h, purpose="sign"))
    return out


def _pycryptodome(alg: str, args: str) -> dict | None:
    mode = re.search(r"MODE_(\w+)", args)
    return cipher_spec(f"{alg}-{mode.group(1) if mode else ''}")


def _js_keypair(kind: str, lines: list[str], i: int) -> dict | None:
    k = kind.lower()
    if k in ("rsa", "rsa-pss"):
        return _pk("RSA", _size_ahead(lines, i, r"modulusLength\s*:\s*(\d{3,5})"))
    if k == "ec":
        return _pk("EC", curve=_curve_ahead(lines, i, r"namedCurve\s*:\s*['\"`]([\w-]+)"))
    return {"ed25519": _pk("Ed25519"), "ed448": _pk("Ed448"), "x25519": _pk("X25519", purpose="derive"),
            "x448": _pk("X448", purpose="derive"), "dsa": _pk("DSA"), "dh": _pk("DH", purpose="derive")}.get(k)  # fmt: skip


def _webcrypto(name: str, lines: list[str], i: int) -> dict | None:
    if not any("subtle" in ln for ln in lines[max(0, i - 4) : i + 1]):
        return None
    n = name.upper()
    if n.startswith("RSA"):
        key = _pk("RSA", _size_ahead(lines, i, r"modulusLength\s*:\s*(\d{3,5})"),
                  purpose="encrypt" if n == "RSA-OAEP" else "sign")  # fmt: skip
        key["scheme"] = {"RSA-OAEP": "OAEP", "RSA-PSS": "PSS", "RSASSA-PKCS1-V1_5": "PKCS1"}.get(n)
        hm = re.search(r"hash\s*:\s*['\"`](SHA-\d+)", "\n".join(lines[i : i + 6]))
        key["hash"] = hash_name(hm.group(1)) if hm else None
        return key
    if n in ("ECDSA", "ECDH"):
        return _pk("EC", curve=_curve_ahead(lines, i, r"namedCurve\s*:\s*['\"`]([\w-]+)"),
                   purpose="derive" if n == "ECDH" else "sign")  # fmt: skip
    if n.startswith("AES-"):
        return {"algorithm": "AES", "key_size": _size_ahead(lines, i, r"length\s*:\s*(128|192|256)"),
                "mode": n.split("-")[1], "purpose": "encrypt"}  # fmt: skip
    return None


# ----------------------------------------------------------------- patterns
Handler = Callable[[re.Match, list[str], int], "dict | list[dict] | None"]


@dataclass
class Pattern:
    api: str
    regex: re.Pattern
    handler: Handler


def P(api: str, rx: str, handler: Handler) -> Pattern:  # noqa: N802
    return Pattern(api, re.compile(rx), handler)


_PY_CURVES = {"SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521", "SECP256K1": "secp256k1",
              "SECP224R1": "P-224"}  # fmt: skip

PATTERNS: dict[str, list[Pattern]] = {
    "python": [
        P("hashlib", r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\s*\(", lambda m, L, i: _hash(m[1])),
        P("hashlib.new", r"\bhashlib\.new\(\s*['\"]([\w-]+)['\"]", lambda m, L, i: _hash(m[1])),
        P("cryptography hashes", r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+)\s*\(",
          lambda m, L, i: _hash(m[1])),
        P("cryptography Cipher", r"\balgorithms\.(TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED|AES|AES128|AES256|ChaCha20|"
          r"Camellia|SM4)\s*\((?:[^()]|\([^()]*\))*\)(?:\s*,\s*modes\.(\w+))?",
          lambda m, L, i: cipher_spec(f"{m[1]}-{m[2] or ''}")),
        P("pycryptodome", r"\b(DES3|DES|ARC4|ARC2|Blowfish|AES|ChaCha20|CAST)\.new\s*\(([^)]*)",
          lambda m, L, i: _pycryptodome(m[1], m[2])),
        P("cryptography rsa", r"\brsa\.generate_private_key\(",
          lambda m, L, i: _pk("RSA", _size_ahead(L, i, r"key_size\s*=\s*(\d{3,5})", 4))),
        P("cryptography ec", r"\bec\.generate_private_key\(\s*(?:curve\s*=\s*)?ec\.(SECP\w+)",
          lambda m, L, i: _pk("EC", curve=_PY_CURVES.get(m[1]))),
        P("cryptography ecdh", r"\.exchange\(\s*ec\.ECDH\(\)", lambda m, L, i: _pk("EC", purpose="derive")),
        P("cryptography eddsa/x25519", r"\b(Ed25519|Ed448|X25519|X448)PrivateKey\.generate\(",
          lambda m, L, i: _pk(m[1], purpose="derive" if m[1].startswith("X") else "sign")),
        P("cryptography dsa", r"\bdsa\.generate_private_key\(",
          lambda m, L, i: _pk("DSA", _size_ahead(L, i, r"key_size\s*=\s*(\d{3,5})", 4))),
        P("pycryptodome RSA", r"\bRSA\.generate\(\s*(\d{3,5})", lambda m, L, i: _pk("RSA", int(m[1]))),
        P("cryptography OAEP", r"\bpadding\.OAEP\(",
          lambda m, L, i: dict(_pk("RSA", purpose="encrypt"), scheme="OAEP",
                               hash=_hash_ahead(L, i, r"algorithm\s*=\s*hashes\.(SHA\d+|SHA3_\d+)\("))),
        P("cryptography PSS", r"\bpadding\.PSS\(", lambda m, L, i: dict(_pk("RSA"), scheme="PSS")),
        P("pycryptodome ECC", r"\bECC\.generate\(\s*curve\s*=\s*['\"]([\w-]+)['\"]",
          lambda m, L, i: _pk("EC", curve=curve_name(m[1]))),
        P("py_ecc", r"\b(?:from\s+py_ecc(?:\.(?:optimized_)?(bls12_381|bn128))?\s+import\s+(bls12_381|bn128|\w+)"
          r"|from\s+py_ecc\.bls\b|import\s+py_ecc\.(?:optimized_)?(bls12_381|bn128|bls))",
          lambda m, L, i: _pairing(m[1] or m[2] or m[3] or "")),
        P("blspy", r"\b(?:from\s+blspy\s+import|import\s+blspy)\b", lambda m, L, i: _pairing("")),
        P("pycryptodome hash", r"\b(MD5|SHA1|SHA256|SHA384|SHA512)\.new\(", lambda m, L, i: _hash(m[1])),
    ],
    "java": [
        P("Cipher.getInstance", r"\bCipher\.getInstance\(\s*\"([^\"]+)\"",
          lambda m, L, i: cipher_spec(m[1], java_default_ecb=True)),
        P("MessageDigest", r"\bMessageDigest\.getInstance\(\s*\"([^\"]+)\"", lambda m, L, i: _hash(m[1])),
        P("KeyPairGenerator", r"\bKeyPairGenerator\.getInstance\(\s*\"([^\"]+)\"",
          lambda m, L, i: _java_kpg(m[1], L, i)),
        P("KeyGenerator", r"\bKeyGenerator\.getInstance\(\s*\"(AES|DES|DESede|TripleDES|RC4|ARCFOUR|Blowfish|RC2)\"",
          lambda m, L, i: (lambda c: c and dict(c, key_size=_size_ahead(L, i, r"\.init\(\s*(\d{2,3})")
                                                or c["key_size"]))(cipher_spec(m[1]))),
        P("Signature", r"\bSignature\.getInstance\(\s*\"([^\"]+)\"", lambda m, L, i: _java_sig(m[1])),
        # KeyFactory turns encoded keys into key objects: the algorithm is in use even where the key pair is made
        # elsewhere (NCCoE SP 1800-38B test C.7 lists it with KeyPairGenerator and Signature)
        P("KeyFactory", r"\bKeyFactory\.getInstance\(\s*\"(RSA|EC|DSA|Ed25519|EdDSA|X25519|XDH|DH|ML-DSA[-\d]*|ML-KEM[-\d]*)\"",
          lambda m, L, i: _java_kpg(m[1], [], 0)),
        P("KeyAgreement", r"\bKeyAgreement\.getInstance\(\s*\"(ECDH|DH|X25519|XDH|DiffieHellman)\"",
          lambda m, L, i: _pk({"ECDH": "EC", "X25519": "X25519", "XDH": "X25519"}.get(m[1], "DH"), purpose="derive")),
        P("KEM", r"\bKEM\.getInstance\(\s*\"(ML-KEM(?:-\d+)?)\"", lambda m, L, i: _java_kpg(m[1], L, i)),
    ],
    "go": [
        P("crypto/md5", r"\bmd5\.(New|Sum)\b", lambda m, L, i: _hash("md5")),
        P("crypto/sha1", r"\bsha1\.(New|Sum)\b", lambda m, L, i: _hash("sha1")),
        P("crypto/sha256", r"\bsha256\.(New|Sum256|New224|Sum224)\b",
          lambda m, L, i: _hash("sha224" if "224" in m[1] else "sha256")),
        P("crypto/sha512", r"\bsha512\.(New|Sum512|New384|Sum384)\b",
          lambda m, L, i: _hash("sha384" if "384" in m[1] else "sha512")),
        P("crypto/des", r"\bdes\.(NewTripleDESCipher|NewCipher)\(",
          lambda m, L, i: cipher_spec("des-ede3" if "Triple" in m[1] else "des")),
        P("crypto/rc4", r"\brc4\.NewCipher\(", lambda m, L, i: cipher_spec("rc4")),
        P("crypto/rsa", r"\brsa\.GenerateKey\(\s*[\w.]+\s*,\s*(\d{3,5})", lambda m, L, i: _pk("RSA", int(m[1]))),
        P("crypto/ecdsa", r"\becdsa\.GenerateKey\(\s*elliptic\.(P\d+)\(\)", lambda m, L, i: _pk("EC", curve=curve_name(m[1]))),
        P("crypto/ecdh", r"\becdh\.(P256|P384|P521|X25519)\(\)\.GenerateKey",
          lambda m, L, i: _pk("X25519", purpose="derive") if m[1] == "X25519"
          else _pk("EC", curve=curve_name(m[1]), purpose="derive")),
        P("crypto/ed25519", r"\bed25519\.GenerateKey\(", lambda m, L, i: _pk("Ed25519")),
        P("crypto/elliptic", r"\belliptic\.(P224|P256|P384|P521)\(\)",
          lambda m, L, i: None if "GenerateKey(" in L[i] or _compared(L[i], rf"elliptic\.{m[1]}\(\)")
          else _pk("EC", curve=curve_name(m[1]))),
        P("crypto/mldsa", r"\bmldsa\.MLDSA(44|65|87)\(\)",
          lambda m, L, i: None if _compared(L[i], rf"mldsa\.MLDSA{m[1]}\(\)") else _pk("ML-DSA", int(m[1]))),
        P("crypto/rsa OAEP", r"\brsa\.(?:Encrypt|Decrypt)OAEP\(\s*(?:sha(\d+)\.New(\d*)\(\))?",
          lambda m, L, i: dict(_pk("RSA", purpose="encrypt"), scheme="OAEP",
                               hash=hash_name(f"sha{m[2] or m[1]}") if m[1] else None)),
        P("crypto/rsa PSS", r"\brsa\.(?:Sign|Verify)PSS\((?:[^)\n]*?\bcrypto\.(SHA\d+))?",
          lambda m, L, i: dict(_pk("RSA"), scheme="PSS", hash=hash_name(m[1]) if m[1] else None)),
        P("crypto/rsa PKCS1v15", r"\brsa\.(Sign|Verify|Encrypt|Decrypt)PKCS1v15\((?:[^)\n]*?\bcrypto\.(SHA\d+))?",
          lambda m, L, i: dict(_pk("RSA", purpose="sign" if m[1] in ("Sign", "Verify") else "encrypt"), scheme="PKCS1",
                               hash=hash_name(m[2]) if m[2] else None)),
        P("Go pairing library", r"(?m)^[ \t]*(?:import[ \t]+)?(?:[\w.]+[ \t]+)?[\"`]github\.com/"
          r"(?:supranational/blst|cloudflare/bn256|kilic/bls12-381|"
          r"herumi/bls-eth-go-binary|consensys/gnark-crypto/ecc/(?:bls12-381|bls12-377|bn254)|"
          r"cloudflare/circl/ecc/bls12381)\b", lambda m, L, i: _pairing(m[0])),
        P("crypto/mlkem", r"\bmlkem\.GenerateKey(768|1024)\(", lambda m, L, i: _pk("ML-KEM", int(m[1]), purpose="derive")),
    ],
    "javascript": [
        P("crypto.createHash", r"\bcreateHash\(\s*['\"`]([\w-]+)['\"`]", lambda m, L, i: _hash(m[1])),
        P("crypto.createCipheriv", r"\bcreate(?:De)?[Cc]ipher(?:iv)?\(\s*['\"`]([\w-]+)['\"`]",
          lambda m, L, i: cipher_spec(m[1])),
        P("crypto.generateKeyPair", r"\bgenerateKeyPair(?:Sync)?\(\s*['\"`]([\w-]+)['\"`]",
          lambda m, L, i: _js_keypair(m[1], L, i)),
        P("JavaScript pairing library", r"(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['\"`](?:@noble/curves/"
          r"(?:bls12-381|bn254)|@noble/bls12-381|@chainsafe/(?:bls|blst)|bls-eth-wasm)(?:\.js)?['\"`]",
          lambda m, L, i: _pairing(m[0])),
        P("WebCrypto", r"\bname\s*:\s*['\"`](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|AES-CBC|AES-GCM|AES-CTR|AES-KW)"
          r"['\"`]", lambda m, L, i: _webcrypto(m[1], L, i)),
    ],
    "csharp": [
        P("System.Security.Cryptography hash", r"\b(MD5|SHA1|SHA256|SHA384|SHA512)\.(Create|HashData)\(",
          lambda m, L, i: _hash(m[1])),
        P("CryptoServiceProvider hash", r"\bnew\s+(MD5|SHA1|SHA256|SHA384|SHA512)(?:CryptoServiceProvider|Managed|Cng)\(",
          lambda m, L, i: _hash(m[1])),
        P("System.Security.Cryptography cipher", r"\b(DES|TripleDES|RC2|Aes|Rijndael)\.Create\(",
          lambda m, L, i: cipher_spec(m[1])),
        P("CryptoServiceProvider cipher", r"\bnew\s+(DES|TripleDES|RC2|Rijndael|Aes)(?:CryptoServiceProvider|Managed|Cng)\(",
          lambda m, L, i: cipher_spec(m[1])),
        P("RSA", r"\b(?:new\s+RSACryptoServiceProvider|RSA\.Create)\((?!\s*\")\s*(?:keySizeInBits\s*:\s*)?(\d{3,5})?",
          lambda m, L, i: _pk("RSA", int(m[1]) if m[1] else None)),
        P("HashAlgorithmName", r"\bHashAlgorithmName\.(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\b",
          lambda m, L, i: None if _compared(L[i], rf"HashAlgorithmName\.{m[1]}") else _hash(m[1])),
        P("ECDsa", r"\bECDsa\.Create\(\s*(?:ECCurve\.NamedCurves\.(nist\w+))?",
          lambda m, L, i: _pk("EC", curve=curve_name(m[1]) if m[1] else None)),
        P("ECDiffieHellman", r"\bECDiffieHellman\.Create\(", lambda m, L, i: _pk("EC", purpose="derive")),
        P("RSAEncryptionPadding", r"\bRSAEncryptionPadding\.(Oaep(SHA\d+|SHA3_\d+)?|Pkcs1)\b",
          lambda m, L, i: dict(_pk("RSA", purpose="encrypt"), scheme="PKCS1" if m[1] == "Pkcs1" else "OAEP",
                               hash=hash_name(m[2]) if m[2] else ("SHA-1" if m[1] == "Oaep" else None))),
        P("HashAlgorithm.Create", r"\bHashAlgorithm\.Create\(\s*\"(\w+)\"", lambda m, L, i: _hash(m[1])),
        P("SymmetricAlgorithm.Create", r"\bSymmetricAlgorithm\.Create\(\s*\"(\w+)\"",
          lambda m, L, i: cipher_spec(m[1])),
        P("RSASignaturePadding", r"\bRSASignaturePadding\.(Pss|Pkcs1)\b",
          lambda m, L, i: dict(_pk("RSA"), scheme="PSS" if m[1] == "Pss" else "PKCS1")),
    ],
    "c": [
        P("OpenSSL EVP digest", r"\bEVP_(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\s*\(", lambda m, L, i: _hash(m[1])),
        P("OpenSSL digest", r"\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)(?:_Init|_Final)?\s*\(", lambda m, L, i: _hash(m[1])),
        P("OpenSSL EVP cipher", r"\bEVP_((?:aes|des|bf|rc4|rc2|chacha20|camellia|idea|cast5|sm4)\w*)\s*\(",
          lambda m, L, i: cipher_spec(m[1])),
        P("OpenSSL RSA keygen", r"\b(?:RSA_generate_key(?:_ex)?\(\s*(?:\w+\s*,\s*)?|EVP_PKEY_CTX_set_rsa_keygen_bits\(\s*\w+\s*,\s*)"
          r"(\d{3,5})", lambda m, L, i: _pk("RSA", int(m[1]))),
        P("OpenSSL EC curve", r"\bNID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1)\b",
          lambda m, L, i: _pk("EC", curve=curve_name(m[1]))),
        P("OpenSSL digest by name", r"\b(?:EVP_get_digestbyname\(|EVP_MD_fetch\([^,()]+,)\s*\"([\w-]+)\"",
          lambda m, L, i: _hash(m[1])),
        P("OpenSSL cipher by name", r"\b(?:EVP_get_cipherbyname\(|EVP_CIPHER_fetch\([^,()]+,)\s*\"([\w-]+)\"",
          lambda m, L, i: cipher_spec(m[1])),
        P("OpenSSL keygen by name", r"\bEVP_PKEY_(?:CTX_new_from_name|Q_keygen)\([^\"]*\"(RSA|EC|ED25519|X25519|DH|"
          r"ML-KEM-\d+|ML-DSA-\d+)\"", lambda m, L, i: _java_kpg(m[1], L, i)),
    ],
}  # fmt: skip
STANDALONE_MODE = {
    "csharp": re.compile(r"\bCipherMode\.(ECB|CBC|CFB|CTS|OFB)\b"),
    "python": re.compile(r"\bmodes\.(ECB)\s*\("),
}


# ----------------------------------------------------------------- data
@dataclass
class Hit:
    algorithm: str
    key_size: int | None
    curve: str | None
    mode: str | None
    purpose: str
    file: str
    line: int
    api: str
    language: str
    test: bool
    scheme: str | None = None  # RSA padding: OAEP, PSS, PKCS1
    hash: str | None = None  # the hash an RSA/ECDSA signature or OAEP uses
    unreasoned_ignore: bool = False  # marked keycensus:ignore with no reason, and the policy wants one
    # high: the algorithm is written at the call; medium: followed through a constant or a wrapper
    confidence: str = "high"
    via: str | None = None  # the constant or wrapper it was followed through


def _one_line(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()[:120]


def hit_origin(h: Hit) -> str:
    """`code` when the algorithm is written at the call, or passed as a literal to a wrapper; `constant` when it
    comes from a named constant: either way, swapping it is a code change."""
    if h.confidence == "high" or (h.via and "() at " in h.via):
        return "code"
    return "constant"


@dataclass
class _Group:
    hits: list[Hit] = field(default_factory=list)


def _norm(d: dict, api: str, rel: str, line: int, lang: str, test: bool) -> Hit:
    return Hit(d["algorithm"], d.get("key_size"), d.get("curve"), d.get("mode"), d.get("purpose", "encrypt"), rel,
               line, api, lang, test, d.get("scheme"), d.get("hash"))  # fmt: skip


def scan_api(
    text: str,
    lang: str,
    rel: str,
    test: bool,
    ignored: list[dict] | None = None,
    require_reason: bool = False,
    unresolved: list[dict] | None = None,
    analysis: str = "aware",
) -> list[Hit]:
    """API call sites in one file. Lines marked keycensus:ignore go to `ignored` (file, line, reason, what)
    instead, unless the marker has no reason and `require_reason` is set: then they are hits like any other.
    `analysis="patterns"` is the line-by-line matching keycensus used before 0.29, kept to measure against."""
    if analysis == "patterns":
        return _scan_patterns(text, lang, rel, test, ignored, require_reason)
    an = Analysis(require_reason)
    an.add(rel, lang, test, lambda: text)
    hits, ign, unres = an.run()
    if ignored is not None:
        ignored += ign
    if unresolved is not None:
        unresolved += unres
    return hits


def _scan_patterns(
    text: str, lang: str, rel: str, test: bool, ignored: list[dict] | None, require_reason: bool
) -> list[Hit]:
    lines = text.splitlines()
    hits: list[Hit] = []
    for i, line in enumerate(lines):
        if COMMENT.match(line):
            continue
        new = _line_hits(lines, i, lang, rel, test, hits)
        _keep(hits, new, lines, i, rel, ignored, require_reason)
    return hits


def _keep(
    hits: list[Hit], new: list[Hit], orig: list[str], i: int, rel: str, ignored: list[dict] | None, require_reason: bool
) -> None:
    """Add a line's hits, unless the line is marked keycensus:ignore (with a reason, if one is required)."""
    if not new:
        return
    marked, reason = ignore_marker(orig, i) if i < len(orig) else (False, None)
    if marked and (reason or not require_reason):
        if ignored is not None:
            ignored.append({"file": rel, "line": i + 1, "reason": reason,
                            "what": ", ".join(sorted({_label(h) for h in new}))})  # fmt: skip
        return
    for h in new:
        h.unreasoned_ignore = marked
    hits += new


def _label(h: Hit) -> str:
    return (
        h.algorithm
        + (f"-{h.curve}" if h.curve else f"-{h.key_size}" if h.key_size else "")
        + (f"/{h.mode}" if h.mode else "")
    )


def _match_hits(p: Pattern, m: re.Match, lines: list[str], i: int, lang: str, rel: str, test: bool) -> list[Hit]:
    try:
        res = p.handler(m, lines, i)
    except (ValueError, TypeError, IndexError):
        res = None
    return [_norm(d, p.api, rel, i + 1, lang, test) for d in ([res] if isinstance(res, dict) else (res or []))
            if d and d.get("algorithm")]  # fmt: skip


def _standalone_mode(lines: list[str], i: int, lang: str, prior_hits: list[Hit]) -> None:
    # `aes.Mode = CipherMode.ECB;` -- attach to the last block cipher created above, in this file
    rx = STANDALONE_MODE.get(lang)
    if rx and (m := rx.search(lines[i])):
        prior = [h for h in prior_hits if h.line > i + 1 - 30 and h.algorithm not in STREAM and h.purpose == "encrypt"
                 and h.algorithm in set(_BLOCK.values())]  # fmt: skip
        if prior and prior[-1].mode is None:
            prior[-1].mode = m[1].upper()


def _line_hits(lines: list[str], i: int, lang: str, rel: str, test: bool, prior: list[Hit]) -> list[Hit]:
    new: list[Hit] = []
    for p in PATTERNS.get(lang, []):
        for m in p.regex.finditer(lines[i]):
            new += _match_hits(p, m, lines, i, lang, rel, test)
    _standalone_mode(lines, i, lang, prior + new)
    return new


_FROM_HASHLIB = re.compile(r"^[ \t]*from[ \t]+hashlib[ \t]+import[ \t]+\(?([^)\n]+)\)?", re.M)
_HASHLIB_NAMES = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512"}


def _imported_hashlib(view: ca.View, rel: str, test: bool) -> list[tuple[int, Hit]]:
    """`from hashlib import md5` and later `md5(data)`: the same call as hashlib.md5()."""
    names: dict[str, str] = {}
    for m in _FROM_HASHLIB.finditer(view.text):
        for part in m.group(1).split(","):
            bits = part.split()
            if bits and bits[0] in _HASHLIB_NAMES:
                names[bits[2] if len(bits) == 3 and bits[1] == "as" else bits[0]] = bits[0]
    if not names:
        return []
    rx = re.compile(r"(?<![\w.])(" + "|".join(map(re.escape, names)) + r")\s*\(")
    out = []
    for m in rx.finditer(view.text):
        i = view.line_of(m.start())
        if view.in_string(m.start()) or re.search(r"\bdef\s+$", view.lines[i][: m.start() - view.starts[i]]):
            continue
        d = _hash(names[m.group(1)])
        if d:
            out.append((i, _norm(d, "hashlib (imported)", rel, i + 1, "python", test)))
    return out


def _reassigned_in_function(f: _File, name: str, off: int) -> bool:
    fns = [fn for fn in f.funcs if fn.start <= off < fn.end]
    if not fns:
        return False
    fn = min(fns, key=lambda x: x.end - x.start)
    return len(ca.assignments(f.load()[fn.start : fn.end], name)) > 1


def _conditional(rhs: str, lang: str) -> list[str] | None:
    """The two values of `c ? "a" : "b"` (or Python's `"a" if c else "b"`), else None."""
    m = re.fullmatch(r"(.+?)\s+if\s+.+?\s+else\s+(.+)", rhs.strip()) if lang == "python" else \
        re.fullmatch(r"[^?]+\?\s*(.+?)\s*:\s*(.+)", rhs.strip())  # fmt: skip
    return [m.group(1), m.group(2)] if m else None


# ----------------------------------------------------------------- language-aware analysis
@dataclass
class _File:
    rel: str
    lang: str
    test: bool
    load: Callable[[], str]
    funcs: list[ca.Function] = field(default_factory=list)
    consts: ca.Constants = field(default_factory=ca.Constants)


@dataclass
class _Wrapper:
    name: str
    lang: str
    params: list[str]
    defaults: dict[int, str]
    algorithm_params: set[int]  # the parameters that end up in the algorithm name
    pattern: Pattern
    template: str
    file: str
    line: int  # where the function is defined


class Analysis:
    """All the code files of one root, read together so constants and wrappers are followed across files."""

    MAX_UNRESOLVED = 500

    def __init__(self, require_reason: bool = False) -> None:
        self.require_reason = require_reason
        self.files: list[_File] = []

    def add(self, rel: str, lang: str, test: bool, load: Callable[[], str]) -> None:
        self.files.append(_File(rel, lang, test, load))

    # ------------------------------------------------------------ pass 1: names
    def _index(self) -> None:
        self.qualified: dict[str, dict[str, set]] = {}
        self.bare: dict[str, dict[str, set]] = {}
        self.bare_dirty: dict[str, set[str]] = {}
        self.defs: dict[str, dict[str, int]] = {}
        for f in self.files:
            text = f.load()
            if f.lang == "python":
                f.funcs, f.consts = ca.python_info(text, Path(f.rel).stem)
            else:
                toks = ca.tokens(text, f.lang)
                f.funcs = ca.functions(text, f.lang, ca.blanked(text, toks, strings=True))
                f.consts = ca.constants(text, f.lang, ca.blanked(text, toks, strings=False), Path(f.rel).stem)
            for k, v in f.consts.qualified.items():
                self.qualified.setdefault(f.lang, {}).setdefault(k, set()).update(v)
            for k, v in f.consts.local.items():
                self.bare.setdefault(f.lang, {}).setdefault(k, set()).update(v)
            self.bare_dirty.setdefault(f.lang, set()).update(f.consts.dirty)
            for fn in f.funcs:
                d = self.defs.setdefault(f.lang, {})
                d[fn.name] = d.get(fn.name, 0) + 1

    def _resolver(self, f: _File, params: bool) -> ca.Resolver:
        qualified = self.qualified.get(f.lang, {})
        bare, dirty = self.bare.get(f.lang, {}), self.bare_dirty.get(f.lang, set())

        def resolve(ident: str, off: int) -> tuple[str | int, str] | None:
            if "." not in ident:
                inside = [fn for fn in f.funcs if fn.start <= off < fn.end and ident in fn.params]
                if inside:  # a parameter hides a constant of the same name
                    fn = min(inside, key=lambda x: x.end - x.start)
                    idx = fn.params.index(ident)
                    return (f"{ca.PARAM}{idx}", f"param:{fn.name}:{idx}") if params else None
            name = ident.removeprefix("this.").removeprefix("self.")
            if "." not in ident and _reassigned_in_function(f, ident, off):
                return None  # a local variable given more than one value: read by _local_variable instead
            if "." not in name:
                if name in f.consts.local:
                    v = f.consts.get(name)
                    return (v, f"constant {name}") if v is not None else None
                vals = bare.get(name)
                if vals and len(vals) == 1 and name not in dirty:
                    return next(iter(vals)), f"constant {name}"
                return None
            vals = qualified.get(name)
            if vals and len(vals) == 1:
                return next(iter(vals)), f"constant {name}"
            return None

        return resolve

    # ------------------------------------------------------------ passes 2 and 3
    def run(self) -> tuple[list[Hit], list[dict], list[dict]]:
        self._index()
        hits: list[Hit] = []
        ignored: list[dict] = []
        unresolved: list[dict] = []
        wrappers: dict[str, dict[str, _Wrapper]] = {}
        self.wrapper_sites: set[tuple[str, int]] = set()
        views = []
        for f in self.files:
            text = f.load()
            toks = ca.tokens(text, f.lang)
            view = ca.build_view(text, toks, self._resolver(f, params=False))
            unres = ca.unresolved_calls(view, f.lang)
            if unres and any(fn.params for fn in f.funcs):  # an algorithm-by-name call with a variable: a wrapper?
                pview = ca.build_view(text, toks, self._resolver(f, params=True))
                self._find_wrappers(f, pview, wrappers)
            orig = text.split("\n")
            views.append((f, view, orig))
            # each pattern runs over the whole file once; its matches are then taken line by line, in order
            by_line: dict[int, list[Hit]] = {}
            for p in PATTERNS.get(f.lang, []):
                for m in p.regex.finditer(view.text):
                    if view.in_string(m.start()):
                        continue
                    i = view.line_of(m.start())
                    found = _match_hits(p, m, view.lines, i, f.lang, f.rel, f.test)
                    consts = [
                        h.split(" ", 1)[1] for h in view.overlaps(m.start(), m.end()) if h.startswith("constant ")
                    ]
                    for h in found if consts else []:
                        h.confidence, h.via = "medium", ", ".join(consts)
                    by_line.setdefault(i, []).extend(found)
            if f.lang == "python":
                for i, h in _imported_hashlib(view, f.rel, f.test):
                    by_line.setdefault(i, []).append(h)
            mode_rx = STANDALONE_MODE.get(f.lang)
            mode_lines = {view.line_of(m.start()) for m in mode_rx.finditer(view.text)} if mode_rx else set()
            file_hits: list[Hit] = []
            for i in sorted(set(by_line) | mode_lines):
                new = by_line.get(i, [])
                _standalone_mode(view.lines, i, f.lang, file_hits + new)
                before = len(hits)
                _keep(hits, new, orig, i, f.rel, ignored, self.require_reason)
                file_hits += hits[before:]
            for i, api, arg in unres:
                if (f.rel, i) in self.wrapper_sites:
                    continue  # read at each call of the wrapper instead
                local = self._local_variable(f, text, view, i, arg)
                if local:
                    _keep(hits, local, orig, i, f.rel, ignored, self.require_reason)
                    continue
                if i >= len(orig) or not ignore_marker(orig, i)[0]:
                    unresolved.append({"file": f.rel, "line": i + 1, "api": api, "argument": arg,
                                       **self._origin(f, arg), **({"test": True} if f.test else {})})  # fmt: skip
        for f, view, orig in views:
            hits += self._wrapper_calls(f, view, orig, wrappers.get(f.lang, {}), ignored, unresolved)
        unresolved.sort(key=lambda r: (r["file"], r["line"]))
        return hits, ignored, unresolved[: self.MAX_UNRESOLVED]

    def _local_variable(self, f: _File, text: str, view: ca.View, i: int, arg: str) -> list[Hit]:
        """A call whose algorithm is a local variable, read from the literals assigned to it in the same function:
        `String t = TRANSFORMATION; Cipher.getInstance(t)`, one value per branch of a switch, or the two sides of
        a conditional; each a literal or a constant the analysis can read. Nothing when the variable is a parameter or a field, or is ever given anything else."""
        if not re.fullmatch(r"[A-Za-z_]\w*", arg):
            return []
        off = view.starts[i]
        fns = [fn for fn in f.funcs if fn.start <= off < fn.end]
        if not fns:
            return []
        fn = min(fns, key=lambda x: x.end - x.start)
        body = text[fn.start : fn.end]
        if arg in fn.params or re.search(
            r"(?:self|this)\." + arg + r"\s*=(?!=)|\b" + arg + r"\s*(?:[-+*/|&]|\?\?)=", body
        ):
            return []
        resolve = self._resolver(f, params=False)

        def value(expr: str) -> str | int | None:
            expr = expr.strip().rstrip(";").strip()
            lit = ca._literal(expr)
            if lit is None and re.fullmatch(r"[A-Za-z_][\w.]*", expr) and expr != arg:
                got = resolve(expr, off)
                lit = got[0] if got and not str(got[0]).startswith(ca.PARAM) else None
            return lit

        values: list[str | int] = []
        for rhs in ca.assignments(body, arg):
            branches = _conditional(rhs, f.lang) or [rhs]
            lits = [value(b) for b in branches]
            if not lits or any(v is None for v in lits):
                return []
            values += [v for v in lits if v not in values]
        line = view.lines[i]
        m = re.search(r"([(,]\s*)" + re.escape(arg) + r"(\s*[,)])", line)
        if not values or not m:
            return []
        out: list[Hit] = []
        for v in values:
            lit = f'"{v}"' if isinstance(v, str) else str(v)
            synth = line[: m.start()] + m.group(1) + lit + m.group(2) + line[m.end() :]
            at = m.start() + len(m.group(1))
            for p in PATTERNS.get(f.lang, []):
                for pm in p.regex.finditer(synth):
                    if not pm.start() <= at <= pm.end():
                        continue
                    for h in _match_hits(p, pm, [synth] + view.lines[i + 1 : i + 8], 0, f.lang, f.rel, f.test):
                        h.line, h.confidence, h.via = i + 1, "medium", f"local variable {arg}"
                        out.append(h)
        return out

    def _origin(self, f: _File, arg: str) -> dict[str, str]:
        """Where an algorithm the analysis could not read comes from: `configuration` when the argument reads
        an environment variable, a configuration file or framework settings, directly or through one
        assignment (in this file; for a constant-style or qualified name, also the only assignment to it in
        another file of the language); else `unknown`."""
        if ca.reads_config(arg, f.lang):
            return {"origin": "configuration", "from": arg[:120]}
        name = re.sub(r"\(.*$|\[.*$", "", arg).split(".")[-1]
        if not name or not re.fullmatch(r"[A-Za-z_]\w*", name):
            return {"origin": "unknown"}
        for rhs in ca.assignments(f.load(), name):
            if ca.reads_config(rhs, f.lang):
                return {"origin": "configuration", "from": _one_line(rhs if rhs.startswith("@") else f"{name} = {rhs}")}
        if not ("." in arg or name.isupper()):
            return {"origin": "unknown"}  # a local name: another file's assignment to the same name is not it
        elsewhere = [r for g in self.files if g is not f and g.lang == f.lang for r in ca.assignments(g.load(), name)]
        if len(elsewhere) == 1 and ca.reads_config(elsewhere[0], f.lang):
            return {"origin": "configuration", "from": _one_line(f"{name} = {elsewhere[0]}")}
        return {"origin": "unknown"}

    def _find_wrappers(self, f: _File, pview: ca.View, wrappers: dict[str, dict[str, _Wrapper]]) -> None:
        """A function whose parameter is the algorithm of a crypto API call is a wrapper for that call."""
        for i, line in enumerate(pview.lines):
            if ca.PARAM not in line:
                continue
            for p in PATTERNS.get(f.lang, []):
                for m in p.regex.finditer(line):
                    start, end = pview.starts[i] + m.start(), pview.starts[i] + m.end()
                    params = [h for h in pview.overlaps(start, end) if h.startswith("param:")]
                    if not params or pview.in_string(start) or _match_hits(p, m, pview.lines, i, f.lang, f.rel, f.test):
                        continue
                    _, fname, _ = params[0].split(":")
                    fn = next((x for x in f.funcs if x.name == fname), None)
                    if fn and self.defs.get(f.lang, {}).get(fname) == 1:
                        self.wrapper_sites.add((f.rel, i))
                        span = m.span(1) if m.re.groups else m.span()
                        algo = {int(x.group(1)) for x in re.finditer(ca.PARAM + r"(\d+)", line)
                                if span[0] <= x.start() < span[1]} or {int(params[0].split(":")[2])}  # fmt: skip
                        wrappers.setdefault(f.lang, {})[fname] = _Wrapper(fname, f.lang, fn.params, fn.defaults, algo,
                                                                          p, line, f.rel, fn.line)  # fmt: skip

    def _wrapper_calls(self, f: _File, view: ca.View, orig: list[str], wrappers: dict[str, _Wrapper],
                       ignored: list[dict], unresolved: list[dict]) -> list[Hit]:  # fmt: skip
        if not wrappers:
            return []
        rx = re.compile(r"(?<![\w$])(?:[A-Za-z_$][\w$]*\.)*(" + "|".join(map(re.escape, wrappers)) + r")\s*\(")
        out: list[Hit] = []
        for i, line in enumerate(view.lines):
            for m in rx.finditer(line):
                w = wrappers[m.group(1)]
                if (w.file == f.rel and w.line == i + 1) or view.in_string(view.starts[i] + m.start()):
                    continue
                if re.search(r"\b(?:def|function|func|fun)\s+$|\b[\w<>\[\]]+\s+$", line[: m.start()]) and \
                        re.search(r"\)\s*(?:throws[^{]*)?[{:]\s*$", line):  # fmt: skip
                    continue  # another definition with this name, as in an interface
                args = ca.call_args(view, i, m.end() - 1)
                if args is None:
                    continue
                bound: dict[int, str] = {}
                for n, a in enumerate(args):
                    kw = re.match(r"^(\w+)\s*=(?!=)\s*(.*)$", a, re.S)
                    if kw and kw.group(1) in w.params:
                        bound[w.params.index(kw.group(1))] = kw.group(2).strip()
                    else:
                        bound[n] = a
                synth, missing = w.template, None
                for idx in sorted(set(int(x) for x in re.findall(ca.PARAM + r"(\d+)", w.template))):
                    arg = bound.get(idx, w.defaults.get(idx))
                    if arg is None:
                        missing = missing or ("(not passed)" if idx in w.algorithm_params else None)
                        continue
                    if idx in w.algorithm_params and (ca._literal(arg) is None or ca.PARAM in arg):
                        missing = missing or arg
                    synth = synth.replace(f'"{ca.PARAM}{idx}"', arg)
                new: list[Hit] = []
                for pm in w.pattern.regex.finditer(synth):
                    found = _match_hits(w.pattern, pm, [synth], 0, f.lang, f.rel, f.test)
                    for h in found:
                        h.line, h.api = i + 1, f"{w.pattern.api} via {w.name}()"
                        h.confidence, h.via = "medium", f"{w.name}() at {w.file}:{w.line}"
                    new += found
                if not new and missing:
                    if not (ignore_marker(orig, i)[0] if i < len(orig) else False):
                        unresolved.append({"file": f.rel, "line": i + 1, "api": f"{w.pattern.api} via {w.name}()",
                                           "argument": missing[:120], **self._origin(f, missing),
                                           **({"test": True} if f.test else {})})  # fmt: skip
                    continue
                _keep(out, new, orig, i, f.rel, ignored, self.require_reason)
        return out


def normalise_pem_literal(label: str, body: str) -> bytes | None:
    """A PEM private key pasted into source: escaped newlines, quotes, concatenation, indentation."""
    body = body.replace("\\r", "").replace("\\n", "\n")
    body = _CONCAT.sub("\n", body)
    headers, b64 = [], []
    for ln in body.splitlines():
        ln = ln.strip().strip("\"'`,;\\").strip()  # never strip "+": it is a base64 character
        if not ln:
            continue
        if ":" in ln and not b64:
            headers.append(ln)
            continue
        b64.append(re.sub(r"[^A-Za-z0-9+/=]", "", ln))
    data = "".join(b64)
    if len(data) < 64:
        return None
    try:
        base64.b64decode(data + "=" * (-len(data) % 4), validate=False)
    except ValueError:
        return None
    wrapped = "\n".join(data[i : i + 64] for i in range(0, len(data), 64))
    head = ("\n".join(headers) + "\n\n") if headers else ""
    return f"-----BEGIN {label}-----\n{head}{wrapped}\n-----END {label}-----\n".encode()


# ----------------------------------------------------------------- collector
class CodeCollector(Collector):
    type_name = "code"

    def collect(self) -> list[CryptoAsset]:
        paths = self.opt.get("paths") or []
        if isinstance(paths, str):
            paths = [paths]
        if not paths:
            raise CollectorError(f"[{self.name}] code collector needs 'paths'")
        self.max_bytes = int(self.opt.get("max_file_bytes", 1_000_000))
        self.exclude = [str(g) for g in self.opt.get("exclude") or []]
        self.skip_tests = bool(self.opt.get("skip_tests", False))
        self.passwords = keystore_passwords(self.opt, self.name)
        do_keys, do_api = bool(self.opt.get("hardcoded_keys", True)), bool(self.opt.get("api_usage", True))
        self.require_reason = bool(self.opt.get("require_ignore_reason", False))
        self.ignored: list[dict] = []
        self.unresolved: list[dict] = []
        assets: list[CryptoAsset] = []
        for root in paths:
            root = Path(root).expanduser().resolve()
            if not root.is_dir():
                raise CollectorError(f"[{self.name}] {root} is not a directory")
            analysis = Analysis(self.require_reason)
            self.codeowners = read_codeowners(root)
            first = len(assets)
            for path, rel in self._walk(root):
                test = bool(TEST_PATH.search(rel))
                if test and self.skip_tests:
                    continue
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    log.info("[%s] cannot read %s: %s", self.name, path, exc)
                    continue
                if do_keys:
                    assets += self._hardcoded(root, path, rel, data, test)
                lang = LANGUAGES.get(path.suffix.lower())
                if do_api and lang and b"\x00" not in data[:8192]:
                    analysis.add(rel, lang, test, lambda p=path: p.read_bytes().decode("utf-8", "replace"))
                del data
            hits, found, unresolved = analysis.run()
            self.ignored += found
            self.unresolved += unresolved
            for row in self.ignored + self.unresolved:
                row.setdefault("repository", str(root))
            assets += self._group(root, hits)
            if self.codeowners:
                for a in assets[first:]:
                    files = [o["file"] for o in a.extra.get("occurrences") or []] or [a.extra.get("file")]
                    who = sorted({w for f in files if f for w in owners_of(self.codeowners, f)})
                    if who:
                        a.extra["codeowners"] = who
        self.coverage.ignored = self.ignored
        self.coverage.unresolved = self.unresolved
        return assets

    def _walk(self, root: Path):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_EXCLUDE_DIRS)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                rel = p.relative_to(root).as_posix()
                if any(fnmatch.fnmatch(rel, g) for g in self.exclude):
                    continue
                try:
                    if p.is_symlink() or not p.is_file() or p.stat().st_size > self.max_bytes:
                        continue
                except OSError:
                    continue
                yield p, rel

    # ---------------------------------------------------- hard-coded keys
    def _hardcoded(self, root: Path, path: Path, rel: str, data: bytes, test: bool) -> list[CryptoAsset]:
        found: list[tuple[keyfiles.Entry, int, bool]] = []
        if path.suffix.lower() in KEYSTORE_FILES or (b"\x00" in data[:8192] and keyfiles.looks_like_key_material(data)):
            try:
                found += [(e, 1, False) for e in keyfiles.parse(data, path.name, self.passwords)]
            except (keyfiles.KeyfileError, ValueError):
                pass
        elif b"PRIVATE KEY-----" in data:
            text = data.decode("utf-8", "replace")
            for m in PRIVATE_PEM.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                line_start = text.rfind("\n", 0, m.start()) + 1
                prev_start = text.rfind("\n", 0, max(line_start - 1, 0)) + 1
                marker = text[prev_start : m.start()]
                unreasoned = False
                if IGNORE in marker:  # on this line or the one before
                    mk = _IGNORE_REASON.search(marker)
                    reason = (_COMMENT_END.sub("", mk[1]).strip(" \"'#/*;>-") if mk else "") or None
                    if reason or not self.require_reason:
                        self.ignored.append({"file": rel, "line": line, "reason": reason, "what": "private key"})
                        continue
                    unreasoned = True
                pem = normalise_pem_literal(m[1], m[2])
                if pem is None:
                    continue
                try:
                    entries = keyfiles.parse(pem, path.name, self.passwords)
                except (keyfiles.KeyfileError, ValueError):
                    continue
                found += [(e, line, unreasoned) for e in entries]
        out: list[CryptoAsset] = []
        for e, line, unreasoned in found:
            if e.fields.get("kind") != KIND_KEY or e.fields.get("key_type") not in ("private-key", "secret-key"):
                continue  # certificates and public keys in a repo are not secrets
            f = dict(e.fields)
            f["extra"] = {**(f.get("extra") or {}), "hardcoded": True, "file": rel, "line": line, "repository": str(root),
                          "test_path": test}  # fmt: skip
            if e.weak_protection:
                f["extra"]["keystore_weak_protection"] = e.weak_protection
            if unreasoned:
                f["extra"]["ignore_without_reason"] = [{"file": rel, "line": line}]
            f["name"] = f"{rel}:{line}" if not f.get("name") or f["name"] == path.name else f"{rel}:{f['name']}"
            out.append(self.asset(native_id=f"code:{root}:{rel}:{line}#{e.sub}", location=f"{root}/{rel}:{line}",
                                  **f))  # fmt: skip
        return out

    # ---------------------------------------------------------- grouping
    def _group(self, root: Path, hits: list[Hit]) -> list[CryptoAsset]:
        groups: dict[tuple, list[Hit]] = {}
        for h in hits:
            groups.setdefault((h.algorithm, h.key_size, h.curve, h.mode, h.scheme, h.hash), []).append(h)
        out = []
        for (alg, size, curve, mode, scheme, hsh), hs in sorted(groups.items(), key=lambda kv: str(kv[0])):
            label = alg + (f"-{curve}" if curve else f"-{size}" if size else "") + (f"/{mode}" if mode else "")
            if scheme or hsh:
                label += f" ({', '.join(x for x in (scheme, hsh) if x)})"
            purposes = sorted({h.purpose for h in hs})
            occ = [{"file": h.file, "line": h.line, "api": h.api, "language": h.language,
                    **({"test": True} if h.test else {}),
                    **({"confidence": h.confidence, "via": h.via} if h.confidence != "high" else {})}
                   for h in hs[:200]]  # fmt: skip
            origins: dict[str, int] = {}
            for h in hs:
                if not h.test:
                    o = hit_origin(h)
                    origins[o] = origins.get(o, 0) + 1
            out.append(self.asset(
                kind="algorithm", name=f"{label} in {root.name}", native_id=f"code:{root}:{label}",
                algorithm=alg, key_size=size, curve=curve, key_type="algorithm",
                purposes=[{"digest": "digest", "derive": "derive"}.get(p, p) for p in purposes],
                location=str(root), state="active",
                extra={"mode": mode, "scheme": scheme, "hash": hsh, "occurrences": occ, "occurrence_count": len(hs),
                       "files": len({h.file for h in hs}), "languages": sorted({h.language for h in hs}),
                       "origins": origins,
                       "only_in_tests": all(h.test for h in hs), "repository": str(root),
                       "confidence": "high" if any(h.confidence == "high" for h in hs) else "medium",
                       **({"ignore_without_reason": [{"file": h.file, "line": h.line} for h in hs
                                                     if h.unreasoned_ignore]}
                          if any(h.unreasoned_ignore for h in hs) else {})},
            ))  # fmt: skip
        return out
