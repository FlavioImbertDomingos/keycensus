"""Collector: anything that speaks PKCS#11 -- Thales Luna, Entrust nShield,
AWS CloudHSM, Utimaco, YubiHSM, SoftHSM ...

    - name: prod-luna
      type: pkcs11
      module: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
      token_label: payments-partition       # or slot: 0
      pin_env: LUNA_PARTITION_PIN
      hardware_backed: true                 # default true; SoftHSM sets false
      fips_validated: true

Requires `pip install 'keycensus[pkcs11]'` (python-pkcs11) and the vendor's
PKCS#11 library on the same machine -- PKCS#11 is an in-process API, so the
collector has to run wherever the client library is installed (exactly like
the application that uses the HSM).

We only ever call C_FindObjects / C_GetAttributeValue on *public* attributes
(label, id, key type, size, usage flags, dates). Key values are never read.

Besides the keys, each token becomes one asset of its own (kind `library`, with `extra.hsm`): the
library and token versions (C_GetInfo, C_GetTokenInfo: firmware and hardware version) and the
post-quantum mechanisms the token offers (C_GetMechanismList, PKCS#11 3.2: ML-KEM, ML-DSA, SLH-DSA,
and the stateful hash-based signatures HSS and XMSS). A token that offers none of them gets the
`hsm-no-pqc-mechanisms` finding: its RSA and EC keys cannot be replaced in place. Each key also
records whether it was generated on the token (CKA_LOCAL) and has never left it
(CKA_NEVER_EXTRACTABLE, CKA_ALWAYS_SENSITIVE).
"""

from __future__ import annotations

import logging
from datetime import UTC, date, datetime

from ..model import (
    ALG_3DES,
    ALG_AES,
    ALG_DES,
    ALG_DH,
    ALG_DSA,
    ALG_EC,
    ALG_ED25519,
    ALG_HMAC,
    ALG_ML_DSA,
    ALG_ML_KEM,
    ALG_RSA,
    ALG_SLH_DSA,
    ALG_UNKNOWN,
    KIND_KEY,
    KIND_LIBRARY,
    STATE_ACTIVE,
    CryptoAsset,
)
from .base import Collector

log = logging.getLogger(__name__)

# Named-curve OIDs (DER of the OID) -> friendly name.  CKA_EC_PARAMS is DER.
_EC_OIDS = {
    b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07": ("P-256", 256),
    b"\x06\x05\x2b\x81\x04\x00\x22": ("P-384", 384),
    b"\x06\x05\x2b\x81\x04\x00\x23": ("P-521", 521),
    b"\x06\x05\x2b\x81\x04\x00\x21": ("P-224", 224),
    b"\x06\x05\x2b\x81\x04\x00\x0a": ("secp256k1", 256),
    b"\x06\x03\x2b\x65\x70": ("Ed25519", 256),
}


# PKCS#11 3.2 (OASIS, pkcs11t.h): post-quantum mechanisms, by CKM_ value.
PQC_MECHANISMS = {
    0x0F: "ML-KEM", 0x17: "ML-KEM",
    0x1C: "ML-DSA", 0x1D: "ML-DSA", 0x1F: "ML-DSA",
    0x2D: "SLH-DSA", 0x2E: "SLH-DSA", 0x34: "SLH-DSA",
    0x4032: "HSS", 0x4033: "HSS",
    0x4034: "XMSS", 0x4036: "XMSS", 0x4037: "XMSS",
}  # fmt: skip
PQC_ORDER = ["ML-KEM", "ML-DSA", "SLH-DSA", "HSS", "XMSS"]
# Key types (CKK_) and parameter sets (CKA_PARAMETER_SET, CKP_) for post-quantum keys on the token.
_CKK_ML_KEM, _CKK_ML_DSA, _CKK_SLH_DSA = 0x49, 0x4A, 0x4B
_CKA_PARAMETER_SET = 0x61D
_ML_KEM_SETS = {1: 512, 2: 768, 3: 1024}
_ML_DSA_SETS = {1: 44, 2: 65, 3: 87}
_CLASSICAL = {"RSA", "EC", "DSA", "DH", "Ed25519"}


def _version(v) -> str | None:
    """CK_VERSION as python-pkcs11 gives it, (major, minor), as "major.minor"."""
    if isinstance(v, tuple | list) and len(v) == 2:
        return f"{v[0]}.{v[1]}"
    return str(v) if v else None


def _text(v) -> str:
    return (v.decode(errors="replace") if isinstance(v, bytes) else str(v or "")).strip()


class Pkcs11Collector(Collector):
    type_name = "pkcs11"
    requires_extra = "pkcs11"

    def collect(self) -> list[CryptoAsset]:
        import pkcs11
        from pkcs11 import Attribute, KeyType, ObjectClass

        module = self.opt.get("module")
        if not module:
            raise ValueError("pkcs11 collector needs 'module' (path to the PKCS#11 .so/.dll)")
        lib = pkcs11.lib(module)
        token = self._find_token(lib)
        pin = self.cfg.secret("pin")
        hardware = bool(self.opt.get("hardware_backed", True))
        fips = self.opt.get("fips_validated")

        assets: list[CryptoAsset] = []
        failed: list[str] = []
        self.coverage.expect("tokens", 1)
        with token.open(user_pin=pin) if pin else token.open() as session:
            self.coverage.ok("tokens")
            for cls, key_type_name in (
                (ObjectClass.SECRET_KEY, "secret-key"),
                (ObjectClass.PRIVATE_KEY, "private-key"),
                (ObjectClass.PUBLIC_KEY, "public-key"),
            ):
                for obj in session.get_objects({Attribute.CLASS: cls}):
                    try:
                        a = self._describe(obj, key_type_name, token, hardware, fips, KeyType, Attribute)
                    except Exception as exc:  # noqa: BLE001 - one odd object shouldn't stop the scan
                        log.warning("[%s] skipping object: %s", self.name, exc)
                        failed.append(f"{type(exc).__name__}: {exc}")
                        continue
                    self.coverage.ok("objects")
                    # Which object failed cannot be named reliably, so a failure covers the whole token.
                    a.extra["coverage_scope"] = [f"tokens:{token.label}", f"objects:{token.label}"]
                    assets.append(a)
        assets.append(self._token_asset(lib, token, assets))
        if failed:
            self.coverage.gap("objects", str(token.label), f"{len(failed)} object(s) could not be read: {failed[0]}")
        return assets

    def _token_asset(self, lib, token, keys: list[CryptoAsset]) -> CryptoAsset:
        """The token itself: library and firmware versions, and the post-quantum mechanisms it offers."""
        mechanisms: list[str] | None
        why = None
        try:
            codes = {int(m) for m in token.slot.get_mechanisms()}
            found = {PQC_MECHANISMS[c] for c in codes if c in PQC_MECHANISMS}
            mechanisms = [m for m in PQC_ORDER if m in found]
        except Exception as exc:  # noqa: BLE001 - some modules refuse C_GetMechanismList to a normal user
            mechanisms, why = None, f"{type(exc).__name__}: {exc}"
            log.warning("[%s] could not list the token's mechanisms: %s", self.name, why)
        label = _text(token.label)
        model = _text(token.model)
        firmware = _version(getattr(token, "firmware_version", None))
        vulnerable = sum(1 for k in keys if k.algorithm in _CLASSICAL and k.key_type != "public-key")
        return self.asset(
            kind=KIND_LIBRARY,
            name=f"{label} ({model or 'PKCS#11 token'}" + (f", firmware {firmware})" if firmware else ")"),
            native_id=f"token:{label}/{_text(token.serial)}",
            algorithm="PKCS#11",
            location=f"token={label} manufacturer={_text(token.manufacturer_id)}",
            hardware_backed=bool(self.opt.get("hardware_backed", True)),
            extra={
                "hsm": True,
                "token_label": label,
                "token_model": model,
                "token_manufacturer": _text(token.manufacturer_id),
                "token_serial": _text(token.serial),
                "firmware_version": firmware,
                "hardware_version": _version(getattr(token, "hardware_version", None)),
                "library": _text(getattr(lib, "library_description", "")) or "PKCS#11 module",
                "library_manufacturer": _text(getattr(lib, "manufacturer_id", "")),
                "version": _version(getattr(lib, "library_version", None)),
                "cryptoki_version": _version(getattr(lib, "cryptoki_version", None)),
                "pqc_mechanisms": mechanisms,
                "pqc_mechanisms_error": why,
                "quantum_vulnerable_keys": vulnerable,
                "coverage_scope": [f"tokens:{label}"],
            },
        )

    def _find_token(self, lib):
        label = self.opt.get("token_label")
        slot_no = self.opt.get("slot")
        if label:
            return lib.get_token(token_label=label)
        slots = lib.get_slots(token_present=True)
        if slot_no is not None:
            for s in slots:
                if s.slot_id == int(slot_no):
                    return s.get_token()
            raise ValueError(f"slot {slot_no} not found")
        if not slots:
            raise ValueError("no token present")
        return slots[0].get_token()

    def _describe(self, obj, key_type_name, token, hardware, fips, KeyType, Attribute) -> CryptoAsset:  # noqa: N803
        def attr(a, default=None):
            try:
                return obj[a]
            except Exception:  # noqa: BLE001 - attribute not present / not readable
                return default

        label = attr(Attribute.LABEL) or ""
        cka_id = attr(Attribute.ID) or b""
        kt = attr(Attribute.KEY_TYPE)
        alg, size, curve = self._algorithm(kt, obj, KeyType, Attribute, attr)

        purposes = []
        for a, p in (
            (Attribute.ENCRYPT, "encrypt"), (Attribute.DECRYPT, "decrypt"),
            (Attribute.SIGN, "sign"), (Attribute.VERIFY, "verify"),
            (Attribute.WRAP, "wrap"), (Attribute.UNWRAP, "unwrap"),
            (Attribute.DERIVE, "derive"),
        ):  # fmt: skip
            if attr(a):
                purposes.append(p)

        extractable = attr(Attribute.EXTRACTABLE)
        start = _ck_date(attr(Attribute.START_DATE))
        end = _ck_date(attr(Attribute.END_DATE))

        native = cka_id.hex() if cka_id else f"{key_type_name}:{label}"
        return self.asset(
            kind=KIND_KEY,
            name=label or f"<unlabelled {key_type_name}>",
            native_id=f"{token.label}/{native}/{key_type_name}",
            algorithm=alg,
            key_size=size,
            curve=curve,
            key_type=key_type_name,
            purposes=purposes,
            created=start,
            expires=end,
            state=STATE_ACTIVE,
            exportable=bool(extractable) if extractable is not None else None,
            hardware_backed=hardware,
            fips_validated=fips,
            location=f"token={token.label} manufacturer={token.manufacturer_id.strip()}",
            extra={
                "cka_id": cka_id.hex() if cka_id else None,
                "sensitive": attr(Attribute.SENSITIVE),
                "private": attr(Attribute.PRIVATE),
                "modifiable": attr(Attribute.MODIFIABLE),
                "generated_on_token": attr(Attribute.LOCAL),
                "never_extractable": attr(Attribute.NEVER_EXTRACTABLE),
                "always_sensitive": attr(Attribute.ALWAYS_SENSITIVE),
                "token_model": token.model.strip(),
                "token_serial": token.serial.decode(errors="replace").strip()
                if isinstance(token.serial, bytes)
                else str(token.serial).strip(),
            },
        )

    @staticmethod
    def _algorithm(kt, obj, KeyType, Attribute, attr):  # noqa: N803
        if kt == KeyType.AES:
            return ALG_AES, (attr(Attribute.VALUE_LEN) or 0) * 8 or None, None
        if kt == KeyType.DES3:
            return ALG_3DES, 192, None
        if kt == getattr(KeyType, "DES2", None):
            return ALG_3DES, 128, None
        if kt == getattr(KeyType, "DES", getattr(KeyType, "_DES", None)):
            return ALG_DES, 64, None
        if kt == KeyType.RSA:
            mod = attr(Attribute.MODULUS)
            bits = attr(Attribute.MODULUS_BITS) or (len(mod) * 8 if mod else None)
            return ALG_RSA, bits, None
        if kt == KeyType.EC:
            params = attr(Attribute.EC_PARAMS) or b""
            curve, bits = _EC_OIDS.get(bytes(params), (None, None))
            return ALG_EC, bits, curve
        if kt == KeyType.DSA:
            prime = attr(Attribute.PRIME)
            return ALG_DSA, len(prime) * 8 if prime else None, None
        if kt == KeyType.DH:
            prime = attr(Attribute.PRIME)
            return ALG_DH, len(prime) * 8 if prime else None, None
        if kt == KeyType.GENERIC_SECRET:
            return ALG_HMAC, (attr(Attribute.VALUE_LEN) or 0) * 8 or None, None
        if kt == getattr(KeyType, "EC_EDWARDS", None):
            return ALG_ED25519, 256, "Ed25519"
        try:
            code = int(kt)
        except (TypeError, ValueError):
            return ALG_UNKNOWN, None, None
        if code in (_CKK_ML_KEM, _CKK_ML_DSA, _CKK_SLH_DSA):
            pset = attr(getattr(Attribute, "PARAMETER_SET", _CKA_PARAMETER_SET))
            pset = int.from_bytes(pset, "little") if isinstance(pset, bytes) else pset
            if code == _CKK_ML_KEM:
                return ALG_ML_KEM, _ML_KEM_SETS.get(pset), None
            if code == _CKK_ML_DSA:
                return ALG_ML_DSA, _ML_DSA_SETS.get(pset), None
            return ALG_SLH_DSA, None, None
        return ALG_UNKNOWN, None, None


def _ck_date(value) -> datetime | None:
    """CK_DATE -> datetime (UTC midnight). python-pkcs11 gives date or None."""
    if not value:
        return None
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    return None
