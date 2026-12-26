"""HSM readiness from the PKCS#11 collector: versions, post-quantum mechanisms, and post-quantum keys.

SoftHSM 2.6 offers no post-quantum mechanism (test_collectors covers that case against the real module).
A token that does is played here by a stand-in for python-pkcs11, with the PKCS#11 3.2 values from pkcs11t.h.
"""

from __future__ import annotations

import types

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.exporters import cbom, html_report
from keycensus.model import Inventory, utcnow

from .conftest import source
from .test_cyclonedx17 import validator17  # noqa: F401  (fixture)

pytest.importorskip("pkcs11")


class _Obj:
    def __init__(self, attrs):
        self.attrs = attrs

    def __getitem__(self, key):
        return self.attrs[key]


class _Session:
    def __init__(self, objects):
        self.objects = objects

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_objects(self, query):
        (cls,) = query.values()
        return [o for o in self.objects if o.attrs["class"] == cls]


def _token(objects, mechanisms):
    from pkcs11 import Mechanism

    slot = types.SimpleNamespace(get_mechanisms=lambda: [Mechanism.AES_KEY_GEN, *mechanisms])
    return types.SimpleNamespace(
        label="pq-part", model="Example HSM 9", manufacturer_id="Example Corp", serial=b"1234",
        firmware_version=(7, 9), hardware_version=(1, 0), slot=slot,
        open=lambda **kw: _Session(objects),
    )  # fmt: skip


def _run(monkeypatch, objects, mechanisms):
    import pkcs11
    from pkcs11 import Attribute

    lib = types.SimpleNamespace(library_description="Example PKCS#11", manufacturer_id="Example Corp",
                                library_version=(10, 9), cryptoki_version=(3, 2),
                                get_token=lambda token_label: _token(objects, mechanisms))  # fmt: skip
    monkeypatch.setattr(pkcs11, "lib", lambda module: lib)
    from keycensus.collectors.pkcs11 import Pkcs11Collector

    for o in objects:  # python-pkcs11 keys attributes by enum; the collector asks for these
        o.attrs = {getattr(Attribute, k.upper(), k): v for k, v in o.attrs.items()}
        o.attrs["class"] = o.attrs.pop(Attribute.CLASS)
    res = Pkcs11Collector(source("hsm", "pkcs11", module="/x.so", token_label="pq-part")).run()
    assert res.error is None, res.error
    return res


def _key(cls, key_type, label, **extra):
    from pkcs11 import ObjectClass

    return _Obj({"class": getattr(ObjectClass, cls), "key_type": key_type, "label": label, "id": label.encode(),
                 "local": True, "never_extractable": True, "always_sensitive": True, "extractable": False,
                 "sign": cls == "PRIVATE_KEY", **extra})  # fmt: skip


def test_pqc_capable_token(monkeypatch, cdx_validator, validator17):  # noqa: F811
    from pkcs11 import Mechanism

    objects = [
        _key("PRIVATE_KEY", 0x4A, "mldsa", parameter_set=3),  # CKK_ML_DSA, CKP_ML_DSA_87
        _key("PRIVATE_KEY", 0x49, "mlkem", parameter_set=2),
    ]  # CKK_ML_KEM, CKP_ML_KEM_768
    res = _run(monkeypatch, objects, [Mechanism.ML_DSA, Mechanism.ML_KEM_KEY_PAIR_GEN, 0x4033])  # + CKM_HSS
    by = {a.name: a for a in res.assets}
    assert (by["mldsa"].algorithm, by["mldsa"].key_size) == ("ML-DSA", 87)
    assert (by["mlkem"].algorithm, by["mlkem"].key_size) == ("ML-KEM", 768)
    assert by["mldsa"].extra["generated_on_token"] is True

    token = by["pq-part (Example HSM 9, firmware 7.9)"]
    ex = token.extra
    assert ex["pqc_mechanisms"] == ["ML-KEM", "ML-DSA", "HSS"]
    assert (ex["firmware_version"], ex["hardware_version"]) == ("7.9", "1.0")
    assert (ex["library"], ex["version"], ex["cryptoki_version"]) == ("Example PKCS#11", "10.9", "3.2")
    assert ex["quantum_vulnerable_keys"] == 0

    findings = evaluate(res.assets, Policy.default())
    assert not [f for f in findings if f.rule_id.startswith(("hsm-no-pqc", "crypto-library"))]
    assert not [f for f in findings if f.asset_id in (by["mldsa"].id, by["mlkem"].id)
                and f.rule_id == "quantum-vulnerable"]  # fmt: skip

    inv = Inventory(generated_at=utcnow(), sources=[res], findings=findings)
    html = html_report.render(inv)
    assert "PQC: ML-KEM, ML-DSA, HSS" in html

    for version, validator in (("1.6", cdx_validator), ("1.7", validator17)):
        bom = cbom.build(inv, version=version)
        errors = [f"{list(e.path)}: {e.message[:120]}" for e in validator.iter_errors(bom)]
        assert not errors, errors
        (dev,) = [c for c in bom["components"] if c["bom-ref"] == token.id]
        assert dev["type"] == "device" and dev["version"] == "7.9" and dev["name"] == "Example HSM 9"
        props = {p["name"]: p["value"] for p in dev["properties"]}
        assert props["keycensus:pqcMechanisms"] == "ML-KEM, ML-DSA, HSS"
        assert props["keycensus:cryptokiVersion"] == "3.2"


def test_token_without_pqc_holding_rsa(monkeypatch):
    from pkcs11 import KeyType

    objects = [_key("PRIVATE_KEY", KeyType.RSA, "rsa-a", modulus_bits=2048),
               _key("PRIVATE_KEY", KeyType.RSA, "rsa-b", modulus_bits=3072),
               _key("PUBLIC_KEY", KeyType.RSA, "rsa-a", modulus_bits=2048)]  # fmt: skip
    res = _run(monkeypatch, objects, [])
    (token,) = [a for a in res.assets if a.kind == "library"]
    assert token.extra["pqc_mechanisms"] == [] and token.extra["quantum_vulnerable_keys"] == 2
    (f,) = [f for f in evaluate(res.assets, Policy.default()) if f.rule_id == "hsm-no-pqc-mechanisms"]
    assert f.title == "pq-part (Example HSM 9, firmware 7.9) offers no post-quantum mechanism"
    assert "Its 2 RSA and elliptic-curve keys cannot be replaced in place" in f.detail
    assert "firmware 7.9" in f.detail


def test_mechanism_list_refused():
    """A module that refuses C_GetMechanismList: readiness is unknown, not "none", and there is no finding."""
    import keycensus.collectors.pkcs11 as mod

    def refuse():
        raise RuntimeError("CKR_FUNCTION_NOT_SUPPORTED")

    tok = types.SimpleNamespace(label="pq-part", model="M", manufacturer_id="X", serial=b"1",
                                firmware_version=(1, 0), hardware_version=(1, 0),
                                slot=types.SimpleNamespace(get_mechanisms=refuse))  # fmt: skip
    lib = types.SimpleNamespace(library_description="L", manufacturer_id="X", library_version=(1, 0),
                                cryptoki_version=(2, 40))  # fmt: skip
    asset = mod.Pkcs11Collector(source("hsm", "pkcs11", module="/x.so"))._token_asset(lib, tok, [])
    assert asset.extra["pqc_mechanisms"] is None
    assert "CKR_FUNCTION_NOT_SUPPORTED" in asset.extra["pqc_mechanisms_error"]
    assert not [f for f in evaluate([asset], Policy.default()) if f.rule_id == "hsm-no-pqc-mechanisms"]
