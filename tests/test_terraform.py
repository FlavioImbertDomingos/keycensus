"""The terraform source: Terraform and OpenTofu plans and state.

tests/fixtures/terraform/main.tf was planned with OpenTofu 1.11.2 (hashicorp/tls 4.4.2, hashicorp/aws 6.75.0,
hashicorp/google 8.12.0) and `tofu show -json` wrote plan.json. The tls resources were then applied, and
`tofu show -json` wrote state.json; terraform.tfstate is the state file itself. The private keys in both state
files were replaced with a placeholder; the certificates and public keys are the real ones.
azure-vault-plan.json is written by hand in the same plan format, for the azurerm, vault and acme resources.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.terraform import apigw_policy, below, cloudfront_policy, elb_policy, tls_version

from .conftest import source

FIX = Path(__file__).parent / "fixtures" / "terraform"


def _scan(*names, **opts):
    res = build(source("infra", "terraform", paths=[str(FIX / n) for n in names], **opts)).run()
    assert res.error is None
    return res


def _by_name(assets):
    return {a.name: a for a in assets}


def _rules(assets):
    out: dict[str, set[str]] = {}
    for f in evaluate(assets, Policy.default()):
        out.setdefault(f.asset_name, set()).add(f.rule_id)
    return out


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("ELBSecurityPolicy-2016-08", ("TLSv1", False, False)),
        ("ELBSecurityPolicy-TLS-1-2-2017-01", ("TLSv1.2", False, False)),
        ("ELBSecurityPolicy-FS-1-1-2019-08", ("TLSv1.1", False, False)),
        ("ELBSecurityPolicy-TLS13-1-2-2021-06", ("TLSv1.2", True, False)),
        ("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", ("TLSv1.2", True, True)),
        ("ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", ("TLSv1.3", True, True)),
        ("something-else", None),
    ],
)
def test_elb_policies(policy, expected):
    assert elb_policy(policy) == expected


def test_api_gateway_and_cloudfront_policies():
    assert apigw_policy("TLS_1_0") == ("TLSv1", True, False)
    assert apigw_policy("SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09") == ("TLSv1.2", True, True)
    assert apigw_policy("SecurityPolicy_TLS13_1_3_2025_09") == ("TLSv1.3", True, False)
    assert cloudfront_policy("TLSv1_2016") == ("TLSv1", True, True)
    assert cloudfront_policy("TLSv1.2_2021") == ("TLSv1.2", True, True)
    assert cloudfront_policy("SSLv3")[0] == "SSLv3"


def test_tls_version_spellings():
    assert [tls_version(v) for v in ("TLS1_0", "TLS_1_1", "TLSv1_2", "TLS12", "1.3", "TLSv1.1", "x")] == [
        "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.2", "TLSv1.3", "TLSv1.1", None,
    ]  # fmt: skip
    assert below("TLSv1") == ["TLSv1", "TLSv1.1"]
    assert below("TLSv1.1") == ["TLSv1.1"]
    assert below("TLSv1.2") == below("TLSv1.3") == []
    assert below("SSLv3") == ["SSLv3", "TLSv1", "TLSv1.1"]


def test_plan_from_opentofu():
    res = _scan("plan.json")
    a = _by_name(res.assets)
    assert res.coverage.to_dict()["scopes"]["files"]["scanned"] == 1

    ca_key, api_key = a["tls_private_key.ca"], a["tls_private_key.api"]
    assert (ca_key.algorithm, ca_key.curve, api_key.algorithm, api_key.key_size) == ("EC", "P-384", "RSA", 2048)
    assert ca_key.extra["terraform"] == {
        "address": "tls_private_key.ca", "type": "tls_private_key", "action": "create",
        "file": str(FIX / "plan.json"), "from": "plan", "secret_in_state": True, "secret": "private_key_pem",
    }  # fmt: skip

    # certificates take their key from the tls_private_key they refer to: the CA's own, and for the server
    # certificate the key of its certificate request, not the CA key that signs it
    ca, server = a["Payments Internal CA"], a["api.internal.example.com"]
    assert (ca.algorithm, ca.curve, ca.self_signed, ca.extra["is_ca"]) == ("EC", "P-384", True, True)
    assert (server.algorithm, server.key_size, server.self_signed) == ("RSA", 2048, False)
    assert (server.expires - server.created).days == 730  # validity_period_hours from the plan's timestamp

    assert a["aws_kms_key.payments"].rotation_enabled is False
    assert (a["aws_kms_key.signing"].algorithm, a["aws_kms_key.signing"].purposes) == ("RSA", ["sign", "verify"])
    assert a["aws_kms_key.pq_signing"].algorithm == "ML-DSA"
    assert a["aws_kms_key.signing"].rotation_enabled is None  # asymmetric KMS keys cannot rotate
    assert (a["shop.example.com"].algorithm, a["shop.example.com"].curve) == ("EC", "P-256")
    assert a["tokens"].hardware_backed is True

    web, api = a["aws_lb_listener.web (port 443)"], a["aws_lb_listener.api (port 443)"]
    assert (web.protocol_version, web.weak_versions_accepted, web.key_exchange) == (
        "TLSv1.2", ["TLSv1", "TLSv1.1"], "secp256r1")  # fmt: skip
    assert (api.protocol_version, api.weak_versions_accepted, api.key_exchange) == ("TLSv1.3", [], "X25519MLKEM768")
    viewers = a["aws_cloudfront_distribution.site (viewers)"]
    origin = a["aws_cloudfront_distribution.site (origin legacy-origin)"]
    assert (viewers.weak_versions_accepted, viewers.key_exchange) == ([], "X25519MLKEM768")
    assert origin.weak_versions_accepted == ["TLSv1", "TLSv1.1"]
    assert origin.extra["terraform"]["origin"] == "origin.example.com"
    assert a["partners.example.com"].weak_versions_accepted == ["TLSv1", "TLSv1.1"]
    assert a["google_compute_ssl_policy.legacy"].weak_versions_accepted == ["TLSv1", "TLSv1.1"]

    rules = _rules(res.assets)
    assert "terraform-state-private-key" in rules["tls_private_key.ca"]
    assert not {"key-exportable", "key-software-backed", "no-creation-date"} & rules["tls_private_key.ca"]
    assert "no-creation-date" not in rules["aws_kms_key.signing"]
    assert "rotation-disabled" in rules["aws_kms_key.payments"]
    assert {"tls-weak-protocol", "quantum-vulnerable-key-exchange", "tls13-not-offered"} <= rules[web.name]
    assert rules[api.name] == {"hybrid-key-exchange"}
    assert "cert-long-validity" in rules[server.name]


def test_findings_say_what_to_change_in_the_code():
    res = _scan("plan.json")
    by = {(f.asset_name, f.rule_id): f for f in evaluate(res.assets, Policy.default())}
    kex = by[("aws_lb_listener.web (port 443)", "quantum-vulnerable-key-exchange")]
    assert "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" in kex.remediation
    assert "From the setting ssl_policy = ELBSecurityPolicy-2016-08" in kex.detail
    origin = by[("aws_cloudfront_distribution.site (origin legacy-origin)", "tls-weak-protocol")]
    assert 'origin_ssl_protocols = ["TLSv1.2"]' in origin.remediation
    secret = by[("tls_private_key.ca", "terraform-state-private-key")]
    assert "will be there after the next apply" in secret.detail
    assert secret.severity == "high"


@pytest.mark.parametrize("name", ["state.json", "terraform.tfstate"])
def test_state_reads_the_certificates_themselves(name):
    res = _scan(name)
    a = _by_name(res.assets)
    assert set(a) == {"tls_private_key.ca", "tls_private_key.api", "Payments Internal CA",
                      "api.internal.example.com"}  # fmt: skip
    ca, server = a["Payments Internal CA"], a["api.internal.example.com"]
    assert server.issuer == ca.subject == "CN=Payments Internal CA,O=Example"
    assert server.fingerprint_sha256 and server.extra["terraform"]["from"] == "state"
    # the public key in the state links each key to the certificate made from it
    assert a["tls_private_key.api"].public_key_sha256 == server.public_key_sha256
    assert a["tls_private_key.ca"].public_key_sha256 == ca.public_key_sha256
    secret = [f for f in evaluate(res.assets, Policy.default()) if f.rule_id == "terraform-state-private-key"]
    assert len(secret) == 2 and "is there now" in secret[0].detail


def test_secrets_never_leave_the_file(tmp_path):
    state = json.loads((FIX / "terraform.tfstate").read_text())
    for r in state["resources"]:
        if r["type"] == "tls_private_key":
            r["instances"][0]["attributes"]["private_key_pem"] = "-----BEGIN PRIVATE KEY-----\nsecret\n"
    f = tmp_path / "terraform.tfstate"
    f.write_text(json.dumps(state))
    res = build(source("infra", "terraform", paths=[str(tmp_path)])).run()
    assert len(res.assets) == 4
    dumped = json.dumps([a.to_dict() for a in res.assets], default=str)
    assert "PRIVATE KEY" not in dumped and "secret\\n" not in dumped


def test_azure_vault_acme_and_plan_actions():
    res = _scan("azure-vault-plan.json")
    a = _by_name(res.assets)
    cmk, signer = a["storage-cmk"], a["signer"]
    assert (cmk.algorithm, cmk.key_size, cmk.hardware_backed, cmk.rotation_enabled) == ("RSA", 3072, True, True)
    assert cmk.purposes == ["unwrap", "wrap"]
    assert (signer.curve, signer.hardware_backed, signer.rotation_enabled) == ("P-256", False, False)
    assert (
        a["azurerm_application_gateway.front"].weak_versions_accepted == ["TLSv1", "TLSv1.1"]
        and a["azurerm_application_gateway.front"].protocol_version == "TLSv1.2"
    )
    assert a["azurerm_application_gateway.new"].protocol_version == "TLSv1.3"
    assert a["azurerm_storage_account.logs"].weak_versions_accepted == ["TLSv1", "TLSv1.1"]
    assert (
        a["azurerm_storage_account.data"].weak_versions_accepted == []
        and a["azurerm_storage_account.data"].extra["terraform"]["default"] is True
    )
    assert a["azurerm_linux_web_app.shop"].weak_versions_accepted == ["TLSv1.1"]
    assert a["azurerm_cdn_frontdoor_custom_domain.www"].weak_versions_accepted == ["TLSv1", "TLSv1.1"]
    assert a["azurerm_mssql_server.db"].extra["terraform"]["action"] == "update"
    assert (a["transit/pan"].rotation_enabled, a["transit/jwt"].exportable) == (False, True)
    # acme: the key Terraform holds, unless the certificate came from a request made elsewhere
    assert a["acme_certificate.www"].extra["terraform"]["secret_in_state"] is True
    assert "acme_certificate.csr" not in a and a["csr.example.com"].algorithm == "unknown"
    # deleted resources are gone, replaced ones are reported, an HTTP listener has no TLS to report
    assert "aws_lb_listener.old (port 8443)" not in a
    default = a["aws_lb_listener.default (port 443)"]
    assert default.extra["terraform"]["action"] == "replace" and default.extra["terraform"]["default"] is True
    assert "ELBSecurityPolicy-2016-08 (AWS's default when none is set)" in default.extra["terraform"]["setting"]
    assert not [n for n in a if n.startswith("aws_lb_listener.plain")]
    assert (
        a["aws_api_gateway_rest_api.edge"].protocol_version == "TLSv1.3"
        and a["aws_api_gateway_rest_api.edge"].weak_versions_accepted == []
    )
    assert a["http.example.com"].key_exchange == "x25519"


def test_folders_and_missing_paths(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "plan.json").write_text((FIX / "plan.json").read_text())
    (tmp_path / "app" / "package.json").write_text('{"name": "not terraform"}')
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "terraform.tfstate").write_text((FIX / "terraform.tfstate").read_text())
    res = build(source("infra", "terraform", paths=[str(tmp_path), str(tmp_path / "nope.json")])).run()
    cov = res.coverage.to_dict()["scopes"]["files"]
    assert cov["scanned"] == 1 and len(cov["gaps"]) == 1
    assert {x.extra["terraform"]["from"] for x in res.assets} == {"plan"}


def test_not_terraform(tmp_path):
    f = tmp_path / "x.json"
    f.write_text('{"format_version": "1.0", "something": []}')
    res = build(source("infra", "terraform", paths=[str(f)])).run()
    assert res.assets == [] and res.coverage.to_dict()["scopes"]["files"]["gaps"]


def test_needs_paths():
    res = build(source("infra", "terraform")).run()
    assert "needs 'paths'" in res.error
