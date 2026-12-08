"""Secret references: env, file, Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager."""

from __future__ import annotations

import base64
import json

import pytest
import responses

from keycensus import secrets
from keycensus.config import ConfigError, load

from .conftest import source

VAULT = "https://vault.example.com:8200"


@pytest.fixture(autouse=True)
def fresh():
    secrets.configure({})
    yield
    secrets.configure({})


def test_env_file_inline_order(tmp_path, monkeypatch):
    monkeypatch.setenv("P", "from-env")
    (tmp_path / "p").write_text("from-file\n")
    assert source("s", "x", password_file=str(tmp_path / "p"), password_env="P").secret("password") == "from-file"
    assert source("s", "x", password_env="P", password="inline").secret("password") == "from-env"
    assert source("s", "x", password="inline").secret("password") == "inline"
    with pytest.raises(ConfigError, match="password_vault"):
        source("s", "x").secret("password", required=True)


@responses.activate
def test_vault_kv2_token(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "hvs.x")
    secrets.configure({"vault": {"url": VAULT}})
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/keycensus",
                  match=[responses.matchers.header_matcher({"X-Vault-Token": "hvs.x"})],
                  json={"data": {"data": {"ctm": "s3cret", "ks5": "t0ken"}, "metadata": {"version": 3}}})  # fmt: skip
    cfg = source("ctm", "ciphertrust", password_vault="secret/data/keycensus#ctm")
    assert cfg.secret("password") == "s3cret"
    assert cfg.secret("password") == "s3cret"
    assert len(responses.calls) == 1  # cached
    with pytest.raises(ConfigError, match="holds 2 fields"):
        secrets.configure({"vault": {"url": VAULT}})
        source("x", "x", password_vault="secret/data/keycensus").secret("password")


@responses.activate
def test_vault_kv1_and_kubernetes_auth(tmp_path):
    jwt = tmp_path / "jwt"
    jwt.write_text("eyJ.sa\n")
    secrets.configure({"vault": {"url": VAULT, "auth": "kubernetes", "role": "kc", "jwt_file": str(jwt),
                                 "namespace": "ops"}})  # fmt: skip
    responses.add(responses.POST, f"{VAULT}/v1/auth/kubernetes/login",
                  match=[responses.matchers.json_params_matcher({"role": "kc", "jwt": "eyJ.sa"})],
                  json={"auth": {"client_token": "hvs.k8s"}})  # fmt: skip
    responses.add(responses.GET, f"{VAULT}/v1/kv/hsm",
                  match=[responses.matchers.header_matcher({"X-Vault-Token": "hvs.k8s", "X-Vault-Namespace": "ops"})],
                  json={"data": {"pin": "1234"}})  # fmt: skip
    assert source("hsm", "pkcs11", pin_vault="kv/hsm").secret("pin") == "1234"


@responses.activate
def test_vault_errors_name_the_reference_not_the_value(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "hvs.x")
    secrets.configure({"vault": {"url": VAULT}})
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/kc", json={"data": {"data": {"other": "TOPSECRET"},
                                                                             "metadata": {}}})  # fmt: skip
    with pytest.raises(ConfigError) as exc:
        source("x", "x", password_vault="secret/data/kc#ctm").secret("password")
    assert "secret/data/kc" in str(exc.value) and "TOPSECRET" not in str(exc.value)


def test_vault_needs_an_address(monkeypatch):
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    with pytest.raises(ConfigError, match="VAULT_ADDR"):
        source("x", "x", token_vault="secret/data/kc#t").secret("token")


def test_aws_secrets_manager(monkeypatch):
    boto3 = pytest.importorskip("boto3")
    from moto import mock_aws

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "t")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "t")
    with mock_aws():
        sm = boto3.client("secretsmanager", region_name="eu-west-1")
        arn = sm.create_secret(Name="kc/ctm", SecretString=json.dumps({"password": "pw1", "user": "kc"}))["ARN"]
        sm.create_secret(Name="kc/plain", SecretString="just-a-string")
        assert source("x", "x", password_aws_secret=f"{arn}#password").secret("password") == "pw1"
        secrets.configure({"aws": {"region": "eu-west-1"}})
        assert source("x", "x", password_aws_secret="kc/plain").secret("password") == "just-a-string"
        with pytest.raises(ConfigError, match="not JSON"):
            source("x", "x", password_aws_secret="kc/plain#password").secret("password")


@responses.activate
def test_azure_key_vault_secret(monkeypatch):
    monkeypatch.setenv("AZT", "eyJ.kv")
    secrets.configure({"azure": {"token_env": "AZT"}})
    url = "https://kc-kv.vault.azure.net/secrets/ctm-password"
    responses.add(responses.GET, url, match=[responses.matchers.header_matcher({"Authorization": "Bearer eyJ.kv"})],
                  json={"value": "azpw", "id": f"{url}/abc"})  # fmt: skip
    assert source("x", "x", password_azure_secret=url).secret("password") == "azpw"


@responses.activate
def test_gcp_secret_manager(monkeypatch):
    monkeypatch.setenv("GT", "ya29.x")
    secrets.configure({"gcp": {"token_env": "GT"}})
    responses.add(responses.GET,
                  "https://secretmanager.googleapis.com/v1/projects/acme/secrets/ctm/versions/latest:access",
                  json={"payload": {"data": base64.b64encode(b'{"password": "gpw"}').decode()}})  # fmt: skip
    assert source("x", "x", password_gcp_secret="projects/acme/secrets/ctm#password").secret("password") == "gpw"


def test_describe_lists_references_only():
    opts = {"password_vault": "secret/data/kc#ctm", "token_env": "T", "url": "https://x", "password": "inline"}
    assert secrets.describe(opts) == ["password_vault=secret/data/kc#ctm", "token_env=T"]


def test_config_load_configures_backends(tmp_path, monkeypatch):
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    (tmp_path / "k.yml").write_text(
        "secrets:\n  vault: {url: https://vault.internal:8200}\nsources:\n  - {name: a, type: pem, paths: [/tmp]}\n"
    )
    cfg = load(tmp_path / "k.yml")
    assert secrets._vault_cfg()["url"] == "https://vault.internal:8200"
    assert len(cfg.config_sha256) == 64


# ---------------------------------------------------------------- AppRole
def _approle(tmp_path, **extra):
    (tmp_path / "role-id").write_text("rid-123\n")
    (tmp_path / "secret-id").write_text("sid-456\n")
    cfg = {"url": VAULT, "auth": "approle", "role_id_file": str(tmp_path / "role-id"),
           "secret_id_file": str(tmp_path / "secret-id"), **extra}  # fmt: skip
    secrets.configure({"vault": cfg})
    return cfg


def _kv(token="hvs.approle", value="1234"):
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/keycensus/luna",
                  match=[responses.matchers.header_matcher({"X-Vault-Token": token})],
                  json={"data": {"data": {"pin": value}, "metadata": {"version": 1}}})  # fmt: skip


@responses.activate
def test_approle_login_reads_role_id_and_secret_id_from_files(tmp_path):
    _approle(tmp_path)
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  match=[responses.matchers.json_params_matcher({"role_id": "rid-123", "secret_id": "sid-456"})],
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 3600}})  # fmt: skip
    _kv()
    cfg = source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin")
    assert cfg.secret("pin") == "1234"
    assert secrets.describe(cfg.options) == ["pin_vault=secret/data/keycensus/luna#pin"]


@responses.activate
def test_approle_from_env_and_a_custom_mount(monkeypatch):
    monkeypatch.setenv("KC_ROLE_ID", "rid-env")
    monkeypatch.setenv("KC_SECRET_ID", "sid-env")
    secrets.configure({"vault": {"url": VAULT, "auth": "approle", "mount": "approle-kc",
                                 "role_id_env": "KC_ROLE_ID", "secret_id_env": "KC_SECRET_ID"}})  # fmt: skip
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle-kc/login",
                  match=[responses.matchers.json_params_matcher({"role_id": "rid-env", "secret_id": "sid-env"})],
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 600}})  # fmt: skip
    _kv()
    assert source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin").secret("pin") == "1234"


@responses.activate
def test_approle_with_a_response_wrapped_secret_id(tmp_path):
    _approle(tmp_path, secret_id_wrapped=True)
    responses.add(responses.POST, f"{VAULT}/v1/sys/wrapping/unwrap",
                  match=[responses.matchers.header_matcher({"X-Vault-Token": "sid-456"})],
                  json={"data": {"secret_id": "sid-real", "secret_id_accessor": "acc"}})  # fmt: skip
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  match=[responses.matchers.json_params_matcher({"role_id": "rid-123", "secret_id": "sid-real"})],
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 3600}})  # fmt: skip
    _kv()
    assert source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin").secret("pin") == "1234"


@responses.activate
def test_a_used_wrapping_token_says_so(tmp_path):
    _approle(tmp_path, secret_id_wrapped=True)
    responses.add(responses.POST, f"{VAULT}/v1/sys/wrapping/unwrap", status=400,
                  json={"errors": ["wrapping token is not valid or does not exist"]})  # fmt: skip
    with pytest.raises(ConfigError, match="works once") as e:
        source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin").secret("pin")
    assert "sid-456" not in str(e.value)


@responses.activate
def test_an_expired_token_logs_in_again(tmp_path, monkeypatch):
    secrets.configure({"vault": _approle(tmp_path), "cache_seconds": 0})
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 10}})  # fmt: skip
    _kv()
    _kv()
    cfg = source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin")
    clock = [1000.0]
    monkeypatch.setattr(secrets.time, "monotonic", lambda: clock[0])
    assert cfg.secret("pin") == "1234"
    clock[0] += 9  # past 80% of the 10 s lease
    assert cfg.secret("pin") == "1234"
    assert [c.request.url.endswith("/login") for c in responses.calls].count(True) == 2


@responses.activate
def test_a_revoked_token_gets_one_fresh_login(tmp_path):
    _approle(tmp_path)
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 3600}})  # fmt: skip
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/keycensus/luna", status=403, json={"errors": ["denied"]})
    _kv()
    assert source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin").secret("pin") == "1234"
    assert sum(c.request.url.endswith("/login") for c in responses.calls) == 2


@responses.activate
def test_a_path_the_policy_does_not_allow(tmp_path):
    _approle(tmp_path)
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 3600}})  # fmt: skip
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/other", status=403, json={"errors": ["denied"]})
    with pytest.raises(ConfigError, match="do not allow read on this path"):
        source("x", "x", password_vault="secret/data/other#p").secret("password")


@responses.activate
def test_a_bad_secret_id_names_the_mount_not_the_value(tmp_path):
    _approle(tmp_path)
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login", status=400,
                  json={"errors": ["invalid role or secret ID"]})  # fmt: skip
    with pytest.raises(ConfigError, match=r"approle login at auth/approle -> 400: invalid role or secret ID") as e:
        source("x", "x", password_vault="secret/data/keycensus#p").secret("password")
    assert "sid-456" not in str(e.value) and "rid-123" not in str(e.value)


def test_config_refuses_an_inline_secret_id_and_a_missing_role_id(tmp_path):
    src = "sources:\n  - {name: x, type: pem, paths: [/tmp]}\n"
    cases = (
        ("{auth: approle, role_id: r, secret_id: s}", "never the config file"),
        ("{auth: approle, secret_id_env: S}", "needs role_id"),
        ("{auth: approle, role_id: r, secret_id_wrapped: true}", "secret_id_wrapped needs"),
        ("{auth: ldap}", "token, approle or kubernetes"),
    )
    for vault, msg in cases:
        p = tmp_path / "k.yml"
        p.write_text(src + f"secrets:\n  vault: {vault}\n")
        with pytest.raises(ConfigError, match=msg):
            load(p)
    p.write_text(src + "secrets:\n  vault: {auth: approle, role_id: r, secret_id_file: /run/sid}\n")
    assert load(p).sources[0].name == "x"


@responses.activate
def test_a_wrapped_secret_id_is_unwrapped_once_for_every_later_login(tmp_path):
    secrets.configure({"vault": _approle(tmp_path, secret_id_wrapped=True), "cache_seconds": 0})
    responses.add(responses.POST, f"{VAULT}/v1/sys/wrapping/unwrap", json={"data": {"secret_id": "sid-real"}})
    responses.add(responses.POST, f"{VAULT}/v1/auth/approle/login",
                  json={"auth": {"client_token": "hvs.approle", "lease_duration": 1}})  # fmt: skip
    _kv()
    _kv()
    cfg = source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin")
    assert cfg.secret("pin") == "1234"
    secrets._vault_token_expires = 0.0  # lease over: the next read logs in again
    assert cfg.secret("pin") == "1234"
    urls = [c.request.url for c in responses.calls]
    assert sum(u.endswith("/unwrap") for u in urls) == 1 and sum(u.endswith("/login") for u in urls) == 2


@responses.activate
def test_a_rotated_token_file_is_read_again_after_a_403(tmp_path):
    tok = tmp_path / "agent-token"
    tok.write_text("hvs.old\n")
    secrets.configure({"vault": {"url": VAULT, "auth": "token", "token_env": "KC_NO_SUCH_VAR",
                                 "token_file": str(tok)}})  # fmt: skip
    responses.add(responses.GET, f"{VAULT}/v1/secret/data/keycensus/luna", status=403, json={"errors": ["denied"]})
    _kv(token="hvs.new")
    tok.write_text("hvs.new\n")  # Vault Agent wrote a new token after keycensus started
    secrets._vault_token = "hvs.old"
    assert source("luna", "pkcs11", pin_vault="secret/data/keycensus/luna#pin").secret("pin") == "1234"
