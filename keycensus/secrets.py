"""Where a secret comes from. Every `<key>` option that holds a credential can be given as:

    password_env: CTM_PASSWORD                                   # environment variable
    password_file: /run/secrets/ctm                              # file (trailing newline stripped)
    password_vault: secret/data/keycensus#ctm_password           # HashiCorp Vault KV (v1 or v2), field after #
    password_aws_secret: arn:aws:secretsmanager:...:secret:kc#ctm  # AWS Secrets Manager; #field reads JSON
    password_azure_secret: https://kc-kv.vault.azure.net/secrets/ctm-password   # Azure Key Vault secret
    password_gcp_secret: projects/acme/secrets/ctm-password      # GCP Secret Manager (latest version)
    password: inline-value                                       # last resort, and only where allowed

Checked in that order; the first one present wins. The backends are configured once, at the top
of the config file, and only the ones you use are ever contacted:

    secrets:
      vault:
        url: https://vault.example.com:8200        # else $VAULT_ADDR
        auth: approle                               # token | approle | kubernetes
        role_id_file: /etc/keycensus/role-id        # auth: approle (or role_id_env, or role_id inline)
        secret_id_file: /run/keycensus/secret-id    # auth: approle (or secret_id_env; never inline)
        secret_id_wrapped: true                     # auth: approle, the file holds a response-wrapping token
        token_env: VAULT_TOKEN                      # auth: token (default $VAULT_TOKEN)
        role: keycensus                             # auth: kubernetes
        mount: approle                              # the auth mount path (default approle / kubernetes)
        namespace: ops                              # Vault Enterprise, optional
        verify_tls: true                            # true | false | CA bundle path
      aws: {region: us-east-1, profile: secrets}    # optional; else the default boto3 chain
      azure: {}                                      # DefaultAzureCredential
      cache_seconds: 300                             # how long a fetched secret is reused

Values are never logged. `describe()` returns the reference (env var name, Vault path, ARN), which
is what the audit log records as the credential identity of a scan.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

import requests

log = logging.getLogger(__name__)

BACKENDS = ("file", "env", "vault", "aws_secret", "azure_secret", "gcp_secret")


class SecretError(Exception):
    pass


_settings: dict[str, Any] = {}
_cache: dict[str, tuple[float, str]] = {}
_lock = threading.Lock()
_vault_token: str | None = None
_vault_token_expires: float | None = None  # monotonic time to log in again; None = never (auth: token)
_unwrapped: dict[str, str] = {}  # wrapping token -> secret_id: a wrapping token works once, later logins reuse it


def configure(settings: dict[str, Any] | None) -> None:
    global _settings, _vault_token, _vault_token_expires
    with _lock:
        _settings = dict(settings or {})
        _cache.clear()
        _vault_token = None
        _vault_token_expires = None
        _unwrapped.clear()


def validate(settings: dict[str, Any] | None) -> None:
    """Catch a broken `secrets:` block when the config loads, not at the first secret a scan needs."""
    vault = (settings or {}).get("vault")
    if not vault:
        return
    if not isinstance(vault, dict):
        raise SecretError("secrets.vault must be a mapping")
    auth = str(vault.get("auth", "token"))
    if auth not in ("token", "approle", "kubernetes"):
        raise SecretError(f"secrets.vault.auth must be token, approle or kubernetes, not {auth!r}")
    if auth == "approle":
        if not any(vault.get(k) for k in ("role_id", "role_id_env", "role_id_file")):
            raise SecretError("secrets.vault: auth approle needs role_id, role_id_env or role_id_file")
        if vault.get("secret_id") is not None:
            raise SecretError("secrets.vault: the approle secret_id must come from secret_id_env or secret_id_file, "
                              "never the config file")  # fmt: skip
        if vault.get("secret_id_wrapped") and not (vault.get("secret_id_env") or vault.get("secret_id_file")):
            raise SecretError("secrets.vault: secret_id_wrapped needs secret_id_env or secret_id_file")


def references(options: dict[str, Any], key: str) -> dict[str, str]:
    """{backend: reference} for every way `key` is configured in these options."""
    return {b: str(options[f"{key}_{b}"]) for b in BACKENDS if options.get(f"{key}_{b}")}


def describe(options: dict[str, Any]) -> list[str]:
    """Every credential reference in a block of options, for the audit log: never values."""
    out = []
    for k, v in sorted(options.items()):
        for b in BACKENDS:
            if k.endswith(f"_{b}") and v:
                out.append(f"{k}={v}")
    return out


def resolve(options: dict[str, Any], key: str, owner: str = "", required: bool = False,
            allow_inline: bool = True) -> str | None:  # fmt: skip
    """The secret `key` from these options, via whichever backend is configured."""
    refs = references(options, key)
    where = f"[{owner}] " if owner else ""
    for backend in BACKENDS:
        if backend not in refs:
            continue
        ref = refs[backend]
        if backend == "env":
            val = os.environ.get(ref)
            if not val and required:
                raise SecretError(f"{where}env var {ref} is not set")
            return val
        if backend == "file":
            p = Path(ref)
            if not p.exists():
                raise SecretError(f"{where}{key}_file {p} does not exist")
            return p.read_text(encoding="utf-8").strip()
        try:
            return _cached(f"{backend}:{ref}", lambda b=backend, r=ref: _FETCH[b](r))
        except SecretError:
            raise
        except Exception as exc:  # noqa: BLE001 - name the reference, never the value
            raise SecretError(f"{where}{key}_{backend} {ref}: {type(exc).__name__}: {exc}") from exc
    val = options.get(key)
    if val is not None and allow_inline:
        return str(val)
    if required:
        hint = ", ".join(f"{key}_{b}" for b in BACKENDS)
        raise SecretError(f"{where}needs {key} as one of: {hint}")
    return None


def _cached(cache_key: str, fetch) -> str:
    ttl = float(_settings.get("cache_seconds", 300))
    now = time.monotonic()
    with _lock:
        hit = _cache.get(cache_key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    value = fetch()
    with _lock:
        _cache[cache_key] = (now, value)
    return value


def _field(text: str, field: str | None, ref: str) -> str:
    if not field:
        return text
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SecretError(f"{ref}: #{field} given but the secret is not JSON") from exc
    if field not in data:
        raise SecretError(f"{ref}: no field {field!r} in the secret")
    return str(data[field])


# ---------------------------------------------------------------- HashiCorp Vault
def _vault_cfg() -> dict[str, Any]:
    return dict(_settings.get("vault") or {})


def _cfg_value(cfg: dict[str, Any], key: str, what: str, inline: bool) -> str | None:
    """`<key>_env`, `<key>_file`, then (only when allowed) plain `<key>` from secrets.vault."""
    if cfg.get(f"{key}_env"):
        val = os.environ.get(str(cfg[f"{key}_env"]))
        if not val:
            raise SecretError(f"Vault {what}: env var {cfg[f'{key}_env']} is not set")
        return val.strip()
    if cfg.get(f"{key}_file"):
        p = Path(str(cfg[f"{key}_file"]))
        if not p.exists():
            raise SecretError(f"Vault {what}: {key}_file {p} does not exist")
        return p.read_text(encoding="utf-8").strip()
    if cfg.get(key) is not None:
        if not inline:
            raise SecretError(f"Vault {what}: {key} must come from {key}_env or {key}_file, not the config file")
        return str(cfg[key]).strip()
    return None


def _login(s: requests.Session, url: str, cfg: dict[str, Any]) -> tuple[str, float | None]:
    """A Vault token and when to log in again (None for a static token)."""
    auth = str(cfg.get("auth", "token"))
    if auth == "token":
        token = os.environ.get(str(cfg.get("token_env", "VAULT_TOKEN")))
        if not token and cfg.get("token_file"):
            token = Path(str(cfg["token_file"])).read_text(encoding="utf-8").strip()
        if not token:
            raise SecretError("Vault auth: token, but no token in token_env / token_file / $VAULT_TOKEN")
        return token, None
    if auth == "kubernetes":
        jwt_path = str(cfg.get("jwt_file", "/var/run/secrets/kubernetes.io/serviceaccount/token"))
        mount = str(cfg.get("mount", "kubernetes")).strip("/")
        body = {"role": cfg.get("role", "keycensus"), "jwt": Path(jwt_path).read_text(encoding="utf-8").strip()}
    elif auth == "approle":
        mount = str(cfg.get("mount", "approle")).strip("/")
        role_id = _cfg_value(cfg, "role_id", "approle role_id", inline=True)  # an identifier, not a secret
        secret_id = _cfg_value(cfg, "secret_id", "approle secret_id", inline=False)
        if not role_id:
            raise SecretError("Vault auth: approle needs role_id, role_id_env or role_id_file")
        if cfg.get("secret_id_wrapped") and secret_id:
            if secret_id not in _unwrapped:
                _unwrapped[secret_id] = _unwrap_secret_id(s, url, secret_id)
            secret_id = _unwrapped[secret_id]
        body = {"role_id": role_id}
        if secret_id:  # a role created with bind_secret_id=false logs in with the role_id alone
            body["secret_id"] = secret_id
    else:
        raise SecretError(f"secrets.vault.auth must be token, approle or kubernetes, not {auth!r}")
    r = s.post(f"{url}/v1/auth/{mount}/login", timeout=10, json=body)
    if r.status_code >= 400:
        raise SecretError(f"Vault {auth} login at auth/{mount} -> {r.status_code}{_vault_errors(r)}")
    data = r.json()["auth"]
    lease = float(data.get("lease_duration") or 0)
    return data["client_token"], (time.monotonic() + lease * 0.8 if lease else None)


def _unwrap_secret_id(s: requests.Session, url: str, wrapping_token: str) -> str:
    """A response-wrapped secret ID: a single-use token whose wrapped response holds the real secret_id."""
    r = s.post(f"{url}/v1/sys/wrapping/unwrap", timeout=10, headers={"X-Vault-Token": wrapping_token})
    if r.status_code >= 400:
        raise SecretError(f"Vault unwrap of the approle secret_id -> {r.status_code}{_vault_errors(r)} (a wrapping "
                          "token works once and expires: a used or expired one means a fresh secret ID is needed, "
                          "and an unexpected 'already used' can mean someone else unwrapped it)")  # fmt: skip
    sid = ((r.json() or {}).get("data") or {}).get("secret_id")
    if not sid:
        raise SecretError("Vault unwrap: the wrapped response holds no secret_id")
    return str(sid)


def _vault_errors(r: requests.Response) -> str:
    try:
        errs = r.json().get("errors") or []
    except ValueError:
        return ""
    return f": {'; '.join(str(e) for e in errs)[:200]}" if errs else ""


def _vault_session(fresh: bool = False) -> tuple[requests.Session, str]:
    global _vault_token, _vault_token_expires
    cfg = _vault_cfg()
    url = str(cfg.get("url") or os.environ.get("VAULT_ADDR") or "").rstrip("/")
    if not url:
        raise SecretError("a *_vault secret needs secrets.vault.url or $VAULT_ADDR")
    s = requests.Session()
    verify = cfg.get("verify_tls", True)
    s.verify = verify if isinstance(verify, str) else bool(verify)
    if cfg.get("namespace"):
        s.headers["X-Vault-Namespace"] = str(cfg["namespace"])
    with _lock:
        expired = _vault_token_expires is not None and time.monotonic() >= _vault_token_expires
        if _vault_token is None or expired or fresh:
            _vault_token, _vault_token_expires = _login(s, url, cfg)
        s.headers["X-Vault-Token"] = _vault_token
    return s, url


def _fetch_vault(ref: str) -> str:
    path, _, field = ref.partition("#")
    s, url = _vault_session()
    r = s.get(f"{url}/v1/{path.strip('/')}", timeout=10)
    cfg = _vault_cfg()
    if r.status_code == 403 and (str(cfg.get("auth", "token")) != "token" or cfg.get("token_file")):
        # the token may have been revoked or outlived its lease: log in again, or re-read a token file that
        # Vault Agent rotates
        s, url = _vault_session(fresh=True)
        r = s.get(f"{url}/v1/{path.strip('/')}", timeout=10)
    if r.status_code >= 400:
        why = ": the token's policies do not allow read on this path" if r.status_code == 403 else ""
        raise SecretError(f"Vault GET {path} -> {r.status_code}{why}")
    data = r.json().get("data") or {}
    if isinstance(data.get("data"), dict) and "metadata" in data:  # KV v2 wraps the payload
        data = data["data"]
    if not field:
        if len(data) != 1:
            raise SecretError(f"Vault {path} holds {len(data)} fields; name one with #field")
        return str(next(iter(data.values())))
    if field not in data:
        raise SecretError(f"Vault {path}: no field {field!r}")
    return str(data[field])


def _fetch_aws(ref: str) -> str:
    import boto3  # noqa: PLC0415 - optional extra

    secret_id, _, field = ref.partition("#")
    cfg = dict(_settings.get("aws") or {})
    region = cfg.get("region")
    if not region and secret_id.startswith("arn:"):
        region = secret_id.split(":")[3]
    session = boto3.session.Session(profile_name=cfg["profile"]) if cfg.get("profile") else boto3.session.Session()
    kwargs = {"region_name": region}
    if cfg.get("endpoint_url"):
        kwargs["endpoint_url"] = cfg["endpoint_url"]
    resp = session.client("secretsmanager", **kwargs).get_secret_value(SecretId=secret_id)
    text = resp.get("SecretString")
    if text is None:
        text = base64.b64decode(resp["SecretBinary"]).decode() if isinstance(resp["SecretBinary"], str) \
            else resp["SecretBinary"].decode()  # fmt: skip
    return _field(text, field or None, secret_id)


# ---------------------------------------------------------------- Azure Key Vault
def _fetch_azure(ref: str) -> str:
    url, _, field = ref.partition("#")
    cfg = dict(_settings.get("azure") or {})
    token = os.environ.get(str(cfg["token_env"])) if cfg.get("token_env") else None
    if not token:
        from azure.identity import DefaultAzureCredential  # noqa: PLC0415 - optional extra

        host = url.split("/")[2]
        scope = "https://managedhsm.azure.net/.default" if "managedhsm" in host else "https://vault.azure.net/.default"
        token = DefaultAzureCredential().get_token(scope).token
    r = requests.get(url, params={"api-version": "7.4"}, headers={"Authorization": f"Bearer {token}"}, timeout=10)
    if r.status_code >= 400:
        raise SecretError(f"Azure Key Vault GET {url} -> {r.status_code}")
    return _field(str(r.json()["value"]), field or None, url)


# ---------------------------------------------------------------- GCP Secret Manager
def _fetch_gcp(ref: str) -> str:
    name, _, field = ref.partition("#")
    if "/versions/" not in name:
        name = f"{name}/versions/latest"
    cfg = dict(_settings.get("gcp") or {})
    endpoint = str(cfg.get("endpoint", "https://secretmanager.googleapis.com")).rstrip("/")
    token = os.environ.get(str(cfg["token_env"])) if cfg.get("token_env") else None
    if token:
        session = requests.Session()
        session.headers["Authorization"] = f"Bearer {token}"
    else:
        import google.auth  # noqa: PLC0415 - optional extra
        from google.auth.transport.requests import AuthorizedSession  # noqa: PLC0415

        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        session = AuthorizedSession(creds)
    r = session.get(f"{endpoint}/v1/{name}:access", timeout=10)
    if r.status_code >= 400:
        raise SecretError(f"GCP Secret Manager {name} -> {r.status_code}")
    text = base64.b64decode(r.json()["payload"]["data"]).decode()
    return _field(text, field or None, name)


_FETCH = {"vault": _fetch_vault, "aws_secret": _fetch_aws, "azure_secret": _fetch_azure, "gcp_secret": _fetch_gcp}
