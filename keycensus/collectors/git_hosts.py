"""Collectors: SSH and GPG keys on GitHub and GitLab, and the SSH key rules of a GitLab instance.

    - name: github-acme
      type: github
      organization: acme                 # members' SSH, SSH signing and GPG keys, and every repository's deploy keys
      token_env: GITHUB_TOKEN            # read:org; deploy keys need Administration: read on each repository
      # url: https://ghe.example.com/api/v3     # GitHub Enterprise Server
      # users: [alice, bob]              # instead of, or as well as, the organization's members
      # deploy_keys: true                # default true
    - name: gitlab-prod
      type: gitlab
      url: https://gitlab.example.com
      token_env: GITLAB_TOKEN            # read_api; an administrator's token reads every user and the settings
      # group: platform                  # only this group's members and projects (default: the whole instance)

Every key becomes a `key` asset, read with the same code as SSH key files and the OpenSSH hybrid key types, so
the usual rules apply: RSA and ECDSA are quantum-vulnerable, RSA under 2048 bits and DSA are weak, and the
experimental `ssh-mldsa44-ed25519@openssh.com` format, which GitLab and OpenSSH 10.6+ reject, is flagged.
`extra.usage` says what the key is for (`auth`, `signing`, `auth_and_signing`, `deploy`), with the user or
repository, its title, creation, expiry and last use where the platform reports them. A deploy key that can
write says so (`extra.read_only: false`).

On GitLab, an administrator's token also reads the instance's SSH key restrictions (Admin > Settings >
General > Visibility and access controls): a `protocol` asset with `protocol: SSH key policy` whose findings
say which weak key types users may still add. Nothing is changed on either platform.
"""

from __future__ import annotations

import base64
import binascii
import logging
import struct
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import requests

from ..model import KIND_KEY, KIND_PROTOCOL, STATE_ACTIVE, STATE_DEACTIVATED, CryptoAsset, utcnow
from . import openpgp
from .base import Collector, CollectorError, gap_kind
from .keyfiles import KeyfileError, UnsupportedSsh, _ssh_key_fields

log = logging.getLogger(__name__)
GITHUB_API = "https://api.github.com"


def _time(s: Any) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


class GitHostCollector(Collector):
    """What GitHub and GitLab share: an API token, paging, and turning a key into an asset."""

    auth_header = "Authorization"

    def _setup(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.host = urlsplit(self.base).hostname or self.base
        self.timeout = float(self.opt.get("timeout", 30))
        self.http = requests.Session()
        self.http.headers["User-Agent"] = "keycensus (cryptographic inventory)"
        self.http.verify = self.opt.get("verify_tls", True)
        token = self.cfg.secret("token")
        if token:
            self.http.headers[self.auth_header] = self._auth_value(token)
        self.max_keys = int(self.opt.get("max_keys", 20000))
        self.assets: list[CryptoAsset] = []
        self.seen: set[str] = set()

    def _auth_value(self, token: str) -> str:
        return f"Bearer {token}"

    def _get(self, path: str, params: dict | None = None) -> requests.Response:
        url = path if path.startswith("http") else f"{self.base}{path}"
        try:
            r = self.http.get(url, params=params, timeout=self.timeout)
        except requests.RequestException as exc:
            raise CollectorError(f"GET {url}: {type(exc).__name__}: {exc}") from exc
        if r.status_code >= 400:
            msg = (r.text or "")[:200].replace("\n", " ")
            raise CollectorError(f"GET {url} -> {r.status_code}: {msg}")
        return r

    def _pages(self, path: str, params: dict | None = None, limit: int = 100000):
        """Every item of a list endpoint, following the Link header (both platforms send one)."""
        params = {"per_page": 100, **(params or {})}
        url, n = path, 0
        while url:
            r = self._get(url, params)
            items = r.json()
            if not isinstance(items, list):
                raise CollectorError(f"GET {url}: expected a list")
            for item in items:
                yield item
                n += 1
                if n >= limit:
                    return
            url = r.links.get("next", {}).get("url")
            params = None  # the next link carries them

    # ------------------------------------------------------------ assets
    def _ssh_asset(self, line: str, *, owner: str, usage: str, native: str, title: str | None = None,
                   **extra) -> CryptoAsset | None:  # fmt: skip
        parts = (line or "").split()
        if len(parts) < 2:
            return None
        try:
            blob = base64.b64decode(parts[1], validate=True)
            f = _ssh_key_fields(blob, "public-key", f"{owner}: {title or parts[0]}")
        except (ValueError, binascii.Error, KeyfileError, UnsupportedSsh, struct.error, IndexError) as exc:
            log.info("[%s] %s: key %s not read: %s", self.name, owner, native, exc)
            return None
        f["purposes"] = ["verify"]
        return self._key(f, owner=owner, usage=usage, native=native, title=title, **extra)

    def _pgp_asset(self, text: str, *, owner: str, native: str, **extra) -> CryptoAsset | None:
        try:
            k = openpgp.parse(text)
        except (openpgp.OpenPgpError, IndexError, struct.error) as exc:
            log.info("[%s] %s: GPG key %s not read: %s", self.name, owner, native, exc)
            return None
        f = {"kind": KIND_KEY, "name": f"{owner}: GPG {k.fingerprint[-16:]}", "algorithm": k.algorithm,
             "key_size": k.key_size, "curve": k.curve, "key_type": "public-key", "purposes": ["verify"],
             "hardware_backed": None, "created": k.created,
             "extra": {"pgp_fingerprint": k.fingerprint, **k.extra}}  # fmt: skip
        return self._key(f, owner=owner, usage="signing", native=native, title=None, **extra)

    def _key(self, f: dict, *, owner: str, usage: str, native: str, title: str | None, **extra) -> CryptoAsset | None:
        if native in self.seen or len(self.assets) >= self.max_keys:
            return None
        self.seen.add(native)
        expires = _time(extra.pop("expires_at", None))
        created = _time(extra.pop("created_at", None)) or f.pop("created", None)
        f.pop("created", None)
        last_used = extra.pop("last_used_at", None)
        f["extra"].update({"platform": self.type_name, "host": self.host, "owner": owner, "usage": usage,
                           **({"title": title} if title else {}), **({"last_used": last_used} if last_used else {}),
                           **{k: v for k, v in extra.items() if v is not None}})  # fmt: skip
        state = STATE_DEACTIVATED if expires and expires < utcnow() else STATE_ACTIVE
        a = self.asset(native_id=native, location=f"{self.host}/{owner}", created=created, expires=expires,
                       state=state, **{k: v for k, v in f.items() if k not in ("state",)})  # fmt: skip
        self.assets.append(a)
        return a


# ====================================================================== GitHub
class GitHubCollector(GitHostCollector):
    type_name = "github"

    def collect(self) -> list[CryptoAsset]:
        self._setup(str(self.opt.get("url") or GITHUB_API))
        self.http.headers["Accept"] = "application/vnd.github+json"
        self.http.headers["X-GitHub-Api-Version"] = "2022-11-28"
        org = self.opt.get("organization")
        users = [str(u) for u in self.opt.get("users") or []]
        repos = [str(r) for r in self.opt.get("repositories") or []]
        if not (org or users or repos):
            raise CollectorError("github collector needs 'organization', 'users' or 'repositories'")
        if org:
            try:
                users += [m["login"] for m in self._pages(f"/orgs/{quote(str(org))}/members")]
            except CollectorError as exc:
                if not users:
                    raise
                self.coverage.gap("organizations", str(org), exc, gap_kind(exc))
        users = list(dict.fromkeys(users))
        self.coverage.expect("users", len(users))
        for login in users:
            try:
                self._github_user(login)
                self.coverage.ok("users")
            except CollectorError as exc:
                self.coverage.gap("users", login, exc, gap_kind(exc))
        if self.opt.get("deploy_keys", True):
            if org and not repos:
                try:
                    repos = [r["full_name"] for r in self._pages(f"/orgs/{quote(str(org))}/repos", {"type": "all"})
                             if not r.get("archived")]  # fmt: skip
                except CollectorError as exc:
                    self.coverage.gap("organizations", f"{org}/repos", exc, gap_kind(exc))
            self.coverage.expect("repositories", len(repos))
            for full in repos:
                try:
                    for k in self._pages(f"/repos/{full}/keys"):
                        self._ssh_asset(k.get("key"), owner=full, usage="deploy", native=f"deploy:{full}:{k.get('id')}",
                                        title=k.get("title"), created_at=k.get("created_at"),
                                        last_used_at=k.get("last_used"), read_only=k.get("read_only"),
                                        added_by=k.get("added_by"))  # fmt: skip
                    self.coverage.ok("repositories")
                except CollectorError as exc:
                    self.coverage.gap("repositories", full, exc, gap_kind(exc))
        return self.assets

    def _github_user(self, login: str) -> None:
        u = quote(login)
        for k in self._pages(f"/users/{u}/keys"):
            self._ssh_asset(k.get("key"), owner=login, usage="auth", native=f"ssh:{login}:{k.get('id')}")
        for k in self._pages(f"/users/{u}/ssh_signing_keys"):
            self._ssh_asset(k.get("key"), owner=login, usage="signing", native=f"sshsign:{login}:{k.get('id')}",
                            title=k.get("title"), created_at=k.get("created_at"))  # fmt: skip
        for k in self._pages(f"/users/{u}/gpg_keys"):
            text = k.get("raw_key") or k.get("public_key") or ""
            self._pgp_asset(text, owner=login, native=f"gpg:{login}:{k.get('id')}", created_at=k.get("created_at"),
                            expires_at=k.get("expires_at"), can_sign=k.get("can_sign"),
                            key_id=k.get("key_id"))  # fmt: skip


# ====================================================================== GitLab
# application settings key -> key type it restricts; values: 0 any size, -1 forbidden, N the minimum bits
RESTRICTIONS = {
    "rsa_key_restriction": "RSA", "dsa_key_restriction": "DSA", "ecdsa_key_restriction": "ECDSA",
    "ed25519_key_restriction": "Ed25519", "ecdsa_sk_key_restriction": "ECDSA-SK",
    "ed25519_sk_key_restriction": "Ed25519-SK",
}  # fmt: skip


class GitLabCollector(GitHostCollector):
    type_name = "gitlab"
    auth_header = "PRIVATE-TOKEN"

    def _auth_value(self, token: str) -> str:
        return token

    def collect(self) -> list[CryptoAsset]:
        url = self.opt.get("url")
        if not url:
            raise CollectorError("gitlab collector needs 'url'")
        self._setup(f"{str(url).rstrip('/')}/api/v4")
        group = self.opt.get("group")
        users_opt = [str(u) for u in self.opt.get("users") or []]
        version = None
        try:
            version = self._get("/version").json().get("version")
        except CollectorError as exc:
            log.info("[%s] /version: %s", self.name, exc)
        if group:
            members = list(self._pages(f"/groups/{quote(str(group), safe='')}/members/all"))
        elif users_opt:
            members = []
            for name in users_opt:
                members += list(self._pages("/users", {"username": name}))
        else:
            members = list(self._pages("/users", {"active": "true"}))
        members = [m for m in members if not m.get("bot") and m.get("state", "active") == "active"]
        self.coverage.expect("users", len(members))
        for m in members:
            uname = m.get("username") or str(m.get("id"))
            try:
                for k in self._pages(f"/users/{m['id']}/keys"):
                    usage = k.get("usage_type") or "auth_and_signing"
                    self._ssh_asset(k.get("key"), owner=uname, usage=usage, native=f"ssh:{uname}:{k.get('id')}",
                                    title=k.get("title"), created_at=k.get("created_at"),
                                    expires_at=k.get("expires_at"), last_used_at=k.get("last_used_at"))  # fmt: skip
                for k in self._pages(f"/users/{m['id']}/gpg_keys"):
                    self._pgp_asset(k.get("key") or "", owner=uname, native=f"gpg:{uname}:{k.get('id')}",
                                    created_at=k.get("created_at"))  # fmt: skip
                self.coverage.ok("users")
            except CollectorError as exc:
                self.coverage.gap("users", uname, exc, gap_kind(exc))
        if self.opt.get("deploy_keys", True):
            self._deploy_keys(group)
        if self.opt.get("settings", True) and not group:
            self._settings(version)
        return self.assets

    def _deploy_keys(self, group) -> None:
        if not group:
            try:
                for k in self._pages("/deploy_keys"):
                    writes = [p.get("path_with_namespace") for p in k.get("projects_with_write_access") or []]
                    self._ssh_asset(k.get("key"), owner="(instance)", usage="deploy",
                                    native=f"deploy:{k.get('id')}", title=k.get("title"),
                                    created_at=k.get("created_at"), expires_at=k.get("expires_at"),
                                    read_only=not writes, write_access=writes or None)  # fmt: skip
                self.coverage.expect("deploy_keys", 1)
                self.coverage.ok("deploy_keys")
                return
            except CollectorError as exc:  # not an administrator: fall back to the projects the token can see
                log.info("[%s] /deploy_keys: %s; reading projects instead", self.name, exc)
        base = f"/groups/{quote(str(group), safe='')}/projects" if group else "/projects"
        params = {"include_subgroups": "true"} if group else {"membership": "true"}
        projects = [p for p in self._pages(base, {**params, "archived": "false"})]
        self.coverage.expect("projects", len(projects))
        for p in projects:
            path = p.get("path_with_namespace") or str(p.get("id"))
            try:
                for k in self._pages(f"/projects/{p['id']}/deploy_keys"):
                    self._ssh_asset(k.get("key"), owner=path, usage="deploy",
                                    native=f"deploy:{k.get('id')}", title=k.get("title"),
                                    created_at=k.get("created_at"), expires_at=k.get("expires_at"),
                                    read_only=not k.get("can_push"))  # fmt: skip
                self.coverage.ok("projects")
            except CollectorError as exc:
                self.coverage.gap("projects", path, exc, gap_kind(exc))

    def _settings(self, version: str | None) -> None:
        try:
            s = self._get("/application/settings").json()
        except CollectorError as exc:
            self.coverage.expect("settings", 1)
            self.coverage.gap("settings", "application/settings", exc, gap_kind(exc))
            return
        rules = {RESTRICTIONS[k]: v for k, v in s.items() if k in RESTRICTIONS}
        extra_types = {k: v for k, v in s.items() if k.endswith("_key_restriction") and k not in RESTRICTIONS}
        allowed = sorted(t for t, v in rules.items() if v != -1)
        self.assets.append(self.asset(
            kind=KIND_PROTOCOL, name=f"{self.host} SSH key policy", native_id=f"{self.host}:ssh-key-policy",
            protocol="SSH key policy", state=STATE_ACTIVE, location=self.base.removesuffix("/api/v4"),
            cipher_suites=allowed,
            extra={"ssh_key_restrictions": rules, "other_restrictions": extra_types or None, "gitlab_version": version,
                   "platform": "gitlab", "host": self.host}))  # fmt: skip
