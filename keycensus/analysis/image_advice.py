"""What to do about one Docker image: which image to move to, and the commands when the scan saw how it is run.

The image is recognised by its name or, for one built on top of another, by the version variables the official base
images set (NGINX_VERSION, NODE_VERSION) or the program the library was found in. Advice names tags that follow
their project (stable, lts) rather than fixed versions, which would be out of date by the next release.

keycensus runs none of this: it prints commands for a person to read and run.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from ..model import CryptoAsset

# Variables set by the official images, in the order they say most about the image
ENV_BASE = (("NGINX_VERSION", "nginx"), ("HAPROXY_VERSION", "haproxy"), ("REDIS_VERSION", "redis"),
            ("MONGO_VERSION", "mongo"), ("PG_MAJOR", "postgres"), ("NODE_VERSION", "node"),
            ("PYTHON_VERSION", "python"))  # fmt: skip
ENV_NAMES = tuple(name for name, _ in ENV_BASE)
NEWER = {
    "nginx": "nginx:stable-alpine (or nginx:stable)",
    "node": "node:24-alpine, or node:22-alpine for a smaller jump from Node.js 20",
    "haproxy": "haproxy:lts-alpine",
    "python": "the same python tag, pulled again",
}  # fmt: skip
# Images that hold data: no ready-made commands, because a backup comes first
_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")  # what Compose allows, and never an option
_DATA = {"redis", "mongo", "postgres", "pgvector", "spilo", "elastic", "mysql", "mariadb", "etcd"}
_PULLED = {
    "redis": "Pull the same tag again: its current build has a supported OpenSSL. Check that the data is on a volume "
             "first.",
    "mongo": "Pull the same major version again for its latest patch. Its OpenSSL is Ubuntu's copy, which Ubuntu "
             "still patches under the old number, so this finding can stay after the update.",
    "postgres": "Back up the database, then pull the current build of the same major version. A new major version "
                "needs a dump and restore or pg_upgrade.",
    "pgvector": "This image moved to pgvector/pgvector. Back up the database, then use the tag for the same Postgres "
                "major version{major}.",
    "spilo": "A Patroni cluster node. Back up, then move to a newer spilo release with the same Postgres major "
             "version: the replicas first, then switch over, then the old primary.",
    "elastic": "Update Elasticsearch, Kibana and Logstash together, to the newest release of the same major version, "
               "and read its upgrade notes. Take a snapshot first.",
    "haproxy": "Change the tag to haproxy:lts-alpine and read the release notes for your version. Everything behind "
               "it drops while it restarts.",
    "nginx": "Change the tag to nginx:stable-alpine.",
    "node": "Change the tag to node:24-alpine, or node:22-alpine for a smaller jump from Node.js 20.",
    "traefik": "Change the tag to the current v3 release and read the migration notes. Every site behind it drops "
               "while it restarts.",
}  # fmt: skip


def _known(image: str) -> str | None:
    """The project an image comes from, by its repository name."""
    repo = image.partition("@")[0]
    if ":" in repo.rpartition("/")[2]:
        repo = repo.rpartition(":")[0]
    repo = re.sub(r"^(docker\.io/)?(library/)?", "", repo)
    if repo.startswith("docker.elastic.co/"):
        return "elastic"
    if re.search(r"(^|/)spilo(-|$)", repo):
        return "spilo"
    if repo == "ankane/pgvector":
        return "pgvector"
    return repo if repo in _PULLED else None


def _base(a: CryptoAsset) -> str | None:
    ex = a.extra or {}
    env = ex.get("image_env") or {}
    for name, base in ENV_BASE:
        if env.get(name):
            return base
    return "node" if str(ex.get("file") or "").endswith("/bin/node") else None


def _commands(a: CryptoAsset, build: bool) -> list[str]:
    """For each Compose service seen running this image. Empty when the scan did not look at the containers."""
    out = []
    for c in (a.extra or {}).get("compose") or []:
        folder, service = str(c.get("folder") or ""), str(c.get("service") or "")
        if not (_SERVICE.match(service) and folder.startswith("/") and folder.isprintable()):
            continue
        files = "".join(f" -f {shlex.quote(f)}" for f in c.get("files") or [])
        dc = f"docker compose{files}"
        s = shlex.quote(service)
        first = f"{dc} build --pull {s}" if build else f"{dc} pull {s}"
        change = "the FROM line in the Dockerfile" if build else "the image tag in the Compose file"
        note = f"# after you change {change}; without that, nothing is updated"
        out.append(f"{note}\ncd {shlex.quote(folder)} && {first} && {dc} up -d --no-deps {s}")
    return out


def advise(a: CryptoAsset) -> dict[str, Any]:
    """{"do": text, "commands": [...]} for a library found in a Docker image."""
    ex = a.extra or {}
    image = str(ex.get("image") or "")
    known = _known(image)
    if known:
        pg = str((ex.get("image_env") or {}).get("PG_MAJOR") or "")
        major = f" (pgvector/pgvector:pg{pg})" if pg else ", such as pgvector/pgvector:pg16"
        do = _PULLED[known].replace("{major}", major)
        return {"do": do, "commands": [] if known in _DATA else _commands(a, build=False)}
    base = _base(a)
    if base in _DATA:
        return {"do": f"Built on a {base} image, so it holds data: back it up, then rebuild on the current build of "
                      "the same major version.", "commands": []}  # fmt: skip
    if base:
        version = (ex.get("image_env") or {}).get(dict((b, n) for n, b in ENV_BASE)[base])
        now = f"{base} {version}" if version else f"an old {base} image"
        return {"do": f"Built on {now}. In its Dockerfile, change the FROM {base} line of the final stage to "
                      f"{NEWER[base]}. Then rebuild and recreate the container.",
                "commands": _commands(a, build=True)}  # fmt: skip
    return {"do": "If you build it: change the last FROM line of its Dockerfile to a newer base image, rebuild, and "
                  "recreate the container. If you pull it: move to a newer tag and recreate the container.",
            "commands": []}  # fmt: skip
