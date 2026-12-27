import hashlib
from hashlib import md5, sha256 as s256


def cache_key(data):
    return md5(data).hexdigest()  # expect: MD5


def fingerprint(data):
    return s256(data).digest()  # expect: SHA-256


def by_mode(data, legacy):
    name = "sha1" if legacy else "sha256"
    return hashlib.new(name, data)  # expect: SHA-1, SHA-256


def from_param(data, name):
    alias = name
    return hashlib.new(alias, data)  # unresolved
