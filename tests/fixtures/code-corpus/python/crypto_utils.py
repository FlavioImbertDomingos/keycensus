import hashlib

import consts
from consts import DIGEST
from Crypto.Cipher import AES, DES3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

LEGACY_HASH = "sha1"
KEY_BITS = 1024


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()  # expect: SHA-256


def legacy_fingerprint(data):
    return hashlib.new(LEGACY_HASH, data).hexdigest()  # expect: SHA-1


def cache_key(data):
    return hashlib.new(DIGEST, data)  # expect: MD5


def module_digest(data):
    return hashlib.new(consts.DIGEST, data)  # expect: MD5


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # expect: RSA-1024


def digest_with(name, data):
    return hashlib.new(name, data)


def report_digest(data):
    return digest_with("sha512", data)  # expect: SHA-512


def keyword_digest(data):
    return digest_with(data=data, name="sha1")  # expect: SHA-1


def twice_wrapped(name):
    return digest_with(name, b"")  # unresolved


def outer(data):
    return twice_wrapped("md5")  # expect: MD5


def configured_digest(settings, data):
    return hashlib.new(settings["hash"], data)  # unresolved origin: configuration


def loop_digests(data):
    for algo in ("md5", "sha1"):
        hashlib.new(algo, data)  # unresolved


def help_text():
    return "Call hashlib.md5(data) only for cache keys"


def log_example(log):
    log.info("migrating from hashlib.sha1( to sha256")


def docstring_example():
    """Example:

    >>> hashlib.md5(b"x").hexdigest()
    >>> hashes.SHA1()
    """
    return None


def commented():
    value = 1  # was hashlib.md5(b"x") before the review
    return value


def encrypt(key, data):
    cipher = AES.new(key, AES.MODE_GCM)  # expect: AES/GCM
    return cipher.encrypt_and_digest(data)


def old_encrypt(key, data):
    return DES3.new(key, DES3.MODE_CBC, iv=b"0" * 8)  # expect: 3DES-168/CBC


class Signer:
    HASH = "sha1"

    def sign_digest(self, data):
        return hashlib.new(self.HASH, data)  # expect: SHA-1


def sha():
    return hashes.SHA256()  # expect: SHA-256


def etag(body):
    return f'"{hashlib.md5(body).hexdigest()}"'  # expect: MD5


def label():
    return f"{{hashlib.sha1(}} is shown, not called"


def digest_default(data, name="sha384"):
    return hashlib.new(name, data)


def default_digest(data):
    return digest_default(data)  # expect: SHA-384
