"""A made-up checkout service, with the kind of cryptography a scan finds in real code."""

import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def receipt_id(order: str) -> str:
    return hashlib.md5(order.encode()).hexdigest()


def encrypt_card(key: bytes, block: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def partner_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def signing_key():
    return ec.generate_private_key(ec.SECP256R1())
