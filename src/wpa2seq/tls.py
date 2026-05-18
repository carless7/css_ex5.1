from __future__ import annotations

import hashlib
import hmac
from typing import Iterable, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def tls_records(data: bytes) -> Iterable[Tuple[int, bytes, bytes]]:
    pos = 0
    while pos + 5 <= len(data):
        record_type = data[pos]
        version = data[pos + 1 : pos + 3]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        fragment = data[pos + 5 : pos + 5 + length]
        if len(fragment) != length:
            raise ValueError("Incomplete TLS record")
        yield record_type, version, fragment
        pos += 5 + length


def tls_handshake_messages(fragment: bytes) -> Iterable[bytes]:
    pos = 0
    while pos + 4 <= len(fragment):
        length = int.from_bytes(fragment[pos + 1 : pos + 4], "big")
        message = fragment[pos : pos + 4 + length]
        if len(message) != 4 + length:
            raise ValueError("Incomplete TLS handshake message")
        yield message
        pos += 4 + length


def tls_prf(secret: bytes, label: bytes, seed: bytes, outlen: int, hashmod=hashlib.sha384) -> bytes:
    out = b""
    label_seed = label + seed
    a = label_seed
    while len(out) < outlen:
        a = hmac.new(secret, a, hashmod).digest()
        out += hmac.new(secret, a + label_seed, hashmod).digest()
    return out[:outlen]


def tls_gcm_decrypt(key: bytes, fixed_iv: bytes, seq: int, record_type: int, version: bytes, fragment: bytes) -> bytes:
    explicit_nonce = fragment[:8]
    ciphertext_and_tag = fragment[8:]
    plaintext_len = len(ciphertext_and_tag) - 16
    aad = seq.to_bytes(8, "big") + bytes([record_type]) + version + plaintext_len.to_bytes(2, "big")
    return AESGCM(key).decrypt(fixed_iv + explicit_nonce, ciphertext_and_tag, aad)
