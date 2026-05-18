from __future__ import annotations

import hashlib
import struct

from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.primitives.ciphers import Cipher, modes


def md4(data: bytes) -> bytes:
    def f(x, y, z): return ((x & y) | (~x & z)) & 0xFFFFFFFF
    def g(x, y, z): return ((x & y) | (x & z) | (y & z)) & 0xFFFFFFFF
    def h(x, y, z): return (x ^ y ^ z) & 0xFFFFFFFF
    def rol(x, n): return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    bit_len = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for offset in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[offset : offset + 64]))
        aa, bb, cc, dd = a, b, c, d

        for j, s in enumerate([3, 7, 11, 19] * 4):
            k, r = j, j % 4
            if r == 0: a = rol((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s)
            elif r == 1: d = rol((d + f(a, b, c) + x[k]) & 0xFFFFFFFF, s)
            elif r == 2: c = rol((c + f(d, a, b) + x[k]) & 0xFFFFFFFF, s)
            else: b = rol((b + f(c, d, a) + x[k]) & 0xFFFFFFFF, s)

        for j, k in enumerate([0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]):
            s = [3, 5, 9, 13][j % 4]
            if j % 4 == 0: a = rol((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif j % 4 == 1: d = rol((d + g(a, b, c) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif j % 4 == 2: c = rol((c + g(d, a, b) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            else: b = rol((b + g(c, d, a) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)

        for j, k in enumerate([0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]):
            s = [3, 9, 11, 15][j % 4]
            if j % 4 == 0: a = rol((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif j % 4 == 1: d = rol((d + h(a, b, c) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif j % 4 == 2: c = rol((c + h(d, a, b) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            else: b = rol((b + h(c, d, a) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def des_key_from_7(key7: bytes) -> bytes:
    k = [0] * 8
    k[0] = key7[0] >> 1
    k[1] = ((key7[0] & 0x01) << 6) | (key7[1] >> 2)
    k[2] = ((key7[1] & 0x03) << 5) | (key7[2] >> 3)
    k[3] = ((key7[2] & 0x07) << 4) | (key7[3] >> 4)
    k[4] = ((key7[3] & 0x0F) << 3) | (key7[4] >> 5)
    k[5] = ((key7[4] & 0x1F) << 2) | (key7[5] >> 6)
    k[6] = ((key7[5] & 0x3F) << 1) | (key7[6] >> 7)
    k[7] = key7[6] & 0x7F

    out = []
    for byte in k:
        byte = (byte << 1) & 0xFE
        if bin(byte).count("1") % 2 == 0:
            byte |= 1
        out.append(byte)
    return bytes(out)


def des_encrypt_8(key8: bytes, block8: bytes) -> bytes:
    encryptor = Cipher(decrepit_algorithms.TripleDES(key8), modes.ECB()).encryptor()
    return encryptor.update(block8) + encryptor.finalize()


def nt_response(authenticator_challenge: bytes, peer_challenge: bytes, username: str, password: str) -> tuple[bytes, bytes, bytes]:
    challenge = hashlib.sha1(peer_challenge + authenticator_challenge + username.encode()).digest()[:8]
    nt_hash = md4(password.encode("utf-16le"))
    zpwd = nt_hash + b"\x00" * 5
    response = b"".join(
        des_encrypt_8(des_key_from_7(zpwd[i : i + 7]), challenge)
        for i in (0, 7, 14)
    )
    return response, challenge, nt_hash
