from __future__ import annotations

import hashlib
import hmac
from typing import Dict, List, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

from .pcap80211 import eapol_frames, parse_80211, parse_eapol_key


def wpa_prf(key: bytes, label: bytes, data: bytes, outlen: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < outlen:
        out += hmac.new(key, label + b"\x00" + data + bytes([counter]), hashlib.sha1).digest()
        counter += 1
    return out[:outlen]


def derive_ptk(pmk: bytes, ap: bytes, sta: bytes, anonce: bytes, snonce: bytes) -> bytes:
    data = min(ap, sta) + max(ap, sta) + min(anonce, snonce) + max(anonce, snonce)
    return wpa_prf(pmk, b"Pairwise key expansion", data, 48)


def eapol_mic(kck: bytes, eapol: bytes) -> bytes:
    message = bytearray(eapol)
    message[81:97] = b"\x00" * 16
    return hmac.new(kck, bytes(message), hashlib.sha1).digest()[:16]


def key_frames(packets: List[Dict], first_frame: int = 0) -> List[Tuple[Dict, Dict, bytes, Dict]]:
    out = []
    for packet, info, eapol in eapol_frames(packets):
        key = parse_eapol_key(eapol)
        if key and packet["num"] >= first_frame:
            out.append((packet, info, eapol, key))
    return out


def ccmp_aad(info: Dict) -> bytes:
    """Build CCMP AAD for an 802.11 data frame."""
    frame = info["frame"]
    parts = [bytearray(frame[0:2]), bytearray(frame[4:22]), bytearray(frame[22:24])]

    # Sequence Control: keep fragment number, clear sequence number.
    parts[-1][0] &= 0x0F
    parts[-1][1] = 0

    if info["a4"] is not None:
        parts.insert(2, bytearray(frame[24:30]))

    if info["qos"] is not None:
        qos_offset = 24 + (6 if info["a4"] is not None else 0)
        qos = bytearray(frame[qos_offset : qos_offset + 2])
        qos[0] &= 0x0F
        qos[1] = 0
        parts.append(qos)

    return b"".join(bytes(part) for part in parts)


def ccmp_nonce(info: Dict, ccmp_header: bytes) -> bytes:
    priority = (info["qos"][0] & 0x0F) if info["qos"] is not None else 0
    packet_number = bytes([
        ccmp_header[7],
        ccmp_header[6],
        ccmp_header[5],
        ccmp_header[4],
        ccmp_header[1],
        ccmp_header[0],
    ])
    return bytes([priority]) + info["a2"] + packet_number


def decrypt_ccmp_packet(packets: List[Dict], number: int, key: bytes) -> tuple[bytes, bytes, bytes]:
    info = parse_80211(packets[number - 1]["data"])
    if info is None:
        raise ValueError(f"Packet {number} is not an IEEE 802.11 packet")

    frame = info["frame"]
    ccmp_header = frame[info["hdr_len"] : info["hdr_len"] + 8]
    ciphertext_and_tag = frame[info["hdr_len"] + 8 :]

    aad = ccmp_aad(info)
    nonce = ccmp_nonce(info, ccmp_header)
    plaintext = AESCCM(key, tag_length=8).decrypt(nonce, ciphertext_and_tag, aad)
    return aad, nonce, plaintext


def unwrap_gtk(kek: bytes, encrypted_key_data: bytes) -> tuple[bytes, bytes]:
    """Unwrap message-3 key data and extract the GTK from the KDE."""
    unwrapped = aes_key_unwrap(kek, encrypted_key_data)
    pos = 0
    while pos + 2 <= len(unwrapped):
        element_id = unwrapped[pos]
        length = unwrapped[pos + 1]
        value = unwrapped[pos + 2 : pos + 2 + length]
        if element_id == 0xDD and value[:4] == bytes.fromhex("000fac01"):
            return value[6:], unwrapped
        pos += 2 + length
    raise ValueError("GTK KDE not found")
