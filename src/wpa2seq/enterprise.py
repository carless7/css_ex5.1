from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, List, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .pcap80211 import eapol_frames, parse_eap, parse_ttls
from .tls import tls_handshake_messages, tls_prf, tls_records


def extract_ttls_tls_streams(packets: List[Dict]) -> tuple[bytes, bytes, dict[int, bytes]]:
    """Collect the TTLS payloads needed by this capture.

    The frame numbers come from the exercise capture. They keep the scripts simple
    and readable, matching the sequential lab questions.
    """
    client = b""
    server = b""
    by_frame: dict[int, bytes] = {}

    for packet, _info, eapol in eapol_frames(packets):
        eap = parse_eap(eapol)
        if not eap or eap["eap_type"] != 21:
            continue
        ttls = parse_ttls(eap)
        if not ttls or not ttls["tls"]:
            continue

        by_frame[packet["num"]] = ttls["tls"]

        # Client-to-server TTLS records used in this capture.
        if packet["num"] in (602, 617):
            client += ttls["tls"]

        # Server-to-client TTLS records used in this capture.
        if packet["num"] in (604, 608, 615):
            server += ttls["tls"]

    return client, server, by_frame


def extract_tls_handshake_material(packets: List[Dict]) -> dict[str, bytes]:
    client_stream, server_stream, _tls_by_frame = extract_ttls_tls_streams(packets)

    client_random = None
    server_random = None
    encrypted_premaster = None
    ciphersuite = None
    transcript = b""

    # ClientHello.
    for record_type, _version, fragment in tls_records(client_stream):
        if record_type == 22:
            for message in tls_handshake_messages(fragment):
                if message[0] == 1:
                    transcript += message
                    body = message[4:]
                    client_random = body[2:34]
                elif message[0] == 16:
                    # ClientKeyExchange is appended later, after server handshake messages.
                    pass
            break

    # ServerHello, Certificate, ServerHelloDone.
    for record_type, _version, fragment in tls_records(server_stream):
        if record_type == 22:
            for message in tls_handshake_messages(fragment):
                transcript += message
                body = message[4:]
                if message[0] == 2:  # ServerHello
                    server_random = body[2:34]
                    session_id_len = body[34]
                    pos = 35 + session_id_len
                    ciphersuite = body[pos : pos + 2]

    # ClientKeyExchange. Stop before ChangeCipherSpec; the next handshake is encrypted Finished.
    for record_type, _version, fragment in tls_records(client_stream):
        if record_type == 20:
            break
        if record_type == 22:
            for message in tls_handshake_messages(fragment):
                if message[0] == 16:
                    transcript += message
                    body = message[4:]
                    length = int.from_bytes(body[:2], "big")
                    encrypted_premaster = body[2 : 2 + length]

    if client_random is None or server_random is None or encrypted_premaster is None or ciphersuite is None:
        raise ValueError("Could not extract TLS handshake material")

    return {
        "client_random": client_random,
        "server_random": server_random,
        "encrypted_premaster": encrypted_premaster,
        "ciphersuite": ciphersuite,
        "transcript": transcript,
    }


def decrypt_premaster(base: Path, encrypted_premaster: bytes) -> bytes:
    private_key = serialization.load_pem_private_key(
        (base / "server.pem").read_bytes(),
        password=b"whatever",
    )
    return private_key.decrypt(encrypted_premaster, padding.PKCS1v15())


def derive_tls_secrets(premaster: bytes, client_random: bytes, server_random: bytes, transcript: bytes) -> dict[str, bytes]:
    transcript_hash = hashlib.sha384(transcript).digest()
    master = tls_prf(
        premaster,
        b"extended master secret",
        transcript_hash,
        48,
        hashlib.sha384,
    )
    key_block = tls_prf(
        master,
        b"key expansion",
        server_random + client_random,
        72,
        hashlib.sha384,
    )
    return {
        "master": master,
        "key_block": key_block,
        "client_write_key": key_block[:32],
        "server_write_key": key_block[32:64],
        "client_write_iv": key_block[64:68],
        "server_write_iv": key_block[68:72],
    }


def derive_ttls_msk(master: bytes, client_random: bytes, server_random: bytes) -> bytes:
    return tls_prf(
        master,
        b"ttls keying material",
        client_random + server_random,
        64,
        hashlib.sha384,
    )[:32]
