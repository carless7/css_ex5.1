from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple


def read_pcapng(path: Path) -> List[Dict]:
    """Read Enhanced Packet Blocks from a pcapng file.

    The captures in this exercise are radiotap + IEEE 802.11. We only need the
    captured frame bytes and the sequential frame number.
    """
    data = path.read_bytes()
    off = 0
    endian = "<"
    packets: List[Dict] = []
    frame_no = 0

    while off + 12 <= len(data):
        block_type, block_len = struct.unpack(endian + "II", data[off : off + 8])

        if block_type == 0x0A0D0D0A:  # Section Header Block
            bom = data[off + 8 : off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise ValueError(f"Unsupported pcapng byte-order magic: {bom.hex()}")
            block_type, block_len = struct.unpack(endian + "II", data[off : off + 8])

        if block_len < 12 or off + block_len > len(data):
            raise ValueError(f"Invalid pcapng block length at offset {off}: {block_len}")

        body = data[off + 8 : off + block_len - 4]
        if block_type == 6:  # Enhanced Packet Block
            _iface, _ts_high, _ts_low, caplen, _origlen = struct.unpack(endian + "IIIII", body[:20])
            frame_no += 1
            packets.append({"num": frame_no, "data": body[20 : 20 + caplen]})

        off += block_len

    return packets


def parse_80211(pkt: bytes) -> Optional[Dict]:
    """Parse radiotap + IEEE 802.11 enough for the exercise."""
    if len(pkt) < 8:
        return None

    radiotap_len = struct.unpack_from("<H", pkt, 2)[0] if pkt[0] == 0 and len(pkt) >= 4 else 0
    off = radiotap_len if 8 <= radiotap_len < len(pkt) else 0
    if len(pkt) < off + 24:
        return None

    frame = pkt[off:]
    fc_val = struct.unpack_from("<H", frame, 0)[0]
    frame_type = (fc_val >> 2) & 0x3
    subtype = (fc_val >> 4) & 0xF
    tods = (fc_val >> 8) & 1
    fromds = (fc_val >> 9) & 1
    protected = (fc_val >> 14) & 1

    hdr_len = 24
    a4 = None
    if frame_type == 2 and tods and fromds:
        a4 = frame[24:30]
        hdr_len = 30

    qos = None
    if frame_type == 2 and (subtype & 0x8):
        qos = frame[hdr_len : hdr_len + 2]
        hdr_len += 2

    return {
        "rtap_len": off,
        "fc": frame[:2],
        "fc_val": fc_val,
        "type": frame_type,
        "subtype": subtype,
        "tods": tods,
        "fromds": fromds,
        "protected": protected,
        "a1": frame[4:10],
        "a2": frame[10:16],
        "a3": frame[16:22],
        "sc": frame[22:24],
        "a4": a4,
        "qos": qos,
        "hdr_len": hdr_len,
        "frame": frame,
    }


def eapol_frames(packets: List[Dict]) -> List[Tuple[Dict, Dict, bytes]]:
    """Return unencrypted IEEE 802.11 data frames carrying EAPOL."""
    out = []
    for packet in packets:
        info = parse_80211(packet["data"])
        if not info or info["type"] != 2 or info["protected"]:
            continue
        payload = packet["data"][info["rtap_len"] + info["hdr_len"] :]
        if len(payload) >= 8 and payload[:3] == b"\xaa\xaa\x03" and payload[6:8] == b"\x88\x8e":
            out.append((packet, info, payload[8:]))
    return out


def parse_eapol_key(eapol: bytes) -> Optional[Dict]:
    if len(eapol) < 4:
        return None
    version, packet_type, length = eapol[0], eapol[1], int.from_bytes(eapol[2:4], "big")
    if packet_type != 3 or len(eapol) < 4 + length or length < 95:
        return None

    body = eapol[4 : 4 + length]
    key_data_len = int.from_bytes(body[93:95], "big")
    return {
        "version": version,
        "type": packet_type,
        "len": length,
        "desc_type": body[0],
        "key_info": int.from_bytes(body[1:3], "big"),
        "key_length": int.from_bytes(body[3:5], "big"),
        "replay": int.from_bytes(body[5:13], "big"),
        "nonce": body[13:45],
        "mic": body[77:93],
        "key_data_len": key_data_len,
        "key_data": body[95 : 95 + key_data_len],
        "raw": eapol[: 4 + length],
    }


def parse_eap(eapol: bytes) -> Optional[Dict]:
    if len(eapol) < 8 or eapol[1] != 0:
        return None
    length = int.from_bytes(eapol[2:4], "big")
    eap = eapol[4 : 4 + length]
    if len(eap) < 4:
        return None
    code, ident, eap_len = eap[0], eap[1], int.from_bytes(eap[2:4], "big")
    data = eap[4:eap_len]
    return {
        "code": code,
        "id": ident,
        "eap_len": eap_len,
        "eap_type": data[0] if data else None,
        "data": data[1:] if data else b"",
    }


def parse_ttls(eap: Dict) -> Optional[Dict]:
    if eap["eap_type"] != 21:
        return None
    data = eap["data"]
    if not data:
        return {"flags": None, "msglen": None, "tls": b""}

    flags = data[0]
    pos = 1
    msglen = None
    if flags & 0x80:
        msglen = int.from_bytes(data[1:5], "big")
        pos = 5
    return {"flags": flags, "msglen": msglen, "tls": data[pos:]}
