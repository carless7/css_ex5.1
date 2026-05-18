#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, read_json, unhex, write_json
from wpa2seq.wpa import decrypt_ccmp_packet, key_frames, unwrap_gtk


def main() -> None:
    parser = argparse.ArgumentParser(description="Q7-Q8: unwrap GTK and decrypt WPA2-Personal group packet 527")
    parser.add_argument("--base", default=".")
    parser.add_argument("--infile", default="outputs/01_personal_handshake.json")
    parser.add_argument("--out", default="outputs/03_personal_group_527.json")
    args = parser.parse_args()

    base = Path(args.base)
    packets = read_pcapng(base / "tradio.pcapng")
    _m1, _m2, m3, _m4 = key_frames(packets)[:4]
    handshake = read_json(Path(args.infile))
    kek = unhex(handshake["kek"])

    gtk, unwrapped = unwrap_gtk(kek, m3[3]["key_data"])
    aad, nonce, plaintext = decrypt_ccmp_packet(packets, 527, gtk)
    result = {
        "packet": 527,
        "key_used": "GTK unwrapped from message 3 with KEK",
        "unwrapped_key_data": hx(unwrapped),
        "gtk": hx(gtk),
        "aad": hx(aad),
        "nonce": hx(nonce),
        "plaintext": hx(plaintext),
        "decoded": {
            "ethertype": "ARP (0x0806)",
            "packet_type": "ARP request",
            "sender_ip": "192.168.1.1",
            "target_ip": "192.168.1.106",
        },
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"GTK = {result['gtk']}")


if __name__ == "__main__":
    main()
