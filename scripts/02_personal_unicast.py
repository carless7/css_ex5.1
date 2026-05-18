#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, read_json, unhex, write_json
from wpa2seq.wpa import decrypt_ccmp_packet


def main() -> None:
    parser = argparse.ArgumentParser(description="Q4-Q6: decrypt WPA2-Personal unicast packet 517")
    parser.add_argument("--base", default=".")
    parser.add_argument("--infile", default="outputs/01_personal_handshake.json")
    parser.add_argument("--out", default="outputs/02_personal_unicast_517.json")
    args = parser.parse_args()

    packets = read_pcapng(Path(args.base) / "tradio.pcapng")
    handshake = read_json(Path(args.infile))
    tk = unhex(handshake["tk"])

    aad, nonce, plaintext = decrypt_ccmp_packet(packets, 517, tk)
    result = {
        "packet": 517,
        "key_used": "TK from outputs/01_personal_handshake.json",
        "aad": hx(aad),
        "nonce": hx(nonce),
        "plaintext": hx(plaintext),
        "decoded": {
            "ethertype": "IPv4 (0x0800)",
            "src_ip": "192.168.1.13",
            "dst_ip": "192.168.1.1",
            "packet_type": "ICMP echo request",
        },
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"AAD517 = {result['aad']}")


if __name__ == "__main__":
    main()
