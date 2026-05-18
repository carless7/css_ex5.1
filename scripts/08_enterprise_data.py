#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, read_json, unhex, write_json
from wpa2seq.wpa import decrypt_ccmp_packet


def decode_ipv4_icmp_from_llc_snap(plaintext: bytes) -> dict:
    ip = plaintext[8:]
    ihl = (ip[0] & 0x0F) * 4
    return {
        "ethertype": "IPv4 (0x0800)",
        "src_ip": ".".join(str(x) for x in ip[12:16]),
        "dst_ip": ".".join(str(x) for x in ip[16:20]),
        "ip_protocol": ip[9],
        "packet_type": "ICMP echo request" if ip[9] == 1 and ip[ihl] == 8 and ip[ihl + 1] == 0 else "unknown",
        "icmp_type": ip[ihl],
        "icmp_code": ip[ihl + 1],
        "icmp_identifier": "0x" + ip[ihl + 4 : ihl + 6].hex(),
        "icmp_sequence": int.from_bytes(ip[ihl + 6 : ihl + 8], "big"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Enterprise Q11: decrypt data packet 858")
    parser.add_argument("--base", default=".")
    parser.add_argument("--infile", default="outputs/07_enterprise_handshake.json")
    parser.add_argument("--out", default="outputs/08_enterprise_data_858.json")
    args = parser.parse_args()

    packets = read_pcapng(Path(args.base) / "tradio_mschapv2_wpa_enterprise.pcapng")
    handshake = read_json(Path(args.infile))
    tk = unhex(handshake["tk"])

    aad, nonce, plaintext = decrypt_ccmp_packet(packets, 858, tk)
    result = {
        "packet": 858,
        "key_used": "TK from outputs/07_enterprise_handshake.json",
        "aad": hx(aad),
        "nonce": hx(nonce),
        "plaintext": hx(plaintext),
        "decoded": decode_ipv4_icmp_from_llc_snap(plaintext),
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"{result['decoded']['src_ip']} -> {result['decoded']['dst_ip']} ({result['decoded']['packet_type']})")


if __name__ == "__main__":
    main()
