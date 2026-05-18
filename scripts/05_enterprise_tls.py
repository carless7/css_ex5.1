#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.enterprise import decrypt_premaster, derive_tls_secrets, extract_tls_handshake_material
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, write_json


def main() -> None:
    parser = argparse.ArgumentParser(description="Enterprise Q1-Q4: TLS ciphersuite, premaster, master and key block")
    parser.add_argument("--base", default=".")
    parser.add_argument("--out", default="outputs/05_enterprise_tls.json")
    args = parser.parse_args()

    base = Path(args.base)
    packets = read_pcapng(base / "tradio_mschapv2_wpa_enterprise.pcapng")
    material = extract_tls_handshake_material(packets)
    premaster = decrypt_premaster(base, material["encrypted_premaster"])
    secrets = derive_tls_secrets(
        premaster,
        material["client_random"],
        material["server_random"],
        material["transcript"],
    )

    result = {
        "ciphersuite": "0x" + hx(material["ciphersuite"]),
        "ciphersuite_name": "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "client_random": hx(material["client_random"]),
        "server_random": hx(material["server_random"]),
        "encrypted_premaster": hx(material["encrypted_premaster"]),
        "premaster": hx(premaster),
        "master": hx(secrets["master"]),
        "key_block": hx(secrets["key_block"]),
        "client_write_key": hx(secrets["client_write_key"]),
        "server_write_key": hx(secrets["server_write_key"]),
        "client_write_iv": hx(secrets["client_write_iv"]),
        "server_write_iv": hx(secrets["server_write_iv"]),
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"MasterSecret = {result['master']}")


if __name__ == "__main__":
    main()
