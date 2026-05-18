#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, mac, write_json
from wpa2seq.wpa import derive_ptk, eapol_mic, key_frames


def main() -> None:
    parser = argparse.ArgumentParser(description="Q1-Q3: WPA2-Personal PMK, PTK and EAPOL MICs")
    parser.add_argument("--base", default=".", help="Directory containing tradio.pcapng")
    parser.add_argument("--out", default="outputs/01_personal_handshake.json")
    args = parser.parse_args()

    base = Path(args.base)
    packets = read_pcapng(base / "tradio.pcapng")
    m1, m2, m3, m4 = key_frames(packets)[:4]

    ssid = "Wifi_Test"
    password = "Wifi_Test_Password"
    pmk = hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32)
    ptk = derive_ptk(pmk, m1[1]["a2"], m2[1]["a2"], m1[3]["nonce"], m2[3]["nonce"])

    mic_results = []
    for label, frame in zip(["M2", "M3", "M4"], [m2, m3, m4]):
        computed = eapol_mic(ptk[:16], frame[2])
        mic_results.append({
            "message": label,
            "frame": frame[0]["num"],
            "captured": hx(frame[3]["mic"]),
            "computed": hx(computed),
            "ok": computed == frame[3]["mic"],
        })

    result = {
        "ssid": ssid,
        "password": password,
        "ap_bssid": mac(m1[1]["a2"]),
        "sta": mac(m2[1]["a2"]),
        "anonce": hx(m1[3]["nonce"]),
        "snonce": hx(m2[3]["nonce"]),
        "pmk": hx(pmk),
        "ptk": hx(ptk),
        "kck": hx(ptk[:16]),
        "kek": hx(ptk[16:32]),
        "tk": hx(ptk[32:48]),
        "mic_results": mic_results,
    }

    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"PMK = {result['pmk']}")
    print(f"PTK = {result['ptk']}")


if __name__ == "__main__":
    main()
