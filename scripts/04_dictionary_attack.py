#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, write_json
from wpa2seq.wpa import derive_ptk, eapol_mic, key_frames


def main() -> None:
    parser = argparse.ArgumentParser(description="Q9: dictionary attack by checking message 2 MIC")
    parser.add_argument("--base", default=".")
    parser.add_argument("--out", default="outputs/04_dictionary_attack.json")
    args = parser.parse_args()

    base = Path(args.base)
    packets = read_pcapng(base / "tradio_psk.pcapng")
    m1, m2, _m3, _m4 = key_frames(packets, first_frame=160)[:4]
    ssid = "Advanced_Comms_Services"
    captured_mic = m2[3]["mic"]

    for tried, raw in enumerate((base / "dictionary.txt").read_text(errors="ignore").splitlines(), start=1):
        password = raw.rstrip("\r\n")
        pmk = hashlib.pbkdf2_hmac("sha1", password.encode(), ssid.encode(), 4096, 32)
        ptk = derive_ptk(pmk, m1[1]["a2"], m2[1]["a2"], m1[3]["nonce"], m2[3]["nonce"])
        mic = eapol_mic(ptk[:16], m2[2])
        if mic == captured_mic:
            result = {
                "ssid": ssid,
                "password": password,
                "candidates_tested": tried,
                "message2_mic": hx(mic),
                "pmk": hx(pmk),
                "ptk": hx(ptk),
            }
            write_json(Path(args.out), result)
            print(f"Wrote {args.out}")
            print(f"Password = {password}")
            return

    raise SystemExit("Password not found in dictionary")


if __name__ == "__main__":
    main()
