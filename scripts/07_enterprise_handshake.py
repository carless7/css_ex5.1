#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.enterprise import derive_ttls_msk
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.utils import hx, read_json, unhex, write_json
from wpa2seq.wpa import derive_ptk, eapol_mic, key_frames, unwrap_gtk


def main() -> None:
    parser = argparse.ArgumentParser(description="Enterprise Q8-Q10: derive MSK/PTK, verify EAPOL MICs and unwrap GTK")
    parser.add_argument("--base", default=".")
    parser.add_argument("--infile", default="outputs/05_enterprise_tls.json")
    parser.add_argument("--out", default="outputs/07_enterprise_handshake.json")
    args = parser.parse_args()

    packets = read_pcapng(Path(args.base) / "tradio_mschapv2_wpa_enterprise.pcapng")
    tls = read_json(Path(args.infile))
    master = unhex(tls["master"])
    client_random = unhex(tls["client_random"])
    server_random = unhex(tls["server_random"])

    msk = derive_ttls_msk(master, client_random, server_random)
    m1, m2, m3, m4 = key_frames(packets, first_frame=629)[:4]
    ptk = derive_ptk(msk, m1[1]["a2"], m2[1]["a2"], m1[3]["nonce"], m2[3]["nonce"])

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

    gtk, unwrapped = unwrap_gtk(ptk[16:32], m3[3]["key_data"])
    result = {
        "msk": hx(msk),
        "ptk": hx(ptk),
        "kck": hx(ptk[:16]),
        "kek": hx(ptk[16:32]),
        "tk": hx(ptk[32:48]),
        "mic_results": mic_results,
        "unwrapped_key_data": hx(unwrapped),
        "gtk": hx(gtk),
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"MSK = {result['msk']}")
    print(f"TK  = {result['tk']}")
    print(f"GTK = {result['gtk']}")


if __name__ == "__main__":
    main()
