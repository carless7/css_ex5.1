#!/usr/bin/env python3
from __future__ import annotations

import argparse
from pathlib import Path

from _bootstrap import ROOT  # noqa: F401
from wpa2seq.enterprise import extract_ttls_tls_streams
from wpa2seq.mschapv2 import nt_response
from wpa2seq.pcap80211 import read_pcapng
from wpa2seq.tls import tls_gcm_decrypt, tls_records
from wpa2seq.utils import hx, read_json, unhex, write_json


def main() -> None:
    parser = argparse.ArgumentParser(description="Enterprise Q5-Q7: decrypt inner MSCHAP-v2 and verify NT-response")
    parser.add_argument("--base", default=".")
    parser.add_argument("--infile", default="outputs/05_enterprise_tls.json")
    parser.add_argument("--out", default="outputs/06_enterprise_mschap.json")
    args = parser.parse_args()

    packets = read_pcapng(Path(args.base) / "tradio_mschapv2_wpa_enterprise.pcapng")
    _client_stream, _server_stream, tls_by_frame = extract_ttls_tls_streams(packets)
    tls = read_json(Path(args.infile))

    client_key = unhex(tls["client_write_key"])
    server_key = unhex(tls["server_write_key"])
    client_iv = unhex(tls["client_write_iv"])
    server_iv = unhex(tls["server_write_iv"])

    # The first encrypted record in each direction is Finished, so application-data records use seq=1.
    rec_type, version, fragment = next(tls_records(tls_by_frame[621]))
    eap1 = tls_gcm_decrypt(client_key, client_iv, 1, rec_type, version, fragment)

    rec_type, version, fragment = next(tls_records(tls_by_frame[623]))
    eap2 = tls_gcm_decrypt(server_key, server_iv, 1, rec_type, version, fragment)

    username = eap1[8:13].decode()
    auth_challenge = eap1[28:44]
    peer_challenge = eap1[58:74]
    captured_nt = eap1[82:106]
    computed_nt, challenge_hash, nt_hash = nt_response(auth_challenge, peer_challenge, username, "user2")

    result = {
        "eap1": hx(eap1),
        "eap2": hx(eap2),
        "username": username,
        "authenticator_challenge": hx(auth_challenge),
        "peer_challenge": hx(peer_challenge),
        "challenge_hash": hx(challenge_hash),
        "nt_hash": hx(nt_hash),
        "captured_nt_response": hx(captured_nt),
        "computed_nt_response": hx(computed_nt),
        "nt_response_ok": computed_nt == captured_nt,
        "note": "Only two protected TTLS application-data messages are visible because the challenge/response values are carried inside the TLS tunnel as AVPs.",
    }
    write_json(Path(args.out), result)
    print(f"Wrote {args.out}")
    print(f"NT-response OK = {result['nt_response_ok']}")


if __name__ == "__main__":
    main()
