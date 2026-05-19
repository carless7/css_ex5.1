# WPA2 exercise solution

This repository contains the Python code and report used to obtain the results of the WPA2-Personal and WPA2-Enterprise exercise.

The code is organized by exercise section. Each script computes the values needed for a specific group of questions and stores its output as a JSON file in `outputs/`. These JSON files make the results easy to inspect and allow later scripts to reuse values derived in previous steps.

## Repository structure

```text
CSS_EX5/
├── README.md
├── requirements.txt
├── Exercise_5_1_Report.pdf
├── scripts/
│   ├── 01_personal_handshake.py      # WPA2-Personal Q1-Q3
│   ├── 02_personal_unicast.py        # WPA2-Personal Q4-Q6
│   ├── 03_personal_group.py          # WPA2-Personal Q7-Q8
│   ├── 04_dictionary_attack.py       # WPA2-Personal Q9
│   ├── 05_enterprise_tls.py          # WPA2-Enterprise Q1-Q4
│   ├── 06_enterprise_mschap.py       # WPA2-Enterprise Q5-Q7
│   ├── 07_enterprise_handshake.py    # WPA2-Enterprise Q8-Q10
│   └── 08_enterprise_data.py         # WPA2-Enterprise Q11
└── src/wpa2seq/
    ├── pcap80211.py                  # pcapng/radiotap/802.11/EAPOL helpers
    ├── wpa.py                        # PMK/PTK, MIC, CCMP and GTK unwrap helpers
    ├── tls.py                        # TLS PRF, TLS record and AES-GCM helpers
    ├── enterprise.py                 # TTLS/TLS extraction helpers
    ├── mschapv2.py                   # MSCHAP-v2 NT-response helpers
    └── utils.py                      # common input/output helpers
```

## Input files

Place the files provided with the exercise in the project root before running the scripts:

```text
tradio.pcapng
tradio_psk.pcapng
tradio_mschapv2_wpa_enterprise.pcapng
dictionary.txt
server.pem
```

The scripts also accept a custom input folder with `--base`. For example:

```bash
python scripts/01_personal_handshake.py --base ../input_files
```

In this exercise capture set, the SSIDs used by the scripts are:

```text
Wifi_Test
Advanced_Comms_Services
TIC_Project
```

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the required Python packages:

```bash
pip install -r requirements.txt
```

## Reproducing the results

Run the scripts from the repository root in the following order:

```bash
python scripts/01_personal_handshake.py
python scripts/02_personal_unicast.py
python scripts/03_personal_group.py
python scripts/04_dictionary_attack.py

python scripts/05_enterprise_tls.py
python scripts/06_enterprise_mschap.py
python scripts/07_enterprise_handshake.py
python scripts/08_enterprise_data.py
```

Each script prints its main results and writes a JSON file to `outputs/`.

Expected output files:

```text
outputs/01_personal_handshake.json
outputs/02_personal_unicast.json
outputs/03_personal_group.json
outputs/04_dictionary_attack.json
outputs/05_enterprise_tls.json
outputs/06_enterprise_mschap.json
outputs/07_enterprise_handshake.json
outputs/08_enterprise_data.json
```

## Script-to-question mapping

| Script | Exercise questions | Main result |
|---|---:|---|
| `01_personal_handshake.py` | WPA2-Personal Q1-Q3 | PMK, PTK, KCK/KEK/TK and MIC verification for EAPOL messages 2, 3 and 4 |
| `02_personal_unicast.py` | WPA2-Personal Q4-Q6 | AAD, nonce, TK and plaintext for packet 517 |
| `03_personal_group.py` | WPA2-Personal Q7-Q8 | AAD, GTK extraction and plaintext for packet 527 |
| `04_dictionary_attack.py` | WPA2-Personal Q9 | Dictionary attack using the MIC of EAPOL message 2 |
| `05_enterprise_tls.py` | WPA2-Enterprise Q1-Q4 | TLS ciphersuite, premaster secret, master secret and key block |
| `06_enterprise_mschap.py` | WPA2-Enterprise Q5-Q7 | Decrypted inner EAP messages and MSCHAP-v2 NT-response verification |
| `07_enterprise_handshake.py` | WPA2-Enterprise Q8-Q10 | MSK, PTK, MIC verification, TK and GTK |
| `08_enterprise_data.py` | WPA2-Enterprise Q11 | Decrypted packet 858 and decoded IP/ICMP fields |
