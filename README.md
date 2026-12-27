# SentinelIDS: Kali Linux Edition

A network packet analyzer and intrusion detection system for Kali Linux, built in Python with Scapy and PyQt5.

## Features

- Live packet capture with a dark-themed PyQt5 dashboard
- Detects Xmas and NULL scans, SYN floods and port scans
- Detects ARP spoofing and blacklisted source IPs
- Flags large DNS payloads (possible tunneling)
- Inspects payloads for FTP/Telnet and HTTP Basic credentials, and basic SQLi/XSS patterns
- Manual filtering and packet inspection

An intrusion prevention engine (`core/ips_engine.py`, using NetfilterQueue) is included but **not yet connected to the dashboard**. The app currently detects and alerts; it does not block traffic.

## Project structure

- `main.py`: PyQt5 interface
- `core/analyzer.py`: detection rules
- `core/sniffer.py`: packet capture and PCAP handling
- `core/ips_engine.py`: blocking engine (not yet connected)
- `config/`: `blacklist.txt` and `whitelist.txt`
- `setup_network.sh`: dependencies and `iptables` rules for the blocking engine

## Run

```bash
git clone https://github.com/zraafay/SentinelIDS_Kali.git
cd SentinelIDS_Kali
sudo apt-get install -y python3-pyqt5 python3-scapy
sudo python3 main.py
```

Run it from the repository folder so the `config/` files are found.

> **Warning:** do not run `setup_network.sh` just to use the dashboard. It sends all traffic to a queue that the app does not read yet, which cuts off networking. To undo it, run `sudo iptables -F` (this clears every rule in the filter table).
