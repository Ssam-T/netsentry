# 🛡️ NetSentry

**A lightweight network intrusion detector written in Python with Scapy.**
It analyses a capture file or a live interface and raises alerts for four common network attacks.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)

## Demo

An Nmap scan from a virtual machine, detected live on a Windows host over a VMware virtual network:

![NetSentry detecting a live port scan](docs/port-scan-live.png)

## Detections

| Attack | Detection logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Port scan | SYNs to 15+ ports of one host within 10 s | Medium | [T1046](https://attack.mitre.org/techniques/T1046/) |
| ARP spoofing | An IP address changes MAC address | High | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) |
| DNS spoofing | Same query answered with disjoint addresses within 5 s | High | [T1557](https://attack.mitre.org/techniques/T1557/) |
| SYN flood | 100+ SYNs to one service within 10 s, ACK/SYN ratio of 0.2 or less | High | [T1499.001](https://attack.mitre.org/techniques/T1499/001/) |

## How it works

```mermaid
flowchart LR
    A[PCAP file or live interface] --> B[Scapy packet reader]
    B --> C[Port scan]
    B --> D[ARP spoofing]
    B --> E[DNS spoofing]
    B --> F[SYN flood]
    C & D & E & F --> G[Console alerts]
    G -.optional.-> H[JSON Lines file]
```

Each detector is an independent class with a `process(packet)` method that keeps its own state and returns a list of alerts. Adding a detection means writing one class and registering it in `default_detectors()`.

## Installation

Live capture on Windows requires [Npcap](https://npcap.com/#download).

```bash
git clone https://github.com/<your-username>/netsentry.git
cd netsentry
python -m venv .venv
```

Activate the environment and install the dependencies:

```powershell
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# Linux
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Try it without any network access, using generated attack traffic:

```bash
python samples/make_samples.py
python -m netsentry --pcap samples/attacks.pcap --json alerts.jsonl
```

```text
[MEDIUM] port_scan from 10.0.0.66: 15 ports on 10.0.0.5 in 10s
[HIGH] arp_spoof from bb:bb:bb:bb:bb:66: 10.0.0.1 moved from aa:aa:aa:aa:aa:01 to bb:bb:bb:bb:bb:66
[HIGH] dns_spoof from 10.0.0.1: bank.example. answered ['10.0.0.66'] then ['93.184.216.34']
[HIGH] syn_flood from 10.0.1.100: 100 SYN / 0 ACK on 10.0.0.5:80
```

Live capture:

```powershell
# Windows, in an Administrator PowerShell
python -c "from scapy.all import conf; print(conf.ifaces)"   # list interfaces
python -m netsentry --iface "VMware Virtual Ethernet Adapter for VMnet8"
```

```bash
# Linux
sudo .venv/bin/python -m netsentry --iface eth0
```

| Option | Description |
|---|---|
| `--pcap FILE` | Analyse a capture file |
| `--iface NAME` | Sniff a live interface |
| `--json FILE` | Also append alerts to a JSON Lines file |

## Testing

```bash
python -m pytest -q
```

Six tests cover each detector, plus two cases of normal traffic that must stay silent.

## Project structure

```text
netsentry/
├── netsentry/
│   ├── __main__.py        # command line interface
│   └── detectors.py       # detection rules
├── samples/make_samples.py
├── tests/test_detectors.py
├── docs/port-scan-live.png
└── requirements.txt
```

## Limitations

- IPv4 only.
- A legitimate address reassignment (DHCP) can trigger the ARP rule.
- DNS load balancing can trigger the DNS rule if a duplicated reply differs.
- Each port scan and SYN flood target is reported once per run.
- Slow scans can stay under the thresholds.
- Memory is not pruned during long live captures.

## Roadmap

- [ ] Configurable thresholds (YAML)
- [ ] IPv6 support
- [ ] State cleanup for long-running captures
- [ ] SIEM integration

## Disclaimer

For education and defence. Use it only on networks you own or have written permission to monitor.

## Author

**Houssam Tamzarti**, network and security management student · [LinkedIn](https://www.linkedin.com/in/houssam-tamzarti/)
