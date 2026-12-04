<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img src="docs/assets/banner-light.svg" width="100%" alt="PacketLens: find attacks in packet captures and see them on one page">
</picture>

<br><br>

[![CI](https://github.com/Ikmal1270/packetlens/actions/workflows/ci.yml/badge.svg)](https://github.com/Ikmal1270/packetlens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-7c3aed)
![Coverage](https://img.shields.io/badge/coverage-92%25-7c3aed)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-8%20techniques-7c3aed)
[![License: MIT](https://img.shields.io/badge/license-MIT-7c3aed)](LICENSE)

**PacketLens reads a pcap or pcapng file, finds the attacks in it, maps each one to MITRE ATT&CK,<br>and writes an interactive HTML report you can open offline or hand to someone else.**

[Quick start](#quick-start) · [What it detects](#what-it-detects) · [Report](#the-report) · [Usage](#usage) · [How it works](#how-it-works) · [Detection docs](docs/detections.md)

</div>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/report-dark.png">
  <img src="docs/assets/report-light.png" alt="PacketLens HTML report: risk verdict, traffic stats, and a timeline of traffic with alert markers">
</picture>

## Why

Wireshark shows you every packet. When something has gone wrong, you first need to know **which** packets matter: who scanned whom, which host was brute-forced, whether credentials crossed the wire in plaintext. PacketLens answers that in one pass over the capture and puts the answer on one page, with the evidence behind every finding and what to do about it.

- **11 detection rules** for reconnaissance, denial of service, credential attacks, man-in-the-middle, DNS tunneling and cleartext credentials
- **MITRE ATT&CK mapping** for every finding, laid out as an attack chain in kill-chain order
- **Evidence, not just labels**: open ports a scan found, peak packet rates, usernames tried, the spoofing MAC, the tunnel domain
- **Self-contained HTML report** with a timeline, filters and search, dark and light themes, and JSON export; no internet needed to open it
- **Fast and small**: streams the capture in constant memory, about 47,000 packets per second on one core
- **CI-friendly**: JSON output and `--fail-on` exit codes for automated pipelines
- **Safe by default**: captured passwords are masked everywhere and never written to a report

## Quick start

```bash
git clone https://github.com/Ikmal1270/packetlens.git
cd packetlens
pip install .

packetlens analyze samples/demo.pcap --html report.html
```

Open `report.html` in a browser. The demo capture is five minutes of office traffic with a full attack chain layered on top, and PacketLens finds all of it:

<img src="docs/assets/terminal.svg" alt="PacketLens terminal output listing 12 findings, from ARP spoofing to an ICMP flood" width="100%">

Or run it with Docker, no Python needed:

```bash
docker build -t packetlens .
docker run --rm -v "$PWD:/data" packetlens analyze /data/capture.pcap --html /data/report.html
```

## What it detects

| Rule | Detects | ATT&CK | How |
|---|---|---|---|
| `PL-SCAN-PORT` | Port scan (SYN, FIN, NULL, Xmas, UDP) | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | One host probes 25+ ports on another within 60 s. Reports scan type and the open ports found from SYN-ACK replies. |
| `PL-SCAN-SWEEP` | Service sweep | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | One host probes the same port on 15+ hosts within 60 s. |
| `PL-SCAN-PING` | Ping sweep | [T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery | ICMP echo requests to 15+ hosts within 60 s. |
| `PL-DOS-SYN` | SYN flood | [T1499.001](https://attack.mitre.org/techniques/T1499/001/) OS Exhaustion Flood | SYNs to one host above 200/s for 2+ s. Flags spoofed sources and the handshake completion rate. |
| `PL-DOS-UDP` | UDP flood | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) Direct Network Flood | UDP to one host above 1,000/s for 2+ s. |
| `PL-DOS-ICMP` | ICMP flood | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) Direct Network Flood | Echo requests to one host above 200/s for 2+ s. |
| `PL-BRUTE-SVC` | Login brute force on SSH, RDP, FTP, SMB, Telnet, VNC, databases | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 15+ new connections to a login service from one host within 60 s. |
| `PL-BRUTE-HTTP` | Web login brute force and password spraying | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 15+ POSTs to a login URL within 60 s. Reports usernames tried and server responses. |
| `PL-ARP-SPOOF` | ARP spoofing and man-in-the-middle | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP Cache Poisoning | An IP is claimed by a second MAC. Critical when one MAC impersonates several hosts. |
| `PL-DNS-TUNNEL` | DNS tunneling and exfiltration | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) Application Layer Protocol: DNS | 40+ long, high-entropy subdomains of one domain from one host. |
| `PL-CRED-CLEAR` | Cleartext credentials in FTP, POP3, IMAP, SMTP, HTTP Basic and HTTP forms | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing | Parses the login exchange; high severity when the server accepted it. |

Every threshold is configurable. [docs/detections.md](docs/detections.md) explains each rule's logic, evidence, false positives and tuning.

## The report

The HTML report is a single file with no external requests, so it works offline and is safe to attach to a ticket.

| | |
|---|---|
| **Verdict** | Overall risk with the finding to start with |
| **Timeline** | Traffic over time with every finding drawn underneath; click a marker to jump to it |
| **Attack chain** | Findings grouped by ATT&CK tactic, in kill-chain order |
| **Findings** | Filter by severity, search by host or technique, expand for evidence and recommended actions |
| **Traffic** | Hosts behind the findings, protocol mix, top talkers, ports and conversations |

<img src="docs/assets/attack-chain.png" alt="Attack chain view grouping findings by MITRE ATT&CK tactic" width="100%">

<img src="docs/assets/findings.png" alt="An expanded ARP spoofing finding with evidence, recommendation and ATT&CK link" width="100%">

A full report for the demo capture is in [`samples/demo-report.html`](samples/demo-report.html). Download it and open it in a browser.

## Usage

```text
packetlens analyze CAPTURE [options]

  --html PATH            write an interactive HTML report
  --json PATH            write a JSON report ('-' for standard output)
  -c, --config PATH      TOML file of detection thresholds
  --disable RULE         skip a rule, e.g. PL-SCAN-PING (repeatable)
  --min-severity LEVEL   only report findings at or above low, medium, high or critical
  --fail-on LEVEL        exit with status 1 if a finding is at or above this severity
  -v, --verbose          show evidence for every finding
  -q, --quiet            print nothing to the terminal

packetlens rules         list every detection rule
packetlens config        print the default thresholds as TOML
```

Reads `.pcap`, `.pcapng` and gzipped captures, with Ethernet, Linux cooked (SLL and SLL2), raw IP and loopback link types, over IPv4 and IPv6.

**Exit codes:** `0` success, `1` a finding met `--fail-on`, `2` bad input or usage.

### Tuning thresholds

Every network is different. Print the defaults, keep the lines you want to change, and pass the file with `--config`:

```bash
packetlens config > thresholds.toml
```

```toml
[portscan]
ports = 50          # a vulnerability scanner runs here every night; only flag bigger scans

[bruteforce]
attempts = 30
services = [22, 3389]

[dns]
unique_subdomains = 100
```

Unknown settings are rejected, so a typo cannot silently switch a check off.

### In a pipeline

```bash
# fail the job if any high or critical finding appears, keep the report as an artifact
packetlens analyze capture.pcap --json findings.json --html report.html --fail-on high
```

### As a library

```python
from packetlens import Severity, analyze
from packetlens.report import write_html

report = analyze("capture.pcap")
for alert in report.alerts:
    if alert.severity >= Severity.HIGH:
        print(alert.severity.label, alert.title, alert.src, "->", alert.dst, alert.technique.id)

write_html(report, "report.html")
```

## How it works

```mermaid
flowchart LR
    A[(pcap / pcapng)] --> B[Reader<br/>dpkt, streaming]
    B --> C{Each packet}
    C --> D[Traffic statistics]
    C --> E[Port scan]
    C --> F[Flood]
    C --> G[Brute force]
    C --> H[ARP spoofing]
    C --> I[DNS tunneling]
    C --> J[Cleartext credentials]
    E & F & G & H & I & J --> K[Findings<br/>+ MITRE ATT&CK]
    D & K --> L[Terminal]
    D & K --> M[JSON]
    D & K --> N[HTML report]
```

- **One pass, constant memory.** The reader decodes each packet into a small record and hands it to the statistics collector and every detector, then drops it. Nothing is buffered, so capture size is limited by disk, not RAM.
- **Sliding windows.** Rate-based rules count events over a sliding time window in O(1) per packet, so a scan is caught whether it takes two seconds or two minutes, and slow background activity is not.
- **Findings, not alerts per packet.** A detector keeps state per attacker and target and reports each incident once, with totals, peaks and timing, so a 6,000-packet flood is one finding.
- **dpkt for parsing.** It is several times faster than scapy for read-only work. Scapy is used only in the tests, to build the attack captures.

### Performance

Measured on one CPU core of a cloud VM with Python 3.13:

| Capture | Packets | Time | Peak memory |
|---|---|---|---|
| `samples/demo.pcap` (1.7 MB) | 16,626 | 0.35 s | 48 MB |
| Demo repeated 60 times (103 MB) | 997,560 | 21 s | 60 MB |

## Development

```bash
pip install -e ".[dev]"
pytest                       # 57 tests, 92% coverage
ruff check . && ruff format --check .
python scripts/generate_samples.py   # rebuild samples/ and the demo report
```

The tests build every attack with scapy, from deterministic seeds, and check both sides: each detector catches its attack with the right evidence, and fifteen minutes of ordinary office traffic raises nothing. They also check that captured passwords never reach a report and that hostile content in a capture cannot inject HTML.

```text
src/packetlens/
├── reader.py          pcap/pcapng decoding (dpkt)
├── engine.py          the single pass: statistics + detectors -> Report
├── stats.py           traffic statistics and timeline
├── config.py          thresholds, TOML loading and validation
├── mitre.py           ATT&CK techniques
├── detectors/         portscan, flood, bruteforce, arp, dns, cleartext
├── report/            terminal (Rich), JSON, HTML and SVG charts
└── cli.py
tests/                 pytest suite and the capture generator (pcapgen.py)
samples/               demo and single-attack captures, demo report
```

## Limitations

PacketLens is a triage tool for captures, not a replacement for an IDS such as Suricata or Zeek.

- **Encrypted traffic** is analysed by its metadata only. Brute force over SSH or RDP is detected from connection patterns, but logins inside TLS cannot be read.
- **No TCP stream reassembly.** Credentials and HTTP requests are read from single packets, which covers typical logins but not data split across segments.
- **Thresholds are heuristics.** Vulnerability scanners, load balancers, and hosts with several network cards can trigger findings; tune or disable rules for your network.

## Roadmap

- [ ] Beaconing detection (regular C2 check-ins) from connection timing
- [ ] TLS fingerprinting (JA3/JA4) and suspicious certificate checks
- [ ] Sigma-style custom rules in YAML
- [ ] Live capture from an interface
- [ ] STIX 2.1 export of findings

## Contributing

Bug reports, detection ideas and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see [SECURITY.md](SECURITY.md).

## Author

Built by **Muhammad Nur Ikmal**, a network and security engineer in Penang, Malaysia (Cisco CCNA, Google Cybersecurity Professional Certificate).

[LinkedIn](https://www.linkedin.com/in/ikmal1270/) · [GitHub](https://github.com/Ikmal1270)

## License

[MIT](LICENSE)
