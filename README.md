<div align="center">

<img src="docs/assets/banner.svg" width="100%" alt="PacketLens: every packet in plain English, every attack found">

<br><br>

[![CI](https://github.com/Ikmal1270/packetlens/actions/workflows/ci.yml/badge.svg)](https://github.com/Ikmal1270/packetlens/actions/workflows/ci.yml)
[![Download](https://img.shields.io/badge/download-PacketLens.exe-b9a7f5?logo=windows&logoColor=3f2f8f&labelColor=e4dcfb)](https://github.com/Ikmal1270/packetlens/releases/latest)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-a6d6ef?labelColor=e8eaee)
![Coverage](https://img.shields.io/badge/coverage-89%25-a8e2c6?labelColor=e8eaee)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-8%20techniques-f5b8d3?labelColor=e8eaee)
[![License: MIT](https://img.shields.io/badge/license-MIT-f6dc86?labelColor=e8eaee)](LICENSE)

**PacketLens translates a Wireshark capture into plain English. It decodes every packet, explains what it carries,<br>finds the attacks hidden in the traffic, maps them to MITRE ATT&CK, and puts it all in one interactive report.**

[Download](#download) · [Quick start](#quick-start) · [Packet translator](#packet-translator) · [What it detects](#what-it-detects) · [Report](#the-report) · [Usage](#usage) · [How it works](#how-it-works) · [Detection docs](docs/detections.md)

</div>

<br>

<img src="docs/assets/report.png" alt="PacketLens HTML report: risk verdict, traffic stats, and a timeline of traffic with alert markers">

## Why

Wireshark shows you every packet, in the language of protocols. PacketLens tells you what each packet means: "192.168.10.23 asks the DNS server for the address of cdn.jsdelivr.net", "192.168.10.66 sends its FTP password in cleartext". Then it answers the question that matters when something has gone wrong: **which** packets are an attack. Who scanned whom, which host was brute-forced, who is spoofing the gateway, which laptop is leaking data through DNS. All of it is on one page, with the evidence behind every finding and what to do about it.

- **Packet translator**: every packet decoded layer by layer (Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP, TLS, SSH, FTP, POP3, IMAP, SMTP, DHCP, NTP) with a plain-English sentence, the Wireshark-style info line, and the raw bytes
- **Extracted information**: hosts with their names, MAC addresses, likely operating system and open ports; every domain looked up; every web request; every encrypted site visited (TLS server names); user agents
- **11 detection rules** for reconnaissance, denial of service, credential attacks, man-in-the-middle, DNS tunneling and cleartext credentials
- **MITRE ATT&CK mapping** for every finding, laid out as an attack chain in kill-chain order
- **Evidence, not just labels**: open ports a scan found, peak packet rates, usernames tried, the spoofing MAC, the tunnel domain
- **Portable Windows app**: one `PacketLens.exe`, no installer and no Python. Double-click it or drop a capture onto it
- **Self-contained HTML report** with a timeline, filters and search, light and dark themes, and JSON export; no internet needed to open it
- **Packets linked to findings**: every finding lists the packets behind it, highlighted in the packet explorer
- **Fast and small**: one streaming pass over the capture; a million packets in about 26 seconds and 100 MB of memory
- **CI-friendly**: JSON output and `--fail-on` exit codes for automated pipelines
- **Safe by default**: passwords, auth tokens and cookies are masked in every explanation and overwritten in the raw bytes, so they never reach a report

## Download

**Windows:** get **[PacketLens.exe](https://github.com/Ikmal1270/packetlens/releases/latest)** from the latest release. It is portable: no installer and no Python, so it also runs from a USB stick.

1. Double-click `PacketLens.exe` and choose a `.pcap` or `.pcapng` file, **or** drag a capture onto `PacketLens.exe`.
2. PacketLens prints a summary, saves `<capture>-packetlens-report.html` next to the capture, and opens it in your browser.

It is a full command-line tool too, for example `PacketLens.exe analyze capture.pcap --html report.html` or `PacketLens.exe packets capture.pcap --proto DNS`. Every option under [Usage](#usage) works the same way.

> Windows SmartScreen may warn about a new, unsigned program. Choose **More info → Run anyway**, or first compare the file with `PacketLens.exe.sha256` from the release.

## Quick start

From source, on any operating system with Python 3.10 or newer:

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

## Packet translator

The report's packet explorer lists every packet with a sentence anyone can read. Filter by host, protocol or text, or jump straight to the packets behind a finding. Pick a packet to see what it carries, layer by layer, down to its raw bytes:

<img src="docs/assets/explorer.png" alt="Packet explorer: a list of packets explained in plain English, and the details of an FTP password packet with the password masked in the raw bytes" width="100%">

Packets that belong to a finding are highlighted in the finding's colour. Switch between **Plain English** and **Technical** to see Wireshark-style info lines instead. Keyboard arrows move through the list.

Everything PacketLens learns along the way is collected under **Extracted information**:

<img src="docs/assets/extracted.png" alt="Extracted information: hosts with names, MAC addresses, likely operating system, open ports and traffic" width="100%">

The same translation works in the terminal:

```bash
packetlens packets capture.pcap                       # the first 50 packets, explained
packetlens packets capture.pcap --proto DNS -n 20     # only DNS
packetlens packets capture.pcap --host 192.168.1.20   # one host's traffic
packetlens packets capture.pcap --flagged             # only packets behind a finding
packetlens packets capture.pcap --packet 433          # one packet in full: layers and raw bytes
packetlens packets capture.pcap --json packets.json   # decoded packets as JSON
```

<img src="docs/assets/terminal-packets.svg" alt="packetlens packets output: each packet with a plain-English explanation" width="100%">

[docs/translator.md](docs/translator.md) lists every protocol PacketLens decodes and what it extracts from each.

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
| **Findings** | Filter by severity, search by host or technique, expand for evidence, recommended actions and the packets behind it |
| **Packets** | Every packet explained in plain English, with decoded layers and raw bytes |
| **Extracted information** | Hosts, domains, web requests, encrypted sites and user agents |
| **Traffic** | Hosts behind the findings, protocol mix, top talkers, ports and conversations |

<img src="docs/assets/attack-chain.png" alt="Attack chain view grouping findings by MITRE ATT&CK tactic" width="100%">

<img src="docs/assets/findings.png" alt="An expanded ARP spoofing finding with evidence, recommendation, ATT&CK link and a button to show its packets" width="100%">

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
  --max-packets N        packets to decode for the HTML packet explorer (default 50000)
  -v, --verbose          show evidence for every finding
  -q, --quiet            print nothing to the terminal

packetlens packets CAPTURE [options]

  --host ADDR            only packets to or from this IP or MAC address
  --port N               only packets to or from this port
  --proto NAME           only this protocol, e.g. DNS, HTTP, TLS, ARP
  --grep TEXT            only packets whose description contains this text
  --flagged              only packets that belong to a finding
  -n, --limit N          show at most N packets (default 50)
  -p, --packet NO        show one packet in full: layers and raw bytes
  --technical            show the Wireshark-style info line instead
  --json PATH            write the decoded packets as JSON ('-' for standard output)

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

print(report.artifacts["tls_servers"][:5])  # extracted information

report = analyze("capture.pcap", max_packets=50_000)  # also decode packets for the explorer
for packet in report.iter_packets():
    print(packet.no, packet.protocol, packet.explain)

write_html(report, "report.html")
```

## How it works

```mermaid
flowchart LR
    A[(pcap / pcapng)] --> B[Reader<br/>dpkt, streaming]
    B --> C{Each packet}
    C --> D[Traffic statistics<br/>and extracted information]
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
    A --> P[Second pass:<br/>packet translator]
    K -. packets behind each finding .-> P
    P --> N
```

- **One pass, constant memory.** The reader decodes each packet into a small record and hands it to the statistics collector and every detector, then drops it. Nothing is buffered, so capture size is limited by disk, not RAM.
- **Sliding windows.** Rate-based rules count events over a sliding time window in O(1) per packet, so a scan is caught whether it takes two seconds or two minutes, and slow background activity is not.
- **Findings, not alerts per packet.** A detector keeps state per attacker and target and reports each incident once, with totals, peaks and timing, so a 6,000-packet flood is one finding.
- **A second pass for the translator.** Once the findings are known, PacketLens re-reads the capture and keeps the first 50,000 packets plus up to 1,000 behind each finding. It decodes each one only while writing the report, compressing as it goes, so memory stays flat and the explorer adds little to the report's size.
- **dpkt for parsing.** It is several times faster than scapy for read-only work. Scapy is used only in the tests, to build the attack captures.

### Performance

Measured on one CPU core of a cloud VM with Python 3.13:

| Capture | Packets | Time | Peak memory |
|---|---|---|---|
| `samples/demo.pcap` (2.8 MB), findings only | 18,861 | 0.7 s | 50 MB |
| `samples/demo.pcap` with the HTML report and every packet decoded | 18,861 | 1.7 s | 60 MB |
| Demo repeated 53 times (150 MB), findings only | 999,633 | 26 s | 104 MB |
| Demo repeated 53 times, HTML report with 50,000 packets decoded | 999,633 | 32 s | 180 MB |

The demo report embeds all 18,861 decoded packets and is 2.7 MB.

## Development

```bash
pip install -e ".[dev]"
pytest                       # 85 tests, 89% coverage
ruff check . && ruff format --check .
python scripts/generate_samples.py   # rebuild samples/ and the demo report

pip install -e ".[exe]"
python scripts/build_exe.py          # build the portable dist/PacketLens.exe (run on Windows)
```

Every push builds and smoke-tests `PacketLens.exe` on Windows in CI. Pushing a tag such as `v1.0.0` publishes a GitHub release with the exe, its SHA-256 checksum and the Python wheel.

The tests build every attack with scapy, from deterministic seeds, and check both sides: each detector catches its attack with the right evidence, and fifteen minutes of ordinary office traffic raises nothing. They also check the translator's sentences for every protocol, that captured passwords never reach a report or its raw bytes, and that hostile content in a capture cannot inject HTML.

```text
src/packetlens/
├── reader.py          pcap/pcapng reading (dpkt)
├── engine.py          the analysis pass and the packet selection pass -> Report
├── dissect.py         the packet translator: layers and plain-English explanations
├── artifacts.py       extracted information: hosts, domains, web requests, TLS servers
├── stats.py           traffic statistics and timeline
├── config.py          thresholds, TOML loading and validation
├── mitre.py           ATT&CK techniques
├── detectors/         portscan, flood, bruteforce, arp, dns, cleartext
├── report/            terminal (Rich), JSON, HTML and SVG charts
├── app.py             double-click and drag-and-drop mode for the exe
├── packets_cli.py     the packets command
└── cli.py
tests/                 pytest suite and the capture generator (pcapgen.py)
samples/               demo and single-attack captures, demo report
scripts/               sample generator, exe build, icon
```

## Limitations

PacketLens is a triage tool for captures, not a replacement for an IDS such as Suricata or Zeek.

- **Encrypted traffic** is analysed by its metadata only. Brute force over SSH or RDP is detected from connection patterns, but logins inside TLS cannot be read.
- **No TCP stream reassembly.** Credentials and HTTP requests are read from single packets, which covers typical logins but not data split across segments.
- **The packet explorer is capped** at the first 50,000 packets plus up to 1,000 behind each finding (`--max-packets`), and shows the first 256 bytes of each packet. Findings, statistics and extracted information always cover the whole capture.
- **Thresholds are heuristics.** Vulnerability scanners, load balancers, and hosts with several network cards can trigger findings; tune or disable rules for your network.

## Roadmap

- [ ] Follow TCP stream: reassemble a conversation and show its full contents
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
