# Changelog

All notable changes to PacketLens are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-04

### Added

- Streaming reader for pcap, pcapng and gzipped captures with Ethernet, Linux cooked (SLL, SLL2), raw IP and loopback link types, over IPv4 and IPv6.
- Eleven detection rules, each mapped to MITRE ATT&CK:
  port scans (SYN, FIN, NULL, Xmas, UDP) with open-port discovery, service sweeps, ping sweeps,
  SYN, UDP and ICMP floods, login brute force, web login brute force and password spraying,
  ARP spoofing and man-in-the-middle, DNS tunneling, and cleartext credentials in FTP, POP3, IMAP, SMTP and HTTP.
- Configurable thresholds from a TOML file, with validation.
- Reports: Rich terminal output, JSON, and a self-contained interactive HTML report with a timeline, attack chain, findings with evidence, and traffic statistics.
- `--fail-on` and `--min-severity` for pipelines; `packetlens rules` and `packetlens config` commands.
- Portable Windows app, `PacketLens.exe`: double-click to choose a capture or drag one onto it, and the report opens in the browser. Built and smoke-tested in CI and published with each release.
- Light grey interface with pastel colours, plus a dark theme.
- Synthetic capture generator, sample captures, 60 tests, CI on Linux, Windows and macOS, and a Dockerfile.
