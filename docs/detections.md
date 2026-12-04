# Detection rules

Each rule below lists what it looks for, the thresholds it uses (with their setting names for `--config`), the evidence it reports, and the usual sources of false positives.

All rate-based rules use a **sliding window**: counts are taken over the last `window` seconds at every packet, so an attack is caught no matter where it starts relative to the capture.

Severities run `low`, `medium`, `high`, `critical`. Run `packetlens config` to print every default.

- [PL-SCAN-PORT: Port scan](#pl-scan-port-port-scan)
- [PL-SCAN-SWEEP: Service sweep](#pl-scan-sweep-service-sweep)
- [PL-SCAN-PING: Ping sweep](#pl-scan-ping-ping-sweep)
- [PL-DOS-SYN, PL-DOS-UDP, PL-DOS-ICMP: Floods](#pl-dos-syn-pl-dos-udp-pl-dos-icmp-floods)
- [PL-BRUTE-SVC: Login brute force](#pl-brute-svc-login-brute-force)
- [PL-BRUTE-HTTP: Web login brute force](#pl-brute-http-web-login-brute-force)
- [PL-ARP-SPOOF: ARP spoofing](#pl-arp-spoof-arp-spoofing)
- [PL-DNS-TUNNEL: DNS tunneling](#pl-dns-tunnel-dns-tunneling)
- [PL-CRED-CLEAR: Cleartext credentials](#pl-cred-clear-cleartext-credentials)

---

## PL-SCAN-PORT: Port scan

**ATT&CK:** T1046 Network Service Discovery (Discovery)

A probe is a TCP packet with SYN set and ACK clear, a FIN-only, NULL (no flags) or Xmas (FIN+PSH+URG) packet, or a UDP datagram that is not a server reply. PacketLens counts the distinct destination ports each source probes on each target. When that count reaches `portscan.ports` within `portscan.window` seconds, the pair is reported. All probes between the pair are then included in the totals, before and after the threshold.

SYN-ACK replies from the target to the scanner reveal which ports are open; they are listed in the evidence.

| Setting | Default | Meaning |
|---|---|---|
| `portscan.window` | `60.0` | Seconds the distinct-port count is taken over |
| `portscan.ports` | `25` | Distinct ports that make a scan |

**Severity:** low below 100 ports, medium from 100, high from 1,000. FIN, NULL and Xmas scans are raised one level, because they are built to slip past simple firewalls.

**Evidence:** scan type, ports probed, port ranges, open ports found, probe count, peak ports in one window, probe rate.

**False positives:** vulnerability scanners and asset discovery tools (Nessus, Qualys, Lansweeper). Raise `ports` or filter their addresses before analysis.

## PL-SCAN-SWEEP: Service sweep

**ATT&CK:** T1046 Network Service Discovery (Discovery)

Counts the distinct hosts each source probes on the same port and protocol. Reported when `portscan.hosts` hosts are probed within the window. Ports that ordinary clients reach on many hosts (DNS, HTTP, HTTPS, NTP, mDNS, SSDP, STUN) are ignored so web browsing does not look like a sweep.

| Setting | Default |
|---|---|
| `portscan.hosts` | `15` |

**Severity:** medium, high from 250 hosts. **Evidence:** port and service, hosts probed, sample targets, whether the same source also port-scanned.

## PL-SCAN-PING: Ping sweep

**ATT&CK:** T1018 Remote System Discovery (Discovery)

ICMP echo requests (and ICMPv6 echo requests) from one source to `portscan.ping_hosts` distinct hosts within the window.

**Severity:** low, medium from 100 hosts. **False positives:** monitoring systems such as Nagios or PRTG that ping a subnet.

## PL-DOS-SYN, PL-DOS-UDP, PL-DOS-ICMP: Floods

**ATT&CK:** T1499.001 Endpoint Denial of Service: OS Exhaustion Flood (SYN); T1498.001 Network Denial of Service: Direct Network Flood (UDP, ICMP). Tactic: Impact.

Packets of each kind are counted per target per second. A flood is a run of seconds at or above the rate threshold, at least `flood.min_seconds` long, allowing one-second dips. Each run is one finding.

| Setting | Default |
|---|---|
| `flood.syn_pps` | `200` |
| `flood.udp_pps` | `1000` |
| `flood.icmp_pps` | `200` |
| `flood.min_seconds` | `2` |

**Severity:** medium, high at 3x the threshold, critical at 10x.

**Evidence:** peak and average packets per second, duration, distinct sources, whether sources look spoofed (more than 100 with no dominant one), top sources, target port, and for SYN floods the number of SYN-ACK replies and the handshake completion rate.

**False positives:** busy servers behind a load balancer, or captures taken on a backbone link. Raise the per-second thresholds.

## PL-BRUTE-SVC: Login brute force

**ATT&CK:** T1110.001 Brute Force: Password Guessing (Credential Access)

Each new TCP connection (SYN without ACK) from a source to a login service is one attempt. Reported when a source makes `bruteforce.attempts` attempts on one target and service within `bruteforce.window` seconds. This works for encrypted protocols such as SSH and RDP because it only needs connection metadata.

| Setting | Default |
|---|---|
| `bruteforce.window` | `60.0` |
| `bruteforce.attempts` | `15` |
| `bruteforce.services` | `[21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 5432, 5900]` |

**Severity:** low, medium from 40 attempts, high from 100. **Evidence:** service, connection attempts, attempts per minute, peak in one window.

**False positives:** automation that opens a new SSH connection per command (Ansible without ControlPersist), or database clients without connection pooling.

## PL-BRUTE-HTTP: Web login brute force

**ATT&CK:** T1110.001 Brute Force: Password Guessing (Credential Access)

POST requests over plain HTTP (ports 80, 8000, 8008, 8080, 8888) to a path containing a login word (`bruteforce.http_paths`). Reported at `bruteforce.http_attempts` posts within the window. The form body is parsed for a username field, and the server's response codes are counted.

**Evidence:** login URL, POST count, distinct usernames and the most-tried ones, response code counts. Many usernames with few tries each is reported as password spraying.

**Limitation:** HTTPS logins are encrypted and cannot be read; use web server logs for those.

## PL-ARP-SPOOF: ARP spoofing

**ATT&CK:** T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning (Credential Access)

PacketLens records which MAC address claims each IPv4 address in ARP requests and replies. When a second MAC claims an address, that is reported. ARP replies that were not preceded by a request for the address within five seconds are counted as unsolicited.

**Severity:** high; critical when the same MAC also claims other addresses, which means it sits between hosts (typically the gateway and a victim).

**Evidence:** IP address, original MAC, spoofing MAC, spoofed ARP packets, unsolicited replies, other IPs the MAC claims.

**False positives:** VRRP or HSRP failover, a replaced network card, or a VM moved between hosts. These change the MAC once, rather than flooding unsolicited replies.

## PL-DNS-TUNNEL: DNS tunneling

**ATT&CK:** T1071.004 Application Layer Protocol: DNS (Command and Control)

For each source and registered domain (handling two-level suffixes such as `.co.uk` and `.edu.my`), PacketLens collects the unique subdomains queried, their average length and their average Shannon entropy. Data encoded with base32 or hex produces many long, near-random labels.

| Setting | Default | Meaning |
|---|---|---|
| `dns.unique_subdomains` | `40` | Distinct subdomains of one domain from one host |
| `dns.min_length` | `25` | Average subdomain length, in characters |
| `dns.min_entropy` | `3.3` | Average entropy, in bits per character |

All three must be met. **Severity:** high; critical when more than 100 KB is encoded in query names.

**Evidence:** domain, queries, unique subdomains, average length and entropy, bytes encoded in names, query types, resolvers, an example query.

**False positives:** some anti-virus and CDN services use long hashed subdomains (for example reputation lookups). Raise `min_entropy` or add exceptions by filtering the capture.

## PL-CRED-CLEAR: Cleartext credentials

**ATT&CK:** T1040 Network Sniffing (Credential Access)

Credentials sent without encryption, which anyone on the path can read:

| Protocol | What is parsed |
|---|---|
| FTP, POP3 | `USER` and `PASS` commands; FTP reply `230` marks a successful login |
| IMAP | `LOGIN user password` |
| SMTP | `AUTH PLAIN` |
| HTTP Basic | the `Authorization: Basic` header |
| HTTP forms | POST bodies with a password field |

One finding per client, server and protocol. **Severity:** medium, high when the server accepted the login.

**Passwords are never stored or reported.** The evidence shows the username and a masked password, such as `S••••••••••` (11 chars), so the report proves exposure without repeating the secret. Set `cleartext.enabled = false` to turn the rule off.
