# The packet translator

PacketLens decodes every packet layer by layer and writes one sentence that says what it does, so people who do not read packet headers can still follow a capture. This page lists what it understands.

## Layers

| Layer | Decoded | Example explanation |
|---|---|---|
| Ethernet II | source and destination MAC, broadcast, EtherType | |
| Linux cooked capture, raw IP, loopback | link type | |
| ARP | request, reply, gratuitous announcement | "192.168.10.23 asks the whole network: which device has 192.168.10.1?" |
| IPv4 | addresses, TTL with a likely operating system, protocol, length, ID, flags, fragments | |
| IPv6 | addresses, hop limit, next header, payload length | |
| ICMP / ICMPv6 | echo, unreachable (with the reason), time exceeded, neighbour discovery | "192.168.10.10 tells 192.168.10.66 that the port is closed." |
| TCP | ports with service names, sequence and acknowledgment, flags, window, options (MSS, window scale, SACK, timestamps) | "192.168.10.10 accepts the connection from 192.168.10.23 on port 80 (HTTP): the port is open." |
| UDP | ports, length | |

TCP explanations also call out scan probes that never occur in normal traffic: NULL, FIN and Xmas packets, and SYN+FIN.

## Applications

| Protocol | Decoded | Example explanation |
|---|---|---|
| DNS and mDNS | queries and their record types, answers (A, AAAA, CNAME, PTR, NS, MX, TXT), NXDOMAIN | "The DNS server answers: cdn.jsdelivr.net is 151.101.1.140." |
| HTTP | request line, Host, User-Agent, Referer, content type, form fields, response status, redirects | "192.168.10.66 submits a form to http://intranet.local/wp-login.php including a password, in cleartext." |
| TLS | record type, version, Client Hello server name (SNI) and ALPN, Server Hello negotiated version, encrypted application data | "192.168.10.23 starts an encrypted session with cdn.jsdelivr.net." |
| SSH | software banner, encrypted traffic | "192.168.10.5 announces its SSH software: SSH-2.0-OpenSSH_9.6." |
| FTP, POP3 | commands and server replies | "192.168.10.23 logs in to FTP as user alice, without encryption." |
| IMAP | commands, LOGIN | |
| SMTP | commands, AUTH | |
| DHCP | discover, offer, request, ACK, release; host name, offered and requested address | "OFFICE-LAPTOP-23 looks for a DHCP server to get an IP address." |
| NTP | client requests and server replies | "192.168.10.5 asks 162.159.200.1 for the current time." |

## Extracted information

Gathered from every packet in the capture, not only the decoded ones:

| Table | Contents |
|---|---|
| Hosts | IP address; names from DNS answers, DHCP, HTTP Host headers and TLS server names; MAC addresses for hosts on the local network; likely operating system from the TTL; open ports seen in SYN-ACK replies; packets and bytes sent and received |
| Domains | every name looked up, the record types asked for, the addresses it resolved to, who asked, and whether it did not exist |
| Web requests | client, method, full URL, response status and user agent of each plain-HTTP request |
| Encrypted sites | TLS server names with their server addresses, clients, session count and application protocols |
| User agents | every browser and tool identifying itself over HTTP, with request counts |

The operating system guess uses the starting TTL that systems pick: 64 for Linux, macOS, Android and iOS, 128 for Windows, 255 for network devices. It is a hint, not proof.

## Secrets

Passwords (FTP and POP3 `PASS`, IMAP `LOGIN`, SMTP `AUTH`, form fields named like password), `Authorization` header values and cookie values are masked in every explanation and field, and overwritten with `*` in the raw bytes before anything is written. A report shows that a password was sent, and who sent it, without repeating the password.
