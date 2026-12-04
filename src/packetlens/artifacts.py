"""Information extracted from the whole capture: hosts, domains, web requests, TLS servers.

Like the statistics, this sees every packet once and keeps only summaries.
"""

from __future__ import annotations

import functools
import ipaddress
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import dpkt

from .dissect import DNS_TYPES, _hello_extensions, os_guess
from .models import ACK, SYN, Packet
from .reader import _ip, _mac
from .stats import service_name

HTTP_PORTS = frozenset({80, 8000, 8008, 8080, 8888})
TLS_PORTS = frozenset({443, 853, 993, 995, 8443})
LIMIT = 2000  # rows kept per table
HOST_LIMIT = 20_000  # hosts tracked in detail; floods with spoofed sources create far more


@dataclass(slots=True)
class Host:
    ip: str
    macs: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    ttls: Counter[int] = field(default_factory=Counter)
    sent_packets: int = 0
    sent_bytes: int = 0
    received_packets: int = 0
    received_bytes: int = 0
    open_ports: set[int] = field(default_factory=set)
    first: float = 0.0
    last: float = 0.0


@dataclass(slots=True)
class Domain:
    name: str
    queries: int = 0
    types: Counter[str] = field(default_factory=Counter)
    answers: set[str] = field(default_factory=set)
    clients: set[str] = field(default_factory=set)
    nxdomain: bool = False
    first: float = 0.0


@dataclass(slots=True)
class TlsServer:
    name: str
    servers: set[str] = field(default_factory=set)
    clients: set[str] = field(default_factory=set)
    sessions: int = 0
    alpn: set[str] = field(default_factory=set)
    first: float = 0.0


@functools.lru_cache(maxsize=65536)
def is_local(ip: str) -> bool:
    """Private and link-local addresses sit on the capture's own network, so their MACs are their own."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


class Artifacts:
    def __init__(self) -> None:
        self.hosts: dict[str, Host] = {}
        self.domains: dict[str, Domain] = {}
        self.requests: list[dict[str, Any]] = []
        self.pending: dict[tuple[str, str, int, int], dict[str, Any]] = {}
        self.tls: dict[str, TlsServer] = {}
        self.user_agents: Counter[str] = Counter()
        self.overflow = Host("")  # absorbs updates for hosts past HOST_LIMIT
        self.all_hosts: set[str] = set()

    def _host(self, ip: str, ts: float) -> Host:
        host = self.hosts.get(ip)
        if host is None:
            if len(self.hosts) >= HOST_LIMIT:
                return self.overflow
            host = self.hosts[ip] = Host(ip, first=ts, last=ts)
        host.last = ts
        return host

    def observe(self, pkt: Packet) -> None:
        if pkt.proto == "ARP":
            if pkt.arp_sender_ip and pkt.arp_sender_ip != "0.0.0.0":
                self._host(pkt.arp_sender_ip, pkt.ts).macs.add(pkt.arp_sender_mac)
            return
        if not pkt.src or not pkt.dst:
            return
        if len(self.all_hosts) < 1_000_000:
            self.all_hosts.add(pkt.src)
            self.all_hosts.add(pkt.dst)
        sender = self._host(pkt.src, pkt.ts)
        sender.sent_packets += 1
        sender.sent_bytes += pkt.length
        if pkt.src_mac and len(sender.macs) < 4 and is_local(pkt.src):
            sender.macs.add(pkt.src_mac)
        if pkt.ttl:
            sender.ttls[pkt.ttl] += 1
        receiver = self._host(pkt.dst, pkt.ts)
        receiver.received_packets += 1
        receiver.received_bytes += pkt.length

        if pkt.proto == "TCP" and pkt.tcp_flags & SYN and pkt.tcp_flags & ACK:
            sender.open_ports.add(pkt.sport)
        if not pkt.payload:
            return
        if pkt.proto == "UDP" and 53 in (pkt.sport, pkt.dport):
            self._dns(pkt)
        elif pkt.proto == "UDP" and 68 in (pkt.sport, pkt.dport):
            self._dhcp(pkt)
        elif (
            pkt.proto == "TCP"
            and pkt.dport in HTTP_PORTS
            and pkt.payload[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")
        ):
            self._http_request(pkt)
        elif pkt.proto == "TCP" and pkt.sport in HTTP_PORTS and pkt.payload.startswith(b"HTTP/"):
            self._http_response(pkt)
        elif pkt.proto == "TCP" and pkt.payload[:1] == b"\x16" and pkt.payload[5:6] == b"\x01":
            self._client_hello(pkt)

    def _dns(self, pkt: Packet) -> None:
        try:
            msg = dpkt.dns.DNS(pkt.payload)
        except (dpkt.dpkt.UnpackError, IndexError, ValueError, struct.error):
            return
        for q in msg.qd:
            name = q.name.lower()
            d = self.domains.get(name)
            if d is None:
                if len(self.domains) >= LIMIT:
                    return
                d = self.domains[name] = Domain(name, first=pkt.ts)
            if msg.qr == dpkt.dns.DNS_Q:
                d.queries += 1
                d.types[DNS_TYPES.get(q.type, str(q.type))] += 1
                d.clients.add(pkt.src)
            else:
                d.nxdomain = d.nxdomain or msg.rcode == 3
                for rr in msg.an:
                    if (rr.type, len(rr.rdata)) in ((dpkt.dns.DNS_A, 4), (dpkt.dns.DNS_AAAA, 16)):
                        ip = _ip(rr.rdata)
                        if len(d.answers) < 20:
                            d.answers.add(ip)
                        self._host(ip, pkt.ts).names.add(name)
                    elif rr.type == dpkt.dns.DNS_CNAME and len(d.answers) < 20:
                        d.answers.add(getattr(rr, "cname", ""))

    def _dhcp(self, pkt: Packet) -> None:
        try:
            msg = dpkt.dhcp.DHCP(pkt.payload)
        except (dpkt.dpkt.UnpackError, IndexError, ValueError, struct.error):
            return
        opts = dict(msg.opts)
        name = opts.get(12, b"").decode("latin-1")
        requested = _ip(opts[50]) if len(opts.get(50, b"")) == 4 else ""
        ip = _ip(struct.pack("!I", msg.yiaddr)) if msg.yiaddr else requested
        if name and ip:
            host = self._host(ip, pkt.ts)
            host.names.add(name)
            host.macs.add(_mac(msg.chaddr[:6]))

    def _http_request(self, pkt: Packet) -> None:
        head = pkt.payload.partition(b"\r\n\r\n")[0].split(b"\r\n")
        parts = head[0].decode("latin-1", "replace").split(" ")
        if len(parts) < 3:
            return
        headers = {}
        for line in head[1:]:
            key, sep, value = line.decode("latin-1", "replace").partition(":")
            if sep:
                headers[key.strip().lower()] = value.strip()
        ua = headers.get("user-agent", "")
        if ua:
            self.user_agents[ua] += 1
        host = headers.get("host", pkt.dst)
        if host:
            self._host(pkt.dst, pkt.ts).names.add(host.split(":")[0])
        if len(self.requests) >= LIMIT:
            return
        row = {
            "time": pkt.ts,
            "no": pkt.no,
            "client": pkt.src,
            "server": pkt.dst,
            "method": parts[0],
            "url": f"http://{host}{parts[1]}",
            "user_agent": ua,
            "status": "",
        }
        self.requests.append(row)
        self.pending[(pkt.src, pkt.dst, pkt.sport, pkt.dport)] = row

    def _http_response(self, pkt: Packet) -> None:
        row = self.pending.pop((pkt.dst, pkt.src, pkt.dport, pkt.sport), None)
        if row is not None:
            row["status"] = pkt.payload.split(b"\r\n")[0].decode("latin-1", "replace")[9:].strip()

    def _client_hello(self, pkt: Packet) -> None:
        sni, alpn, _ = _hello_extensions(pkt.payload[5:], client=True)
        name = sni or f"(no name) {pkt.dst}"
        t = self.tls.get(name)
        if t is None:
            if len(self.tls) >= LIMIT:
                return
            t = self.tls[name] = TlsServer(name, first=pkt.ts)
        t.sessions += 1
        t.servers.add(pkt.dst)
        t.clients.add(pkt.src)
        t.alpn.update(alpn)
        if sni:
            self._host(pkt.dst, pkt.ts).names.add(sni)

    def to_dict(self, top_hosts: int = 300) -> dict[str, Any]:
        hosts = sorted(self.hosts.values(), key=lambda h: -(h.sent_bytes + h.received_bytes))
        local = [h for h in hosts if h.sent_packets]
        rows = []
        for h in (local + [h for h in hosts if not h.sent_packets])[:top_hosts]:
            ttl = h.ttls.most_common(1)[0][0] if h.ttls else 0
            rows.append(
                {
                    "ip": h.ip,
                    "macs": sorted(h.macs),
                    "names": sorted(h.names)[:6],
                    "os_guess": os_guess(ttl),
                    "ttl": ttl,
                    "sent_packets": h.sent_packets,
                    "sent_bytes": h.sent_bytes,
                    "received_packets": h.received_packets,
                    "received_bytes": h.received_bytes,
                    "open_ports": [
                        f"{p} ({service_name(p)})" if service_name(p) != str(p) else str(p)
                        for p in sorted(h.open_ports)[:20]
                    ],
                    "first_seen": h.first,
                    "last_seen": h.last,
                }
            )
        domains = sorted(self.domains.values(), key=lambda d: (-d.queries, d.name))
        return {
            "hosts": rows,
            "host_count": max(len(self.hosts), len(self.all_hosts)),
            "domains": [
                {
                    "name": d.name,
                    "queries": d.queries,
                    "types": dict(d.types),
                    "answers": sorted(d.answers),
                    "clients": sorted(d.clients),
                    "nxdomain": d.nxdomain,
                    "first_seen": d.first,
                }
                for d in domains
            ],
            "http_requests": self.requests,
            "tls_servers": [
                {
                    "name": t.name,
                    "sessions": t.sessions,
                    "servers": sorted(t.servers),
                    "clients": sorted(t.clients),
                    "alpn": sorted(t.alpn),
                    "first_seen": t.first,
                }
                for t in sorted(self.tls.values(), key=lambda t: -t.sessions)
            ],
            "user_agents": [{"user_agent": ua, "requests": n} for ua, n in self.user_agents.most_common(50)],
        }
