"""Traffic statistics gathered while packets stream through the engine."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .models import Packet

# Well-known services, for naming ports and labelling the protocol mix.
SERVICES = {
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP",
    636: "LDAPS",
    853: "DoT",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    5060: "SIP",
    5353: "mDNS",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-alt",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    8888: "HTTP-alt",
    27017: "MongoDB",
}


def service_name(port: int) -> str:
    return SERVICES.get(port, str(port))


def app_protocol(pkt: Packet) -> str:
    if pkt.proto in ("TCP", "UDP"):
        for port in (min(pkt.sport, pkt.dport), max(pkt.sport, pkt.dport)):
            if port in SERVICES:
                name = SERVICES[port]
                return name.removesuffix("-alt").removesuffix("-data")
        return f"Other {pkt.proto}"
    return pkt.proto


@dataclass
class TrafficStats:
    packets: int = 0
    bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    protocols: Counter[str] = field(default_factory=Counter)
    talkers: Counter[str] = field(default_factory=Counter)  # bytes sent per source
    destinations: Counter[str] = field(default_factory=Counter)  # bytes received per destination
    conversations: Counter[tuple[str, str]] = field(default_factory=Counter)
    conversation_packets: Counter[tuple[str, str]] = field(default_factory=Counter)
    dst_ports: Counter[int] = field(default_factory=Counter)
    per_second: Counter[int] = field(default_factory=Counter)
    per_second_bytes: Counter[int] = field(default_factory=Counter)
    hosts: set[str] = field(default_factory=set)

    def observe(self, pkt: Packet) -> None:
        self.packets += 1
        self.bytes += pkt.length
        if self.first_ts is None or pkt.ts < self.first_ts:
            self.first_ts = pkt.ts
        if self.last_ts is None or pkt.ts > self.last_ts:
            self.last_ts = pkt.ts
        second = int(pkt.ts)
        self.per_second[second] += 1
        self.per_second_bytes[second] += pkt.length
        self.protocols[app_protocol(pkt)] += 1
        if pkt.src:
            self.hosts.add(pkt.src)
            self.talkers[pkt.src] += pkt.length
        if pkt.dst:
            self.hosts.add(pkt.dst)
            self.destinations[pkt.dst] += pkt.length
        if pkt.src and pkt.dst:
            pair = (pkt.src, pkt.dst) if pkt.src <= pkt.dst else (pkt.dst, pkt.src)
            self.conversations[pair] += pkt.length
            self.conversation_packets[pair] += 1
        if pkt.proto in ("TCP", "UDP") and pkt.dport:
            # Count the server side of the flow: the lower, well-known port.
            port = pkt.dport if (pkt.dport in SERVICES or pkt.dport < pkt.sport) else pkt.sport
            self.dst_ports[port] += 1

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return self.last_ts - self.first_ts

    def timeline(self, max_buckets: int = 120) -> dict[str, Any]:
        """Packet and byte counts rebinned into at most ``max_buckets`` buckets."""
        if not self.per_second:
            return {"bucket_seconds": 1, "start": 0, "packets": [], "bytes": []}
        start, end = min(self.per_second), max(self.per_second)
        span = end - start + 1
        size = max(1, math.ceil(span / max_buckets))
        n = math.ceil(span / size)
        packets, volume = [0] * n, [0] * n
        for second, count in self.per_second.items():
            packets[(second - start) // size] += count
        for second, count in self.per_second_bytes.items():
            volume[(second - start) // size] += count
        return {"bucket_seconds": size, "start": start, "packets": packets, "bytes": volume}

    def to_dict(self, top: int = 10) -> dict[str, Any]:
        duration = self.duration
        return {
            "packets": self.packets,
            "bytes": self.bytes,
            "hosts": len(self.hosts),
            "first_seen": self.first_ts,
            "last_seen": self.last_ts,
            "duration": round(duration, 3),
            "packets_per_second": round(self.packets / duration, 2) if duration else float(self.packets),
            "protocols": dict(self.protocols.most_common()),
            "top_talkers": [{"host": h, "bytes": b} for h, b in self.talkers.most_common(top)],
            "top_destinations": [{"host": h, "bytes": b} for h, b in self.destinations.most_common(top)],
            "top_conversations": [
                {"a": a, "b": b, "bytes": n, "packets": self.conversation_packets[(a, b)]}
                for (a, b), n in self.conversations.most_common(top)
            ],
            "top_ports": [
                {"port": p, "service": service_name(p), "packets": n} for p, n in self.dst_ports.most_common(top)
            ],
            "timeline": self.timeline(),
        }
