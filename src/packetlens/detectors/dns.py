"""Command and control and exfiltration hidden in DNS queries."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

import dpkt

from .. import mitre
from ..models import Alert, Packet, Severity
from .base import Detector, Rule, entropy, keep

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "my", "gob", "or", "ne"}
SUBDOMAIN_CAP = 20_000


def split_domain(name: str) -> tuple[str, str]:
    """Split a query name into (subdomain, registered domain), e.g. ('a.b', 'example.co.uk')."""
    labels = name.rstrip(".").lower().split(".")
    keep = 3 if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[:-keep]), ".".join(labels[-keep:])


@dataclass
class _Domain:
    first: float
    last: float
    queries: int = 0
    subdomains: set[str] = field(default_factory=set)
    length_total: int = 0
    entropy_total: float = 0.0
    qtypes: Counter[str] = field(default_factory=Counter)
    resolvers: set[str] = field(default_factory=set)
    example: str = ""
    packets: list[int] = field(default_factory=list)


class DnsTunnelDetector(Detector):
    name = "dns"
    rules = (
        Rule(
            "PL-DNS-TUNNEL",
            "DNS tunneling",
            mitre.DNS_C2,
            "One host sends many long, random-looking subdomains of a single domain.",
        ),
    )

    def __init__(self, config):
        super().__init__(config)
        self.cfg = config["dns"]
        self.domains: dict[tuple[str, str], _Domain] = {}

    def observe(self, pkt: Packet) -> None:
        if pkt.proto != "UDP" or pkt.dport != 53 or not pkt.payload:
            return
        try:
            msg = dpkt.dns.DNS(pkt.payload)
        except (dpkt.dpkt.UnpackError, IndexError, ValueError):
            return
        if msg.qr != dpkt.dns.DNS_Q:
            return
        for question in msg.qd:
            sub, domain = split_domain(question.name)
            if not sub:
                continue
            key = (pkt.src, domain)
            d = self.domains.get(key)
            if d is None:
                d = self.domains[key] = _Domain(pkt.ts, pkt.ts, example=question.name)
            d.last = pkt.ts
            d.queries += 1
            keep(d.packets, pkt.no)
            d.qtypes[QTYPES.get(question.type, str(question.type))] += 1
            d.resolvers.add(pkt.dst)
            if sub not in d.subdomains and len(d.subdomains) < SUBDOMAIN_CAP:
                d.subdomains.add(sub)
                label = sub.replace(".", "")
                d.length_total += len(label)
                d.entropy_total += entropy(label)
                if len(question.name) > len(d.example):
                    d.example = question.name

    def finish(self) -> list[Alert]:
        alerts = []
        for (src, domain), d in self.domains.items():
            unique = len(d.subdomains)
            if unique < self.cfg["unique_subdomains"]:
                continue
            avg_len = d.length_total / unique
            avg_entropy = d.entropy_total / unique
            if avg_len < self.cfg["min_length"] or avg_entropy < self.cfg["min_entropy"]:
                continue
            encoded = d.length_total
            severity = Severity.CRITICAL if encoded >= 100_000 else Severity.HIGH
            alerts.append(
                Alert(
                    rule="PL-DNS-TUNNEL",
                    title=f"DNS tunneling to {domain}",
                    severity=severity,
                    technique=mitre.DNS_C2,
                    src=src,
                    dst=domain,
                    first_seen=d.first,
                    last_seen=d.last,
                    count=d.queries,
                    description=(
                        f"{src} sent {d.queries:,} queries for {unique:,} unique subdomains of {domain}, averaging "
                        f"{avg_len:.0f} characters of near-random text. Encoding data into query names lets malware "
                        "talk to its server, or leak files, through DNS when other traffic is blocked "
                        "(iodine, dnscat2, DNSExfiltrator)."
                    ),
                    recommendation=(
                        f"Isolate {src} and investigate it for malware. Block {domain} at the resolver, and only "
                        "allow DNS to your own resolvers so clients cannot reach arbitrary name servers."
                    ),
                    evidence={
                        "domain": domain,
                        "queries": d.queries,
                        "unique_subdomains": unique,
                        "average_subdomain_length": round(avg_len, 1),
                        "average_entropy_bits": round(avg_entropy, 2),
                        "encoded_bytes_in_names": encoded,
                        "query_types": ", ".join(f"{t} x{n}" for t, n in d.qtypes.most_common()),
                        "resolvers": ", ".join(sorted(d.resolvers)[:3]),
                        "example_query": d.example[:120],
                    },
                    packets=d.packets,
                )
            )
        return alerts
