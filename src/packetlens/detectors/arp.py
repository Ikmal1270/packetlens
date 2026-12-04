"""Adversary-in-the-middle: ARP cache poisoning."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .. import mitre
from ..models import Alert, Packet, Severity
from .base import Detector, Rule, keep

ARP_REQUEST, ARP_REPLY = 1, 2
SOLICIT_WINDOW = 5.0


@dataclass
class _Claim:
    mac: str
    first: float
    last: float
    packets: int = 0
    numbers: list[int] = field(default_factory=list)


class ArpSpoofDetector(Detector):
    name = "arp"
    rules = (
        Rule(
            "PL-ARP-SPOOF",
            "ARP spoofing",
            mitre.ARP_CACHE_POISONING,
            "An IP address is claimed by a second MAC address, usually with unsolicited ARP replies.",
        ),
    )

    def __init__(self, config):
        super().__init__(config)
        self.gratuitous_limit = config["arp"]["gratuitous_replies"]
        self.claims: dict[str, dict[str, _Claim]] = defaultdict(dict)  # ip -> mac -> claim
        self.order: dict[str, list[str]] = defaultdict(list)  # ip -> macs in order first seen
        self.requests: dict[str, float] = {}  # ip asked for -> last request time
        self.unsolicited: Counter[str] = Counter()  # mac -> unsolicited replies

    def observe(self, pkt: Packet) -> None:
        if pkt.proto != "ARP" or not pkt.arp_sender_ip or pkt.arp_sender_ip == "0.0.0.0":
            return
        ip, mac = pkt.arp_sender_ip, pkt.arp_sender_mac
        if pkt.arp_op == ARP_REQUEST:
            self.requests[pkt.arp_target_ip] = pkt.ts
        elif pkt.arp_op == ARP_REPLY:
            asked = self.requests.get(ip)
            if asked is None or pkt.ts - asked > SOLICIT_WINDOW:
                self.unsolicited[mac] += 1
        claims = self.claims[ip]
        claim = claims.get(mac)
        if claim is None:
            claim = claims[mac] = _Claim(mac, pkt.ts, pkt.ts)
            self.order[ip].append(mac)
        claim.last = pkt.ts
        claim.packets += 1
        keep(claim.numbers, pkt.no)

    def finish(self) -> list[Alert]:
        alerts = []
        ips_by_mac: dict[str, list[str]] = defaultdict(list)
        for ip, macs in self.order.items():
            for mac in macs:
                ips_by_mac[mac].append(ip)
        for ip, macs in self.order.items():
            if len(macs) < 2:
                continue
            original = self.claims[ip][macs[0]]
            for mac in macs[1:]:
                claim = self.claims[ip][mac]
                others = [x for x in ips_by_mac[mac] if x != ip]
                unsolicited = self.unsolicited.get(mac, 0)
                mitm = bool(others)
                severity = Severity.CRITICAL if mitm else Severity.HIGH
                description = (
                    f"{ip} belonged to {original.mac}, then {mac} started answering for it"
                    + (f" with {unsolicited:,} unsolicited ARP replies" if unsolicited else "")
                    + ". Hosts that accept the reply send their traffic for this address to the attacker."
                )
                if mitm:
                    description += (
                        f" The same MAC also claims {', '.join(others[:3])}, so it sits between those hosts: "
                        "a classic man-in-the-middle, as done by arpspoof, Ettercap or Bettercap."
                    )
                evidence = {
                    "ip_address": ip,
                    "original_mac": original.mac,
                    "spoofing_mac": mac,
                    "spoofed_arp_packets": claim.packets,
                    "unsolicited_replies_from_mac": unsolicited,
                }
                if others:
                    evidence["other_ips_claimed_by_mac"] = ", ".join(others[:5])
                if unsolicited >= self.gratuitous_limit:
                    evidence["reply_flood"] = "yes"
                alerts.append(
                    Alert(
                        rule="PL-ARP-SPOOF",
                        title=f"ARP spoofing of {ip}" + (" (man-in-the-middle)" if mitm else ""),
                        severity=severity,
                        technique=mitre.ARP_CACHE_POISONING,
                        src=mac,
                        dst=ip,
                        first_seen=claim.first,
                        last_seen=claim.last,
                        count=claim.packets,
                        description=description,
                        recommendation=(
                            f"Find the switch port that {mac} is on and isolate it. Enable Dynamic ARP Inspection "
                            "and DHCP snooping on the switches, and treat traffic during this window as exposed."
                        ),
                        evidence=evidence,
                        packets=claim.numbers,
                    )
                )
        return alerts
