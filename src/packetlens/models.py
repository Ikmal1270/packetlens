"""Core data types shared by the reader, the detectors and the reports."""

from __future__ import annotations

import zlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Alert severity. Ordered, so severities compare and sort naturally."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    def bump(self, steps: int = 1) -> Severity:
        return Severity(min(Severity.CRITICAL, self + steps))


@dataclass(frozen=True, slots=True)
class Technique:
    """A MITRE ATT&CK technique an alert maps to."""

    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


@dataclass(slots=True)
class Packet:
    """One decoded packet, reduced to the fields the detectors need.

    Packets are streamed through the engine and never stored, so a capture of
    any size is analysed in constant memory (apart from detector state).
    """

    ts: float
    length: int
    proto: str  # TCP, UDP, ICMP, ICMPv6, ARP or OTHER
    no: int = 0  # 1-based position in the capture, as Wireshark numbers packets
    ttl: int = 0  # IPv4 TTL or IPv6 hop limit
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    tcp_flags: int = 0
    icmp_type: int = -1
    src_mac: str = ""
    dst_mac: str = ""
    payload: bytes = b""
    # ARP only
    arp_op: int = 0
    arp_sender_ip: str = ""
    arp_sender_mac: str = ""
    arp_target_ip: str = ""


# TCP flag bits
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass(slots=True)
class Alert:
    """A finding raised by a detector."""

    rule: str
    title: str
    severity: Severity
    technique: Technique
    src: str
    dst: str
    first_seen: float
    last_seen: float
    count: int
    description: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    packets: list[int] = field(default_factory=list)  # numbers of the packets behind the finding

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def anchor(self) -> str:
        """A stable id for linking to this finding in the HTML report."""
        tag = zlib.crc32(f"{self.src}>{self.dst}".encode()) & 0xFFFF
        return f"f-{self.rule.lower()}-{int(self.first_seen * 1000)}-{tag:04x}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label
        data["technique"] = {**asdict(self.technique), "url": self.technique.url}
        data["duration"] = round(self.duration, 3)
        data["packets"] = sorted(self.packets)
        data["anchor"] = self.anchor
        return data
