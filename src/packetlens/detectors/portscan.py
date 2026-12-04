"""Reconnaissance: vertical port scans, horizontal sweeps and ping sweeps."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .. import mitre
from ..models import ACK, FIN, PSH, RST, SYN, URG, Alert, Packet, Severity
from ..stats import service_name
from .base import Detector, Rule, SlidingDistinct, compress_ports, keep

# Ports ordinary clients reach on many hosts at once, ignored for sweeps.
CLIENT_PORTS = frozenset({53, 80, 123, 443, 853, 5353, 1900, 3478})

SCAN_TYPES = {
    "syn": "TCP SYN (half-open) scan",
    "fin": "TCP FIN scan",
    "null": "TCP NULL scan",
    "xmas": "TCP Xmas scan",
    "udp": "UDP scan",
}
STEALTH = {"fin", "null", "xmas"}


def probe_kind(pkt: Packet) -> str | None:
    """Classify a packet as a scan probe, or return None."""
    if pkt.proto == "UDP":
        return "udp"
    if pkt.proto != "TCP":
        return None
    flags = pkt.tcp_flags & (FIN | SYN | RST | PSH | ACK | URG)
    if flags & SYN and not flags & ACK:
        return "syn"
    if flags == 0:
        return "null"
    if flags == FIN:
        return "fin"
    if flags & (FIN | PSH | URG) == (FIN | PSH | URG) and not flags & (SYN | ACK):
        return "xmas"
    return None


@dataclass
class _Scan:
    first: float
    last: float
    ports: set[int] = field(default_factory=set)
    open_ports: set[int] = field(default_factory=set)
    probes: int = 0
    kinds: Counter[str] = field(default_factory=Counter)
    confirmed: bool = False
    peak: int = 0
    packets: list[int] = field(default_factory=list)


class PortScanDetector(Detector):
    name = "portscan"
    rules = (
        Rule(
            "PL-SCAN-PORT",
            "Port scan",
            mitre.NETWORK_SERVICE_DISCOVERY,
            "One host probes many ports on another host within the window.",
        ),
        Rule(
            "PL-SCAN-SWEEP",
            "Service sweep",
            mitre.NETWORK_SERVICE_DISCOVERY,
            "One host probes the same port across many hosts within the window.",
        ),
        Rule(
            "PL-SCAN-PING",
            "Ping sweep",
            mitre.REMOTE_SYSTEM_DISCOVERY,
            "One host sends ICMP echo requests to many hosts within the window.",
        ),
    )

    def __init__(self, config):
        super().__init__(config)
        cfg = config["portscan"]
        self.window, self.port_limit = cfg["window"], cfg["ports"]
        self.host_limit, self.ping_limit = cfg["hosts"], cfg["ping_hosts"]
        self.vertical: dict[tuple[str, str], tuple[SlidingDistinct, _Scan]] = {}
        self.sweeps: dict[tuple[str, int, str], tuple[SlidingDistinct, _Scan, set[str]]] = {}
        self.pings: dict[str, tuple[SlidingDistinct, _Scan, set[str]]] = {}

    def observe(self, pkt: Packet) -> None:
        if pkt.proto in ("ICMP", "ICMPv6"):
            if (pkt.proto == "ICMP" and pkt.icmp_type == 8) or (pkt.proto == "ICMPv6" and pkt.icmp_type == 128):
                self._ping(pkt)
            return

        # A SYN-ACK back to a scanner shows that port is open.
        if pkt.proto == "TCP" and pkt.tcp_flags & SYN and pkt.tcp_flags & ACK:
            entry = self.vertical.get((pkt.dst, pkt.src))
            if entry:
                entry[1].open_ports.add(pkt.sport)
                keep(entry[1].packets, pkt.no)
            return

        kind = probe_kind(pkt)
        if kind is None or not pkt.src or not pkt.dst:
            return
        if kind == "udp" and (pkt.sport in CLIENT_PORTS or (pkt.sport < 1024 and pkt.dport >= 1024)):
            return  # a reply from a server, not a probe

        key = (pkt.src, pkt.dst)
        entry = self.vertical.get(key)
        if entry is None:
            entry = self.vertical[key] = (SlidingDistinct(self.window), _Scan(pkt.ts, pkt.ts))
        window, scan = entry
        distinct = window.add(pkt.ts, pkt.dport)
        scan.last, scan.probes = pkt.ts, scan.probes + 1
        scan.ports.add(pkt.dport)
        scan.kinds[kind] += 1
        keep(scan.packets, pkt.no)
        scan.peak = max(scan.peak, distinct)
        if distinct >= self.port_limit:
            scan.confirmed = True

        if pkt.dport not in CLIENT_PORTS:
            skey = (pkt.src, pkt.dport, pkt.proto)
            sentry = self.sweeps.get(skey)
            if sentry is None:
                sentry = self.sweeps[skey] = (SlidingDistinct(self.window), _Scan(pkt.ts, pkt.ts), set())
            swin, sweep, targets = sentry
            hits = swin.add(pkt.ts, pkt.dst)
            sweep.last, sweep.probes = pkt.ts, sweep.probes + 1
            sweep.kinds[kind] += 1
            keep(sweep.packets, pkt.no)
            targets.add(pkt.dst)
            sweep.peak = max(sweep.peak, hits)
            if hits >= self.host_limit:
                sweep.confirmed = True

    def _ping(self, pkt: Packet) -> None:
        entry = self.pings.get(pkt.src)
        if entry is None:
            entry = self.pings[pkt.src] = (SlidingDistinct(self.window), _Scan(pkt.ts, pkt.ts), set())
        window, sweep, targets = entry
        hits = window.add(pkt.ts, pkt.dst)
        sweep.last, sweep.probes = pkt.ts, sweep.probes + 1
        keep(sweep.packets, pkt.no)
        targets.add(pkt.dst)
        sweep.peak = max(sweep.peak, hits)
        if hits >= self.ping_limit:
            sweep.confirmed = True

    def finish(self) -> list[Alert]:
        alerts = []
        scanners_with_port_scans = set()
        for (src, dst), (_, scan) in self.vertical.items():
            if not scan.confirmed:
                continue
            scanners_with_port_scans.add(src)
            kind = scan.kinds.most_common(1)[0][0]
            n = len(scan.ports)
            severity = Severity.HIGH if n >= 1000 else Severity.MEDIUM if n >= 100 else Severity.LOW
            if kind in STEALTH:
                severity = severity.bump()
            open_ports = sorted(scan.open_ports)
            evidence = {
                "scan_type": SCAN_TYPES[kind],
                "ports_probed": n,
                "port_ranges": compress_ports(list(scan.ports)),
                "probes": scan.probes,
                "peak_ports_in_window": scan.peak,
                "rate_per_second": round(scan.probes / max(scan.last - scan.first, 1e-3), 1),
            }
            if open_ports:
                evidence["open_ports_found"] = ", ".join(f"{p} ({service_name(p)})" for p in open_ports[:20])
            alerts.append(
                Alert(
                    rule="PL-SCAN-PORT",
                    title=f"{SCAN_TYPES[kind]} of {n:,} ports",
                    severity=severity,
                    technique=mitre.NETWORK_SERVICE_DISCOVERY,
                    src=src,
                    dst=dst,
                    first_seen=scan.first,
                    last_seen=scan.last,
                    count=scan.probes,
                    description=(
                        f"{src} probed {n:,} distinct ports on {dst}"
                        + (f" and found {len(open_ports)} open" if open_ports else "")
                        + f". This is the footprint of a {SCAN_TYPES[kind]}, typically Nmap or masscan, mapping "
                        "which services the host exposes."
                    ),
                    recommendation=(
                        "Confirm whether this scan was authorised. If not, block the source at the perimeter, "
                        "review the exposed services listed, and close any that do not need to be reachable."
                    ),
                    evidence=evidence,
                    packets=scan.packets,
                )
            )

        for (src, port, proto), (_, sweep, targets) in self.sweeps.items():
            if not sweep.confirmed:
                continue
            n = len(targets)
            severity = Severity.HIGH if n >= 250 else Severity.MEDIUM
            alerts.append(
                Alert(
                    rule="PL-SCAN-SWEEP",
                    title=f"{service_name(port)} sweep across {n:,} hosts",
                    severity=severity,
                    technique=mitre.NETWORK_SERVICE_DISCOVERY,
                    src=src,
                    dst=f"{n} hosts",
                    first_seen=sweep.first,
                    last_seen=sweep.last,
                    count=sweep.probes,
                    description=(
                        f"{src} probed {proto} port {port} ({service_name(port)}) on {n:,} different hosts. "
                        "Sweeping one service across a network is how attackers and worms find targets for a "
                        "known exploit."
                    ),
                    recommendation=(
                        f"Check which of the swept hosts expose {service_name(port)} and whether they are patched. "
                        "Investigate the source host for compromise if it is internal."
                    ),
                    evidence={
                        "port": f"{port}/{proto.lower()} ({service_name(port)})",
                        "hosts_probed": n,
                        "sample_targets": ", ".join(sorted(targets)[:8]),
                        "peak_hosts_in_window": sweep.peak,
                        "also_port_scanning": "yes" if src in scanners_with_port_scans else "no",
                    },
                    packets=sweep.packets,
                )
            )

        for src, (_, sweep, targets) in self.pings.items():
            if not sweep.confirmed:
                continue
            n = len(targets)
            alerts.append(
                Alert(
                    rule="PL-SCAN-PING",
                    title=f"Ping sweep across {n:,} hosts",
                    severity=Severity.MEDIUM if n >= 100 else Severity.LOW,
                    technique=mitre.REMOTE_SYSTEM_DISCOVERY,
                    src=src,
                    dst=f"{n} hosts",
                    first_seen=sweep.first,
                    last_seen=sweep.last,
                    count=sweep.probes,
                    description=(
                        f"{src} sent ICMP echo requests to {n:,} hosts, mapping which addresses are alive. "
                        "Host discovery usually comes right before port scanning."
                    ),
                    recommendation="Verify the source is an authorised scanner or monitoring system.",
                    evidence={
                        "hosts_pinged": n,
                        "echo_requests": sweep.probes,
                        "sample_targets": ", ".join(sorted(targets)[:8]),
                        "peak_hosts_in_window": sweep.peak,
                    },
                    packets=sweep.packets,
                )
            )
        return alerts
