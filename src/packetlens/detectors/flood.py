"""Denial of service: SYN, UDP and ICMP floods against one host."""

from __future__ import annotations

from collections import Counter, defaultdict

from .. import mitre
from ..models import ACK, SYN, Alert, Packet, Severity
from ..stats import service_name
from .base import PACKET_CAP, Detector, Rule

KINDS = {
    "syn": ("PL-DOS-SYN", "SYN flood", mitre.OS_EXHAUSTION_FLOOD, "syn_pps"),
    "udp": ("PL-DOS-UDP", "UDP flood", mitre.DIRECT_NETWORK_FLOOD, "udp_pps"),
    "icmp": ("PL-DOS-ICMP", "ICMP flood", mitre.DIRECT_NETWORK_FLOOD, "icmp_pps"),
}
SOURCE_CAP = 50_000  # distinct sources remembered per target
PER_SECOND_SAMPLE = 60  # packet numbers remembered per target per second


class FloodDetector(Detector):
    name = "flood"
    rules = tuple(
        Rule(rule, title, technique, f"Packets per second at one host stay above the {title} threshold.")
        for rule, title, technique, _ in KINDS.values()
    )

    def __init__(self, config):
        super().__init__(config)
        self.cfg = config["flood"]
        self.per_second: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
        self.sources: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        self.ports: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
        self.bytes: dict[tuple[str, str], int] = defaultdict(int)
        self.synacks: Counter[str] = Counter()
        self.samples: dict[tuple[str, str], dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))

    def observe(self, pkt: Packet) -> None:
        if pkt.proto == "TCP":
            if pkt.tcp_flags & SYN and pkt.tcp_flags & ACK:
                self.synacks[pkt.src] += 1
                return
            if not (pkt.tcp_flags & SYN):
                return
            kind = "syn"
        elif pkt.proto == "UDP":
            kind = "udp"
        elif pkt.proto == "ICMP" and pkt.icmp_type == 8:
            kind = "icmp"
        else:
            return
        key = (pkt.dst, kind)
        self.per_second[key][int(pkt.ts)] += 1
        sample = self.samples[key][int(pkt.ts)]
        if len(sample) < PER_SECOND_SAMPLE:
            sample.append(pkt.no)
        self.bytes[key] += pkt.length
        sources = self.sources[key]
        if pkt.src in sources or len(sources) < SOURCE_CAP:
            sources[pkt.src] += 1
        if kind != "icmp":
            self.ports[key][pkt.dport] += 1

    def _bursts(self, seconds: Counter[int], threshold: int) -> list[tuple[int, int]]:
        """Runs of consecutive seconds at or above ``threshold``, allowing one-second dips."""
        hot = sorted(s for s, n in seconds.items() if n >= threshold)
        runs: list[tuple[int, int]] = []
        for s in hot:
            if runs and s - runs[-1][1] <= 2:
                runs[-1] = (runs[-1][0], s)
            else:
                runs.append((s, s))
        return [(a, b) for a, b in runs if b - a + 1 >= self.cfg["min_seconds"]]

    def finish(self) -> list[Alert]:
        alerts = []
        for (dst, kind), seconds in self.per_second.items():
            rule, title, technique, setting = KINDS[kind]
            threshold = self.cfg[setting]
            for start, end in self._bursts(seconds, threshold):
                span = range(start, end + 1)
                packets = sum(seconds[s] for s in span)
                peak = max(seconds[s] for s in span)
                avg = packets / len(span)
                sources = self.sources[(dst, kind)]
                n_src = len(sources)
                top_src, top_n = sources.most_common(1)[0]
                single = top_n / max(1, sum(sources.values())) > 0.6
                severity = (
                    Severity.CRITICAL
                    if peak >= 10 * threshold
                    else (Severity.HIGH if peak >= 3 * threshold else Severity.MEDIUM)
                )
                evidence = {
                    "peak_packets_per_second": peak,
                    "average_packets_per_second": round(avg, 1),
                    "packets": packets,
                    "duration_seconds": len(span),
                    "distinct_sources": f"{n_src:,}" + ("+" if n_src >= SOURCE_CAP else ""),
                    "spoofed_sources_likely": "yes" if n_src > 100 and not single else "no",
                    "top_sources": ", ".join(f"{h} ({c:,})" for h, c in sources.most_common(3)),
                }
                if kind != "icmp":
                    port, _ = self.ports[(dst, kind)].most_common(1)[0]
                    evidence["target_port"] = f"{port} ({service_name(port)})"
                if kind == "syn":
                    replies = self.synacks.get(dst, 0)
                    evidence["syn_ack_replies"] = replies
                    evidence["handshake_completion"] = f"{min(100.0, 100 * replies / max(1, packets)):.1f}%"
                what = {
                    "syn": "TCP SYN packets, opening half-open connections that exhaust the host's connection table",
                    "udp": "UDP datagrams, saturating its bandwidth and the services listening on it",
                    "icmp": "ICMP echo requests, saturating its bandwidth and CPU",
                }[kind]
                alerts.append(
                    Alert(
                        rule=rule,
                        title=f"{title} against {dst}, peak {peak:,} packets/s",
                        severity=severity,
                        technique=technique,
                        src=top_src if single else f"{n_src:,} sources",
                        dst=dst,
                        first_seen=float(start),
                        last_seen=float(end + 1),
                        count=packets,
                        description=(
                            f"{dst} received {packets:,} {what}. The rate stayed above {threshold:,}/s for "
                            f"{len(span)} seconds"
                            + (
                                ", from many sources at once, which suggests spoofed or distributed traffic."
                                if not single
                                else f", mostly from {top_src}."
                            )
                        ),
                        recommendation=(
                            "Rate-limit or filter the traffic upstream, enable SYN cookies for SYN floods, and "
                            "contact your provider's DDoS protection if the attack exceeds your link capacity."
                        ),
                        evidence=evidence,
                        packets=[n for s in span for n in self.samples[(dst, kind)].get(s, [])][:PACKET_CAP],
                    )
                )
        return alerts
