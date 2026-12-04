"""Shared pieces for detectors."""

from __future__ import annotations

import math
from collections import Counter, deque
from collections.abc import Hashable
from dataclasses import dataclass
from typing import Any, ClassVar

from ..models import Alert, Packet, Technique


@dataclass(frozen=True)
class Rule:
    """A rule a detector can raise, as listed by ``packetlens rules`` and in reports."""

    id: str
    title: str
    technique: Technique
    summary: str


PACKET_CAP = 5000  # packets remembered per finding


def keep(packets: list[int], no: int) -> None:
    """Remember a packet number for a finding, up to PACKET_CAP."""
    if no and len(packets) < PACKET_CAP:
        packets.append(no)


class Detector:
    """Base class. Detectors see every packet once, in order, then report."""

    name: ClassVar[str]
    rules: ClassVar[tuple[Rule, ...]]

    def __init__(self, config: dict[str, dict[str, Any]]) -> None:
        self.config = config

    def observe(self, pkt: Packet) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def finish(self) -> list[Alert]:  # pragma: no cover - interface
        raise NotImplementedError


class SlidingDistinct:
    """Counts distinct items seen within a sliding time window, in O(1) per event."""

    __slots__ = ("counts", "events", "window")

    def __init__(self, window: float) -> None:
        self.window = window
        self.events: deque[tuple[float, Hashable]] = deque()
        self.counts: Counter[Hashable] = Counter()

    def add(self, ts: float, item: Hashable) -> int:
        """Record ``item`` at ``ts`` and return how many distinct items are in the window."""
        self.events.append((ts, item))
        self.counts[item] += 1
        horizon = ts - self.window
        while self.events and self.events[0][0] < horizon:
            _, old = self.events.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        return len(self.counts)


class SlidingCount:
    """Counts events within a sliding time window."""

    __slots__ = ("times", "window")

    def __init__(self, window: float) -> None:
        self.window = window
        self.times: deque[float] = deque()

    def add(self, ts: float) -> int:
        self.times.append(ts)
        horizon = ts - self.window
        while self.times and self.times[0] < horizon:
            self.times.popleft()
        return len(self.times)


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def compress_ports(ports: list[int], limit: int = 12) -> str:
    """Render ports as ranges, e.g. ``1-1024, 3306, 8080``, cut after ``limit`` parts."""
    parts: list[str] = []
    ports = sorted(set(ports))
    i = 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        parts.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    if len(parts) > limit:
        return ", ".join(parts[:limit]) + f", +{len(parts) - limit} more"
    return ", ".join(parts)
