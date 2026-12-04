"""Runs a capture through the statistics collector and every detector in one pass."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .artifacts import Artifacts
from .config import load_config
from .detectors import DETECTORS, RULES
from .dissect import PacketView, dissect
from .models import Alert, Severity
from .reader import read_frames, read_packets
from .stats import TrafficStats


@dataclass
class Report:
    """Everything one analysis produced."""

    capture: dict[str, Any]
    stats: TrafficStats
    alerts: list[Alert]
    config: dict[str, Any]
    elapsed: float
    rules: list[str] = field(default_factory=list)
    artifacts: dict[str, Any] = field(default_factory=dict)
    frames: list[Frame] = field(default_factory=list)  # raw frames for the packet explorer
    packets_truncated: bool = False

    def iter_packets(self) -> Iterator[PacketView]:
        """Decode the kept frames one at a time, so a large selection never sits in memory decoded."""
        for no, ts, buf, datalink, alerts in self.frames:
            view = dissect(no, ts, buf, datalink)
            view.alerts = alerts
            yield view

    @property
    def packets(self) -> list[PacketView]:
        return list(self.iter_packets())

    def keep_severity(self, minimum: Severity) -> None:
        """Drop findings below ``minimum`` and keep packet links pointing at the right findings."""
        keep = [i for i, a in enumerate(self.alerts) if a.severity >= minimum]
        remap = {old: new for new, old in enumerate(keep)}
        self.alerts = [self.alerts[i] for i in keep]
        self.frames = [
            (no, ts, buf, dl, [remap[i] for i in alerts if i in remap]) for no, ts, buf, dl, alerts in self.frames
        ]

    def severity_counts(self) -> dict[str, int]:
        counts = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for alert in self.alerts:
            counts[alert.severity.label] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {"name": "PacketLens", "version": __version__},
            "capture": self.capture,
            "analysis": {
                "elapsed_seconds": round(self.elapsed, 3),
                "packets_per_second": round(self.stats.packets / self.elapsed) if self.elapsed else None,
                "rules": self.rules,
            },
            "summary": {"alerts": len(self.alerts), "by_severity": self.severity_counts()},
            "alerts": [a.to_dict() for a in self.alerts],
            "stats": self.stats.to_dict(),
            "extracted": self.artifacts,
            "config": self.config,
        }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze(
    path: str | Path,
    config: dict[str, Any] | None = None,
    disabled: set[str] | frozenset[str] = frozenset(),
    max_packets: int = 0,
) -> Report:
    """Analyse a capture file and return its report.

    ``disabled`` holds rule IDs to drop from the results, e.g. ``{"PL-SCAN-PING"}``.
    ``max_packets`` decodes that many packets (plus every packet behind a finding) for
    the packet explorer; 0 skips decoding.
    """
    path = Path(path)
    config = config or load_config()
    unknown = set(disabled) - {r.id for r in RULES}
    if unknown:
        raise ValueError(f"unknown rule {', '.join(sorted(unknown))}")

    started = time.perf_counter()
    stats = TrafficStats()
    artifacts = Artifacts()
    detectors = [cls(config) for cls in DETECTORS]
    observers = [stats.observe, artifacts.observe] + [d.observe for d in detectors]
    for pkt in read_packets(path):
        for observe in observers:
            observe(pkt)
    alerts = [a for d in detectors for a in d.finish() if a.rule not in disabled]
    alerts.sort(key=lambda a: (-a.severity, a.first_seen))
    frames, truncated = select_frames(path, alerts, max_packets) if max_packets else ([], False)
    elapsed = time.perf_counter() - started

    capture = {
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": _sha256(path),
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    return Report(
        capture=capture,
        stats=stats,
        alerts=alerts,
        config=config,
        elapsed=elapsed,
        rules=[r.id for r in RULES if r.id not in disabled],
        artifacts=artifacts.to_dict(),
        frames=frames,
        packets_truncated=truncated,
    )


Frame = tuple[int, float, bytes, int, list[int]]  # number, time, bytes, link type, findings
PER_FINDING = 1000  # packets decoded per finding for the explorer; the finding keeps its full count


def select_frames(path: str | Path, alerts: list[Alert], limit: int) -> tuple[list[Frame], bool]:
    """Second pass: keep the first ``limit`` frames plus the frames behind each finding.

    Returns the frames, each with the indexes of its findings, and whether some packets were left out.
    """
    flagged: dict[int, list[int]] = {}
    for index, alert in enumerate(alerts):
        for no in sorted(alert.packets)[:PER_FINDING]:
            if len(flagged) >= limit and no not in flagged:
                break
            flagged.setdefault(no, []).append(index)
    last_flagged = max(flagged, default=0)
    frames: list[Frame] = []
    total = 0
    for no, ts, buf, datalink in read_frames(path):
        total = no
        if no <= limit or no in flagged:
            frames.append((no, ts, buf, datalink, flagged.get(no, [])))
        elif no > last_flagged:
            total = no + 1  # more packets follow that are not included
            break
    return frames, total > len(frames)
