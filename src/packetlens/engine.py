"""Runs a capture through the statistics collector and every detector in one pass."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import load_config
from .detectors import DETECTORS, RULES
from .models import Alert, Severity
from .reader import read_packets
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
) -> Report:
    """Analyse a capture file and return its report.

    ``disabled`` holds rule IDs to drop from the results, e.g. ``{"PL-SCAN-PING"}``.
    """
    path = Path(path)
    config = config or load_config()
    unknown = set(disabled) - {r.id for r in RULES}
    if unknown:
        raise ValueError(f"unknown rule {', '.join(sorted(unknown))}")

    started = time.perf_counter()
    stats = TrafficStats()
    detectors = [cls(config) for cls in DETECTORS]
    observers = [stats.observe] + [d.observe for d in detectors]
    for pkt in read_packets(path):
        for observe in observers:
            observe(pkt)
    alerts = [a for d in detectors for a in d.finish() if a.rule not in disabled]
    alerts.sort(key=lambda a: (-a.severity, a.first_seen))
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
    )
