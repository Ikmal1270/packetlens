"""All detectors, in the order they run."""

from .arp import ArpSpoofDetector
from .base import Detector, Rule
from .bruteforce import BruteForceDetector
from .cleartext import CleartextCredentialDetector
from .dns import DnsTunnelDetector
from .flood import FloodDetector
from .portscan import PortScanDetector

DETECTORS: tuple[type[Detector], ...] = (
    PortScanDetector,
    FloodDetector,
    BruteForceDetector,
    ArpSpoofDetector,
    DnsTunnelDetector,
    CleartextCredentialDetector,
)

RULES: tuple[Rule, ...] = tuple(rule for detector in DETECTORS for rule in detector.rules)

__all__ = ["DETECTORS", "RULES", "Detector", "Rule"]
