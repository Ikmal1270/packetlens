"""Shared fixtures: synthetic captures built once per test session."""

from __future__ import annotations

import pytest

import pcapgen
from packetlens import analyze


@pytest.fixture(autouse=True, scope="session")
def no_network_lookups():
    """Fail if scapy tries to look up a MAC or route: tests must not depend on the machine's network.

    CI runners on macOS and Windows refuse those lookups, so a packet missing an explicit
    address would pass on Linux and fail there.
    """
    from scapy.config import conf

    def refuse(*args, **kwargs):
        raise AssertionError("a test packet is missing an explicit MAC address")

    resolvers = conf.neighbor.resolvers
    saved = dict(resolvers)
    for key in resolvers:
        resolvers[key] = refuse
    yield
    resolvers.update(saved)


@pytest.fixture(scope="session")
def build(tmp_path_factory):
    """Return a function that writes a scenario to a pcap and returns its path."""
    folder = tmp_path_factory.mktemp("captures")
    cache = {}

    def _build(name: str, *scenarios, seed: int = 7, with_baseline: bool = True):
        if name not in cache:
            cap = pcapgen.Capture(seed=seed)
            if with_baseline:
                pcapgen.baseline(cap, 0, 120)
            for scenario in scenarios:
                scenario(cap)
            cache[name] = cap.write(folder / f"{name}.pcap")
        return cache[name]

    return _build


@pytest.fixture(scope="session")
def demo(tmp_path_factory):
    path = pcapgen.demo().write(tmp_path_factory.mktemp("demo") / "demo.pcap")
    return path


@pytest.fixture(scope="session")
def demo_report(demo):
    return analyze(demo)


def rules_of(report) -> list[str]:
    return [a.rule for a in report.alerts]
