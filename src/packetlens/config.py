"""Detection thresholds, with defaults that can be overridden from a TOML file."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

DEFAULTS: dict[str, dict[str, Any]] = {
    "portscan": {
        "window": 60.0,  # seconds a scan is measured over
        "ports": 25,  # distinct ports on one host -> vertical scan
        "hosts": 15,  # distinct hosts on one port -> horizontal sweep
        "ping_hosts": 15,  # distinct hosts pinged -> ping sweep
    },
    "flood": {
        "syn_pps": 200,  # SYNs per second to one host
        "udp_pps": 1000,
        "icmp_pps": 200,
        "min_seconds": 2,  # how long the rate must hold
    },
    "bruteforce": {
        "window": 60.0,
        "attempts": 15,  # new connections to one login service
        "http_attempts": 15,  # login POSTs to one web server
        "services": [21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 5432, 5900],
        "http_paths": ["login", "signin", "sign-in", "auth", "session", "wp-login", "admin", "account"],
    },
    "arp": {
        "gratuitous_replies": 20,  # unsolicited replies from one MAC
    },
    "dns": {
        "unique_subdomains": 40,  # distinct subdomains of one domain from one host
        "min_length": 25,  # average subdomain length
        "min_entropy": 3.3,  # average Shannon entropy (bits per character)
    },
    "cleartext": {
        "enabled": True,
    },
}


def load_config(path: str | Path | None = None, overrides: dict[str, dict[str, Any]] | None = None):
    """Return the default thresholds merged with a TOML file and explicit overrides.

    Unknown sections or keys are rejected, so a typo cannot silently disable a check.
    """
    config = copy.deepcopy(DEFAULTS)
    layers: list[dict[str, Any]] = []
    if path:
        with Path(path).open("rb") as fh:
            layers.append(tomllib.load(fh))
    if overrides:
        layers.append(overrides)
    for layer in layers:
        for section, values in layer.items():
            if section not in config:
                raise ValueError(f"unknown config section [{section}]")
            if not isinstance(values, dict):
                raise ValueError(f"[{section}] must be a table")
            for key, value in values.items():
                if key not in config[section]:
                    raise ValueError(f"unknown setting {section}.{key}")
                expected = type(config[section][key])
                if expected is float and isinstance(value, int):
                    value = float(value)
                if not isinstance(value, expected):
                    raise ValueError(f"{section}.{key} must be {expected.__name__}")
                config[section][key] = value
    return config
