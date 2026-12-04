"""Credential attacks: repeated logins to SSH, RDP, FTP and other services, and to web login forms."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from .. import mitre
from ..models import ACK, SYN, Alert, Packet, Severity
from ..stats import service_name
from .base import Detector, Rule, SlidingCount, keep

HTTP_PORTS = frozenset({80, 8000, 8008, 8080, 8888})
USER_FIELDS = ("username", "user", "email", "login", "log", "uname", "usr")
STATUS_RE = re.compile(rb"^HTTP/1\.[01] (\d{3})")


@dataclass
class _Attempts:
    window: SlidingCount
    first: float
    last: float
    attempts: int = 0
    peak: int = 0
    confirmed: bool = False
    paths: Counter[str] = field(default_factory=Counter)
    users: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)
    host: str = ""
    packets: list[int] = field(default_factory=list)


class BruteForceDetector(Detector):
    name = "bruteforce"
    rules = (
        Rule(
            "PL-BRUTE-SVC",
            "Login brute force",
            mitre.PASSWORD_GUESSING,
            "Many new connections from one host to a login service (SSH, RDP, FTP, SMB, databases).",
        ),
        Rule(
            "PL-BRUTE-HTTP",
            "Web login brute force",
            mitre.PASSWORD_GUESSING,
            "Many POST requests from one host to a web login page.",
        ),
    )

    def __init__(self, config):
        super().__init__(config)
        cfg = config["bruteforce"]
        self.window = cfg["window"]
        self.limit, self.http_limit = cfg["attempts"], cfg["http_attempts"]
        self.services = frozenset(cfg["services"])
        self.http_paths = tuple(p.lower() for p in cfg["http_paths"])
        self.svc: dict[tuple[str, str, int], _Attempts] = {}
        self.http: dict[tuple[str, str, int], _Attempts] = {}

    def _track(self, table, key, ts: float, limit: int, no: int = 0) -> _Attempts:
        entry = table.get(key)
        if entry is None:
            entry = table[key] = _Attempts(SlidingCount(self.window), ts, ts)
        entry.attempts += 1
        entry.last = ts
        keep(entry.packets, no)
        in_window = entry.window.add(ts)
        entry.peak = max(entry.peak, in_window)
        if in_window >= limit:
            entry.confirmed = True
        return entry

    def observe(self, pkt: Packet) -> None:
        if pkt.proto != "TCP":
            return
        if pkt.dport in self.services and pkt.tcp_flags & SYN and not pkt.tcp_flags & ACK:
            self._track(self.svc, (pkt.src, pkt.dst, pkt.dport), pkt.ts, self.limit, pkt.no)
            return
        if not pkt.payload:
            return
        if pkt.dport in HTTP_PORTS and pkt.payload.startswith(b"POST "):
            self._http_request(pkt)
        elif pkt.sport in HTTP_PORTS:
            entry = self.http.get((pkt.dst, pkt.src, pkt.sport))
            match = STATUS_RE.match(pkt.payload)
            if entry and match:
                entry.statuses[match.group(1).decode()] += 1
                keep(entry.packets, pkt.no)

    def _http_request(self, pkt: Packet) -> None:
        head, _, body = pkt.payload.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        try:
            path = lines[0].split(b" ")[1].decode("latin-1")
        except IndexError:
            return
        if not any(word in path.lower() for word in self.http_paths):
            return
        entry = self._track(self.http, (pkt.src, pkt.dst, pkt.dport), pkt.ts, self.http_limit, pkt.no)
        entry.paths[path.split("?")[0]] += 1
        for line in lines[1:]:
            if line.lower().startswith(b"host:"):
                entry.host = line[5:].strip().decode("latin-1")
        try:
            form = parse_qs(body.decode("utf-8", "replace"))
        except ValueError:
            return
        for name in USER_FIELDS:
            if form.get(name):
                entry.users[form[name][0][:64]] += 1
                break

    def finish(self) -> list[Alert]:
        alerts = []
        for (src, dst, port), a in self.svc.items():
            if not a.confirmed:
                continue
            name = service_name(port)
            severity = Severity.HIGH if a.attempts >= 100 else Severity.MEDIUM if a.attempts >= 40 else Severity.LOW
            minutes = max((a.last - a.first) / 60, 1 / 60)
            alerts.append(
                Alert(
                    rule="PL-BRUTE-SVC",
                    title=f"{name} brute force: {a.attempts:,} login attempts",
                    severity=severity,
                    technique=mitre.PASSWORD_GUESSING,
                    src=src,
                    dst=dst,
                    first_seen=a.first,
                    last_seen=a.last,
                    count=a.attempts,
                    description=(
                        f"{src} opened {a.attempts:,} new connections to {name} on {dst} "
                        f"({a.attempts / minutes:,.0f} per minute). Each connection to a login service is one "
                        "password attempt, which is the pattern of Hydra, Medusa or an SSH botnet."
                    ),
                    recommendation=(
                        f"Check {dst}'s {name} logs for a successful login from {src}. Block the source, enforce "
                        "key-based or multi-factor authentication, and add rate limiting such as fail2ban."
                    ),
                    evidence={
                        "service": f"{port}/tcp ({name})",
                        "connection_attempts": a.attempts,
                        "attempts_per_minute": round(a.attempts / minutes, 1),
                        "peak_in_window": a.peak,
                    },
                    packets=a.packets,
                )
            )

        for (src, dst, _port), a in self.http.items():
            if not a.confirmed:
                continue
            severity = Severity.HIGH if a.attempts >= 100 else Severity.MEDIUM
            path = a.paths.most_common(1)[0][0]
            target = (a.host or dst) + path
            evidence = {
                "login_url": f"http://{target}",
                "post_requests": a.attempts,
                "peak_in_window": a.peak,
            }
            if a.users:
                evidence["usernames_tried"] = len(a.users)
                evidence["top_usernames"] = ", ".join(u for u, _ in a.users.most_common(5))
            if a.statuses:
                evidence["responses"] = ", ".join(f"{s} x{n}" for s, n in sorted(a.statuses.items()))
            spray = len(a.users) > 5 and a.users.most_common(1)[0][1] <= 3
            alerts.append(
                Alert(
                    rule="PL-BRUTE-HTTP",
                    title=f"Web login brute force on {path}: {a.attempts:,} attempts",
                    severity=severity,
                    technique=mitre.PASSWORD_GUESSING,
                    src=src,
                    dst=dst,
                    first_seen=a.first,
                    last_seen=a.last,
                    count=a.attempts,
                    description=(
                        f"{src} submitted the login form at {target} {a.attempts:,} times"
                        + (f" with {len(a.users)} different usernames, a sign of password spraying" if spray else "")
                        + ". Automated tools such as Hydra or Burp Intruder produce this pattern."
                    ),
                    recommendation=(
                        "Add rate limiting and account lockout to the login endpoint, require MFA, serve it over "
                        "HTTPS, and review the application log for any successful login from the source."
                    ),
                    evidence=evidence,
                    packets=a.packets,
                )
            )
        return alerts
