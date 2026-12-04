"""Credentials sent over unencrypted protocols, where anyone on the path can read them."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from .. import mitre
from ..models import Alert, Packet, Severity
from .base import Detector, Rule, keep

HTTP_PORTS = frozenset({80, 8000, 8008, 8080, 8888})
LINE_PROTOCOLS = {21: "FTP", 110: "POP3"}
PASSWORD_FIELDS = ("password", "passwd", "pass", "pwd")
USER_FIELDS = ("username", "user", "email", "login", "log", "uname")
BASIC_RE = re.compile(rb"^authorization:\s*basic\s+([A-Za-z0-9+/=]+)", re.I | re.M)
IMAP_RE = re.compile(rb"^\S+\s+LOGIN\s+\"?([^\s\"]+)\"?\s+\"?([^\s\"]+)\"?", re.I)


def mask(secret: str) -> str:
    """Show only that a password was captured and its length, never the password."""
    if not secret:
        return ""
    return secret[0] + "•" * (min(len(secret), 12) - 1) + f" ({len(secret)} chars)"


@dataclass
class _Exposure:
    protocol: str
    first: float
    last: float
    users: dict[str, str] = field(default_factory=dict)  # user -> masked password
    count: int = 0
    logged_in: bool = False
    packets: list[int] = field(default_factory=list)


class CleartextCredentialDetector(Detector):
    name = "cleartext"
    rules = (
        Rule(
            "PL-CRED-CLEAR",
            "Cleartext credentials",
            mitre.NETWORK_SNIFFING,
            "A username and password sent over FTP, POP3, IMAP, SMTP or plain HTTP.",
        ),
    )

    def __init__(self, config):
        super().__init__(config)
        self.enabled = config["cleartext"]["enabled"]
        self.exposures: dict[tuple[str, str, str], _Exposure] = {}
        self.pending_user: dict[tuple[str, str, int], str] = {}
        self.pending_no: dict[tuple[str, str, int], int] = {}

    def _record(self, pkt: Packet, protocol: str, user: str, password: str) -> None:
        key = (pkt.src, pkt.dst, protocol)
        e = self.exposures.get(key)
        if e is None:
            e = self.exposures[key] = _Exposure(protocol, pkt.ts, pkt.ts)
        e.last = pkt.ts
        e.count += 1
        keep(e.packets, pkt.no)
        e.users[user or "(no username)"] = mask(password)

    def observe(self, pkt: Packet) -> None:
        if not self.enabled or pkt.proto != "TCP" or not pkt.payload:
            return
        data = pkt.payload

        if pkt.sport in LINE_PROTOCOLS and data[:3] in (b"230", b"+OK"):
            e = self.exposures.get((pkt.dst, pkt.src, LINE_PROTOCOLS[pkt.sport]))
            if e and data[:3] == b"230":
                e.logged_in = True
                keep(e.packets, pkt.no)
            return

        if pkt.dport in LINE_PROTOCOLS:
            line = data.strip().decode("latin-1", "replace")
            verb, _, arg = line.partition(" ")
            conn = (pkt.src, pkt.dst, pkt.dport)
            if verb.upper() == "USER":
                self.pending_user[conn] = arg.strip()
                self.pending_no[conn] = pkt.no
            elif verb.upper() == "PASS":
                self._record(pkt, LINE_PROTOCOLS[pkt.dport], self.pending_user.pop(conn, ""), arg.strip())
                exposure = self.exposures[(pkt.src, pkt.dst, LINE_PROTOCOLS[pkt.dport])]
                keep(exposure.packets, self.pending_no.pop(conn, 0))
            return

        if pkt.dport == 143:
            match = IMAP_RE.match(data)
            if match:
                self._record(pkt, "IMAP", match.group(1).decode("latin-1"), match.group(2).decode("latin-1"))
            return

        if pkt.dport in (25, 587) and data[:10].upper() == b"AUTH PLAIN":
            try:
                parts = base64.b64decode(data.split()[2]).split(b"\x00")
                self._record(pkt, "SMTP", parts[-2].decode("latin-1"), parts[-1].decode("latin-1"))
            except (IndexError, binascii.Error):
                pass
            return

        if pkt.dport in HTTP_PORTS:
            basic = BASIC_RE.search(data)
            if basic:
                try:
                    user, _, password = base64.b64decode(basic.group(1)).decode("latin-1").partition(":")
                    self._record(pkt, "HTTP Basic auth", user, password)
                except binascii.Error:
                    pass
            if data.startswith(b"POST "):
                body = data.partition(b"\r\n\r\n")[2]
                if not body:
                    return
                form = parse_qs(body.decode("utf-8", "replace"))
                password = next((form[f][0] for f in PASSWORD_FIELDS if form.get(f)), None)
                if password is not None:
                    user = next((form[f][0] for f in USER_FIELDS if form.get(f)), "")
                    self._record(pkt, "HTTP form", user[:64], password)

    def finish(self) -> list[Alert]:
        alerts = []
        for (client, server, protocol), e in self.exposures.items():
            users = list(e.users.items())
            severity = Severity.HIGH if e.logged_in else Severity.MEDIUM
            evidence = {
                "protocol": protocol,
                "credentials_seen": e.count,
                "accounts": len(users),
                "examples": "; ".join(f"{u} / {p}" for u, p in users[:5]),
            }
            if e.logged_in:
                evidence["login_succeeded"] = "yes (server replied 230)"
            alerts.append(
                Alert(
                    rule="PL-CRED-CLEAR",
                    title=f"Cleartext {protocol} credentials for {len(users)} account{'s' if len(users) != 1 else ''}",
                    severity=severity,
                    technique=mitre.NETWORK_SNIFFING,
                    src=client,
                    dst=server,
                    first_seen=e.first,
                    last_seen=e.last,
                    count=e.count,
                    description=(
                        f"{client} sent a username and password to {server} over {protocol} without encryption, "
                        "so anyone able to capture this traffic, as this capture did, can read them."
                        + (" The server accepted the login." if e.logged_in else "")
                    ),
                    recommendation=(
                        "Rotate the exposed passwords. Replace the protocol with its encrypted version "
                        "(SFTP or FTPS, IMAPS, POP3S, SMTP with STARTTLS, HTTPS) and disable the plaintext one."
                    ),
                    evidence=evidence,
                    packets=sorted(e.packets),
                )
            )
        return alerts
