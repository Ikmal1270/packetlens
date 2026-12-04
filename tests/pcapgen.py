"""Builds synthetic packet captures for tests and the demo.

Every scenario is deterministic (fixed seeds and timestamps), so tests and the
sample files are reproducible. Run ``python scripts/generate_samples.py`` to
rewrite the files in ``samples/``.
"""

from __future__ import annotations

import base64
import random
from pathlib import Path

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
    wrpcap,
)

T0 = 1_764_806_400.0  # 2025-12-04 00:00:00 UTC

GATEWAY, GATEWAY_MAC = "192.168.10.1", "00:1a:2b:3c:4d:01"
SERVER, SERVER_MAC = "192.168.10.10", "00:1a:2b:3c:4d:10"
ADMIN, ADMIN_MAC = "192.168.10.5", "00:1a:2b:3c:4d:05"
VICTIM, VICTIM_MAC = "192.168.10.23", "00:1a:2b:3c:4d:23"
ATTACKER, ATTACKER_MAC = "192.168.10.66", "de:ad:be:ef:00:66"
OUTSIDE = ["142.250.4.100", "140.82.112.4", "151.101.1.140", "104.16.132.229", "13.107.42.14"]
MACS = {GATEWAY: GATEWAY_MAC, SERVER: SERVER_MAC, ADMIN: ADMIN_MAC, VICTIM: VICTIM_MAC, ATTACKER: ATTACKER_MAC}


class Capture:
    """Collects packets with explicit timestamps and writes them out in time order."""

    def __init__(self, seed: int = 1) -> None:
        self.packets = []
        self.rng = random.Random(seed)

    def add(self, ts: float, pkt) -> None:
        pkt.time = T0 + ts
        self.packets.append(pkt)

    @staticmethod
    def eth(src: str, dst: str) -> Ether:
        return Ether(src=MACS.get(src, GATEWAY_MAC), dst=MACS.get(dst, GATEWAY_MAC))

    def tcp_session(self, ts, client, server, dport, request=b"", response=b"", sport=None, close=True):
        """A full TCP conversation: handshake, one request and response, and a FIN."""
        sport = sport or self.rng.randint(40000, 65000)
        c2s, s2c = (
            self.eth(client, server) / IP(src=client, dst=server),
            self.eth(server, client) / IP(src=server, dst=client),
        )
        seq, ack = self.rng.randint(1, 2**31), self.rng.randint(1, 2**31)
        self.add(ts, c2s / TCP(sport=sport, dport=dport, flags="S", seq=seq))
        self.add(ts + 0.001, s2c / TCP(sport=dport, dport=sport, flags="SA", seq=ack, ack=seq + 1))
        self.add(ts + 0.002, c2s / TCP(sport=sport, dport=dport, flags="A", seq=seq + 1, ack=ack + 1))
        t = ts + 0.003
        if request:
            self.add(t, c2s / TCP(sport=sport, dport=dport, flags="PA", seq=seq + 1, ack=ack + 1) / Raw(request))
            t += 0.004
        if response:
            self.add(
                t,
                s2c
                / TCP(sport=dport, dport=sport, flags="PA", seq=ack + 1, ack=seq + 1 + len(request))
                / Raw(response),
            )
            t += 0.002
        if close:
            self.add(t, c2s / TCP(sport=sport, dport=dport, flags="FA"))
            self.add(t + 0.001, s2c / TCP(sport=dport, dport=sport, flags="FA"))
        return t

    def dns(self, ts, client, name, answer="93.184.216.34", qtype="A"):
        q = (
            self.eth(client, GATEWAY)
            / IP(src=client, dst=GATEWAY)
            / UDP(sport=self.rng.randint(30000, 60000), dport=53)
        )
        qid = self.rng.randint(1, 65535)
        self.add(ts, q / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
        r = self.eth(GATEWAY, client) / IP(src=GATEWAY, dst=client) / UDP(sport=53, dport=q[UDP].sport)
        rr = DNSRR(rrname=name, type=qtype, rdata=answer if qtype == "A" else "ok", ttl=60)
        self.add(ts + 0.012, r / DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name, qtype=qtype), an=rr))

    def write(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(path), sorted(self.packets, key=lambda p: p.time))
        return path


# ----------------------------------------------------------------------------- normal traffic
def baseline(cap: Capture, start: float = 0, seconds: float = 300) -> None:
    """Ordinary office traffic: web browsing, DNS, an intranet site, an admin SSH session, ARP and NTP."""
    rng = cap.rng
    sites = [
        "www.google.com",
        "api.github.com",
        "fonts.gstatic.com",
        "outlook.office.com",
        "www.uitm.edu.my",
        "cdn.jsdelivr.net",
        "www.youtube.com",
        "teams.microsoft.com",
    ]
    t = start
    while t < start + seconds:
        client = rng.choice([VICTIM, ADMIN])
        site = rng.choice(sites)
        ip = rng.choice(OUTSIDE)
        cap.dns(t, client, site, ip)
        end = cap.tcp_session(
            t + 0.03,
            client,
            ip,
            443,
            request=bytes(rng.randbytes(rng.randint(200, 600))),
            response=bytes(rng.randbytes(rng.randint(800, 1400))),
        )
        if rng.random() < 0.3:
            cap.tcp_session(
                end + 0.1,
                client,
                SERVER,
                80,
                request=b"GET /intranet/news HTTP/1.1\r\nHost: intranet.local\r\n\r\n",
                response=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>news</html>",
            )
        t += rng.uniform(0.4, 1.6)
    # an administrator's legitimate SSH session
    cap.tcp_session(
        start + 15, ADMIN, SERVER, 22, request=b"SSH-2.0-OpenSSH_9.6\r\n", response=b"SSH-2.0-OpenSSH_9.6\r\n"
    )
    for k in range(int(seconds // 30)):
        ts = start + k * 30 + 2
        cap.add(
            ts, Ether(src=VICTIM_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=VICTIM, hwsrc=VICTIM_MAC, pdst=GATEWAY)
        )
        cap.add(
            ts + 0.001,
            Ether(src=GATEWAY_MAC, dst=VICTIM_MAC)
            / ARP(op=2, psrc=GATEWAY, hwsrc=GATEWAY_MAC, pdst=VICTIM, hwdst=VICTIM_MAC),
        )
        ntp = (
            cap.eth(ADMIN, GATEWAY)
            / IP(src=ADMIN, dst="162.159.200.1")
            / UDP(sport=123, dport=123)
            / Raw(b"\x23" + bytes(47))
        )
        cap.add(ts + 1, ntp)
    # a few ICMP pings to the gateway, as monitoring does
    for k in range(5):
        cap.add(start + 50 * k + 7, cap.eth(ADMIN, GATEWAY) / IP(src=ADMIN, dst=GATEWAY) / ICMP(type=8))
        cap.add(start + 50 * k + 7.001, cap.eth(GATEWAY, ADMIN) / IP(src=GATEWAY, dst=ADMIN) / ICMP(type=0))


# ----------------------------------------------------------------------------- attacks
def port_scan(cap: Capture, start: float, ports=range(1, 1025), flags="S", open_ports=(21, 22, 80, 443, 3306)) -> None:
    ports = list(ports)
    cap.rng.shuffle(ports)
    for i, port in enumerate(ports):
        ts = start + i * 0.008
        sport = 40000 + (i % 3)
        cap.add(
            ts, cap.eth(ATTACKER, SERVER) / IP(src=ATTACKER, dst=SERVER) / TCP(sport=sport, dport=port, flags=flags)
        )
        reply = "SA" if port in open_ports and flags == "S" else "RA"
        cap.add(
            ts + 0.0005,
            cap.eth(SERVER, ATTACKER) / IP(src=SERVER, dst=ATTACKER) / TCP(sport=port, dport=sport, flags=reply),
        )


def ping_sweep(cap: Capture, start: float, hosts: int = 254) -> None:
    for i in range(1, hosts + 1):
        dst = f"192.168.10.{i}"
        cap.add(start + i * 0.01, Ether(src=ATTACKER_MAC) / IP(src=ATTACKER, dst=dst) / ICMP(type=8, id=0x1D, seq=i))
        if i in (1, 5, 10, 23):
            cap.add(
                start + i * 0.01 + 0.0004,
                Ether(dst=ATTACKER_MAC) / IP(src=dst, dst=ATTACKER) / ICMP(type=0, id=0x1D, seq=i),
            )


def ssh_bruteforce(cap: Capture, start: float, attempts: int = 180, port: int = 22) -> None:
    for i in range(attempts):
        cap.tcp_session(
            start + i * 0.33,
            ATTACKER,
            SERVER,
            port,
            request=b"SSH-2.0-libssh_0.10.6\r\n",
            response=b"SSH-2.0-OpenSSH_9.6\r\n",
        )


def http_bruteforce(cap: Capture, start: float, attempts: int = 60) -> None:
    words = ["123456", "password", "admin123", "letmein", "qwerty", "welcome1", "Passw0rd", "dragon"]
    for i in range(attempts):
        pwd = words[i % len(words)] + str(i)
        body = f"log=admin&pwd={pwd}&wp-submit=Log+In".encode()
        req = (
            b"POST /wp-login.php HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: Mozilla/5.0 (Hydra)\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        status = b"302 Found" if i == attempts - 1 else b"200 OK"
        cap.tcp_session(
            start + i * 0.15,
            ATTACKER,
            SERVER,
            80,
            request=req,
            response=b"HTTP/1.1 " + status + b"\r\nContent-Type: text/html\r\n\r\n",
        )


def arp_spoof(cap: Capture, start: float, seconds: float = 110, every: float = 2.0) -> None:
    t = start
    while t < start + seconds:
        cap.add(
            t,
            Ether(src=ATTACKER_MAC, dst=VICTIM_MAC)
            / ARP(op=2, psrc=GATEWAY, hwsrc=ATTACKER_MAC, pdst=VICTIM, hwdst=VICTIM_MAC),
        )
        cap.add(
            t + 0.001,
            Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)
            / ARP(op=2, psrc=VICTIM, hwsrc=ATTACKER_MAC, pdst=GATEWAY, hwdst=GATEWAY_MAC),
        )
        t += every


def dns_tunnel(cap: Capture, start: float, queries: int = 150, domain: str = "sync-cdn-telemetry.com") -> None:
    secret = bytes(cap.rng.randbytes(queries * 30))
    for i in range(queries):
        chunk = base64.b32encode(secret[i * 30 : (i + 1) * 30]).decode().rstrip("=").lower()
        name = f"{chunk[:40]}.{chunk[40:]}.{i:04x}.{domain}"
        cap.dns(start + i * 0.25, VICTIM, name, qtype="TXT")


def syn_flood(cap: Capture, start: float, seconds: int = 8, pps: int = 800, port: int = 80) -> None:
    rng = cap.rng
    for s in range(seconds):
        for k in range(pps):
            src = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            cap.add(
                start + s + k / pps,
                Ether(dst=SERVER_MAC)
                / IP(src=src, dst=SERVER)
                / TCP(sport=rng.randint(1024, 65535), dport=port, flags="S"),
            )


def icmp_flood(cap: Capture, start: float, seconds: int = 5, pps: int = 500, src: str = "203.0.113.50") -> None:
    for s in range(seconds):
        for k in range(pps):
            cap.add(
                start + s + k / pps, Ether(dst=SERVER_MAC) / IP(src=src, dst=SERVER) / ICMP(type=8) / Raw(bytes(56))
            )


def udp_flood(cap: Capture, start: float, seconds: int = 4, pps: int = 2500, src: str = "198.51.100.7") -> None:
    for s in range(seconds):
        for k in range(pps):
            cap.add(
                start + s + k / pps,
                Ether(dst=SERVER_MAC) / IP(src=src, dst=SERVER) / UDP(sport=4444, dport=9999) / Raw(bytes(512)),
            )


def ftp_login(cap: Capture, start: float, user: str = "alice", password: str = "Summer2026!") -> None:
    sport = 51515
    c = cap.eth(VICTIM, SERVER) / IP(src=VICTIM, dst=SERVER)
    s = cap.eth(SERVER, VICTIM) / IP(src=SERVER, dst=VICTIM)
    cap.add(start, c / TCP(sport=sport, dport=21, flags="S"))
    cap.add(start + 0.001, s / TCP(sport=21, dport=sport, flags="SA"))
    cap.add(start + 0.002, c / TCP(sport=sport, dport=21, flags="A"))
    cap.add(start + 0.010, s / TCP(sport=21, dport=sport, flags="PA") / Raw(b"220 ProFTPD Server ready\r\n"))
    cap.add(start + 0.500, c / TCP(sport=sport, dport=21, flags="PA") / Raw(f"USER {user}\r\n".encode()))
    cap.add(start + 0.510, s / TCP(sport=21, dport=sport, flags="PA") / Raw(b"331 Password required\r\n"))
    cap.add(start + 1.200, c / TCP(sport=sport, dport=21, flags="PA") / Raw(f"PASS {password}\r\n".encode()))
    cap.add(start + 1.250, s / TCP(sport=21, dport=sport, flags="PA") / Raw(b"230 User logged in\r\n"))


def http_basic_auth(cap: Capture, start: float) -> None:
    token = base64.b64encode(b"svc_backup:Backup#2025").decode()
    cap.tcp_session(
        start,
        ADMIN,
        SERVER,
        8080,
        request=f"GET /api/backup HTTP/1.1\r\nHost: nas.local\r\nAuthorization: Basic {token}\r\n\r\n".encode(),
        response=b"HTTP/1.1 200 OK\r\n\r\n",
    )


def ipv6_scan(cap: Capture, start: float, ports=range(1, 200)) -> None:
    for i, port in enumerate(ports):
        cap.add(
            start + i * 0.01, Ether() / IPv6(src="fd00::66", dst="fd00::10") / TCP(sport=41000, dport=port, flags="S")
        )


# ----------------------------------------------------------------------------- the demo capture
def demo() -> Capture:
    """Five minutes of office traffic with a full attack chain layered on top."""
    cap = Capture(seed=2026)
    baseline(cap, 0, 300)
    ftp_login(cap, 20)
    ping_sweep(cap, 40)
    port_scan(cap, 60)
    arp_spoof(cap, 90)
    ssh_bruteforce(cap, 110)
    http_bruteforce(cap, 150)
    http_basic_auth(cap, 165)
    dns_tunnel(cap, 185)
    syn_flood(cap, 240)
    icmp_flood(cap, 262)
    return cap
