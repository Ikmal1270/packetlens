"""Builds synthetic packet captures for tests and the demo.

Every scenario is deterministic (fixed seeds and timestamps), so tests and the
sample files are reproducible. Run ``python scripts/generate_samples.py`` to
rewrite the files in ``samples/``.
"""

from __future__ import annotations

import base64
import random
import struct
from pathlib import Path

from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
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
SITES = {
    "www.google.com": "142.250.4.100",
    "www.youtube.com": "142.250.4.100",
    "api.github.com": "140.82.112.4",
    "cdn.jsdelivr.net": "151.101.1.140",
    "fonts.gstatic.com": "151.101.1.140",
    "www.uitm.edu.my": "104.16.132.229",
    "outlook.office.com": "13.107.42.14",
    "teams.microsoft.com": "13.107.42.14",
}
# TTLs as captured: Windows starts at 128, Linux at 64, routers at 255; internet hosts arrive after some hops.
TTLS = {VICTIM: 128, ADMIN: 64, SERVER: 64, GATEWAY: 255, ATTACKER: 64}
AGENTS = {
    VICTIM: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    ADMIN: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
}


def ttl_of(host: str) -> int:
    return TTLS.get(host, 52)


def client_hello(sni: str) -> bytes:
    """A minimal TLS 1.3 ClientHello carrying a server name and ALPN, as a browser sends."""
    name = sni.encode()
    sni_ext = struct.pack("!HH", 0, len(name) + 5) + struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    alpn = b"\x02h2\x08http/1.1"
    alpn_ext = struct.pack("!HHH", 16, len(alpn) + 2, len(alpn)) + alpn
    versions = struct.pack("!HHB", 43, 3, 2) + b"\x03\x04"
    exts = sni_ext + alpn_ext + versions
    body = b"\x03\x03" + bytes(32) + b"\x20" + bytes(32) + struct.pack("!H", 4) + b"\x13\x01\x13\x02\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def server_hello() -> bytes:
    exts = struct.pack("!HHH", 43, 2, 0x0304)
    body = b"\x03\x03" + bytes(32) + b"\x20" + bytes(32) + b"\x13\x01\x00" + struct.pack("!H", len(exts)) + exts
    handshake = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def app_data(rng: random.Random, n: int) -> bytes:
    return b"\x17\x03\x03" + struct.pack("!H", n) + bytes(rng.randbytes(n))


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
        c2s = self.eth(client, server) / IP(src=client, dst=server, ttl=ttl_of(client))
        s2c = self.eth(server, client) / IP(src=server, dst=client, ttl=ttl_of(server))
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

    def tls_session(self, ts, client, server, sni):
        """A TLS 1.3 session: handshake, a few encrypted records, close."""
        sport = self.rng.randint(40000, 65000)
        c2s = self.eth(client, server) / IP(src=client, dst=server, ttl=ttl_of(client))
        s2c = self.eth(server, client) / IP(src=server, dst=client, ttl=ttl_of(server))
        self.add(ts, c2s / TCP(sport=sport, dport=443, flags="S"))
        self.add(ts + 0.02, s2c / TCP(sport=443, dport=sport, flags="SA"))
        self.add(ts + 0.021, c2s / TCP(sport=sport, dport=443, flags="A"))
        self.add(ts + 0.022, c2s / TCP(sport=sport, dport=443, flags="PA") / Raw(client_hello(sni)))
        self.add(ts + 0.045, s2c / TCP(sport=443, dport=sport, flags="PA") / Raw(server_hello()))
        t = ts + 0.05
        for _ in range(self.rng.randint(2, 5)):
            up = app_data(self.rng, self.rng.randint(80, 500))
            down = app_data(self.rng, self.rng.randint(400, 1300))
            self.add(t, c2s / TCP(sport=sport, dport=443, flags="PA") / Raw(up))
            self.add(t + 0.03, s2c / TCP(sport=443, dport=sport, flags="PA") / Raw(down))
            t += 0.05
        self.add(t, c2s / TCP(sport=sport, dport=443, flags="FA"))
        self.add(t + 0.02, s2c / TCP(sport=443, dport=sport, flags="FA"))
        return t

    def dhcp(self, ts, mac, hostname, ip):
        """The four DHCP messages a computer sends when it joins the network."""
        xid = self.rng.randint(1, 2**31)
        raw = bytes.fromhex(mac.replace(":", ""))
        out = (
            Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)
        )
        back = Ether(src=GATEWAY_MAC, dst=mac) / IP(src=GATEWAY, dst=ip, ttl=255) / UDP(sport=67, dport=68)
        ask = [("message-type", "discover"), ("hostname", hostname), "end"]
        request = [("message-type", "request"), ("requested_addr", ip), ("hostname", hostname), "end"]
        self.add(ts, out / BOOTP(chaddr=raw, xid=xid) / DHCP(options=ask))
        offer = [("message-type", "offer"), ("server_id", GATEWAY), "end"]
        self.add(ts + 0.01, back / BOOTP(op=2, yiaddr=ip, chaddr=raw, xid=xid) / DHCP(options=offer))
        self.add(ts + 0.02, out / BOOTP(chaddr=raw, xid=xid) / DHCP(options=request))
        ack = [("message-type", "ack"), ("server_id", GATEWAY), "end"]
        self.add(ts + 0.03, back / BOOTP(op=2, yiaddr=ip, chaddr=raw, xid=xid) / DHCP(options=ack))

    def dns(self, ts, client, name, answer="93.184.216.34", qtype="A"):
        q = (
            self.eth(client, GATEWAY)
            / IP(src=client, dst=GATEWAY, ttl=ttl_of(client))
            / UDP(sport=self.rng.randint(30000, 60000), dport=53)
        )
        qid = self.rng.randint(1, 65535)
        self.add(ts, q / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
        r = self.eth(GATEWAY, client) / IP(src=GATEWAY, dst=client, ttl=255) / UDP(sport=53, dport=q[UDP].sport)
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
    if start == 0:
        cap.dhcp(0.2, VICTIM_MAC, "OFFICE-LAPTOP-23", VICTIM)
        cap.dhcp(0.6, ADMIN_MAC, "it-admin-ubuntu", ADMIN)
    pages = ["/intranet/news", "/intranet/leave-form", "/intranet/staff-directory", "/intranet/payslip"]
    t = start + 1
    while t < start + seconds:
        client = rng.choice([VICTIM, ADMIN])
        site = rng.choice(list(SITES))
        cap.dns(t, client, site, SITES[site])
        end = cap.tls_session(t + 0.03, client, SITES[site], site)
        if rng.random() < 0.3:
            request = (
                f"GET {rng.choice(pages)} HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: {AGENTS[client]}\r\n\r\n"
            )
            cap.tcp_session(
                end + 0.1,
                client,
                SERVER,
                80,
                request=request.encode(),
                response=b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n<html>ok</html>",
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
        cap.add(
            start + i * 0.01,
            Ether(src=ATTACKER_MAC, dst=MACS.get(dst, "00:1a:2b:3c:4d:%02x" % (i % 256)))
            / IP(src=ATTACKER, dst=dst)
            / ICMP(type=8, id=0x1D, seq=i),
        )
        if i in (1, 5, 10, 23):
            cap.add(
                start + i * 0.01 + 0.0004,
                Ether(src=MACS.get(dst, "00:1a:2b:3c:4d:%02x" % (i % 256)), dst=ATTACKER_MAC)
                / IP(src=dst, dst=ATTACKER)
                / ICMP(type=0, id=0x1D, seq=i),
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
                Ether(src=GATEWAY_MAC, dst=SERVER_MAC)
                / IP(src=src, dst=SERVER)
                / TCP(sport=rng.randint(1024, 65535), dport=port, flags="S"),
            )


def icmp_flood(cap: Capture, start: float, seconds: int = 5, pps: int = 500, src: str = "203.0.113.50") -> None:
    for s in range(seconds):
        for k in range(pps):
            cap.add(
                start + s + k / pps,
                Ether(src=GATEWAY_MAC, dst=SERVER_MAC) / IP(src=src, dst=SERVER) / ICMP(type=8) / Raw(bytes(56)),
            )


def udp_flood(cap: Capture, start: float, seconds: int = 4, pps: int = 2500, src: str = "198.51.100.7") -> None:
    for s in range(seconds):
        for k in range(pps):
            cap.add(
                start + s + k / pps,
                Ether(src=GATEWAY_MAC, dst=SERVER_MAC)
                / IP(src=src, dst=SERVER)
                / UDP(sport=4444, dport=9999)
                / Raw(bytes(512)),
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
            start + i * 0.01,
            Ether(src=ATTACKER_MAC, dst=SERVER_MAC)
            / IPv6(src="fd00::66", dst="fd00::10")
            / TCP(sport=41000, dport=port, flags="S"),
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
