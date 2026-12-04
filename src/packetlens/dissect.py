"""Translates packets into plain English.

``dissect`` turns one raw frame into a ``PacketView``: Wireshark-style layers
(Ethernet, IP, TCP, then the application protocol), a short info line, and a
sentence that says what the packet does, for readers who do not speak TCP/IP.
Passwords seen in cleartext protocols are masked here too.
"""

from __future__ import annotations

import base64
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

import dpkt

from .reader import _ip, _mac, _network_layer
from .stats import SERVICES, service_name

RAW_LIMIT = 256  # bytes of each packet kept for the hex view
Fields = list[tuple[str, str]]


@dataclass
class Layer:
    name: str
    summary: str
    fields: Fields = field(default_factory=list)


@dataclass
class PacketView:
    """One packet, decoded and explained."""

    no: int
    ts: float
    length: int
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    protocol: str = "Frame"
    info: str = ""
    explain: str = ""
    layers: list[Layer] = field(default_factory=list)
    raw: bytes = b""
    alerts: list[int] = field(default_factory=list)  # indexes into Report.alerts
    secrets: list[bytes] = field(default_factory=list, repr=False)  # redacted from raw before output

    def to_dict(self, start: float | None = None) -> dict[str, Any]:
        return {
            "no": self.no,
            "time": self.ts,
            "relative": round(self.ts - start, 6) if start is not None else None,
            "length": self.length,
            "src": self.src,
            "dst": self.dst,
            "protocol": self.protocol,
            "info": self.info,
            "explain": self.explain,
            "alerts": self.alerts,
            "layers": [{"name": la.name, "summary": la.summary, "fields": dict(la.fields)} for la in self.layers],
            "raw_hex": self.raw.hex(),
        }

    def to_row(self, start: float) -> list[Any]:
        """A compact row for the HTML report's packet explorer."""
        return [
            self.no,
            round(self.ts - start, 6),
            self.src,
            self.dst,
            self.protocol,
            self.length,
            self.info,
            self.explain,
            self.alerts,
            [[la.name, la.summary, la.fields] for la in self.layers],
            base64.b64encode(self.raw).decode(),
        ]


# ----------------------------------------------------------------------------- names
ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "VLAN"}
IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF"}
ICMP_TYPES = {
    0: "Echo reply",
    3: "Destination unreachable",
    4: "Source quench",
    5: "Redirect",
    8: "Echo request",
    11: "Time exceeded",
    12: "Parameter problem",
    13: "Timestamp request",
    14: "Timestamp reply",
}
UNREACHABLE = {
    0: "the network is unreachable",
    1: "the host is unreachable",
    2: "the protocol is unreachable",
    3: "the port is closed",
    4: "the packet needs fragmenting but DF is set",
    9: "the network is blocked",
    10: "the host is blocked",
    13: "the traffic is blocked by a filter",
}
ICMP6_TYPES = {
    1: "Destination unreachable",
    2: "Packet too big",
    3: "Time exceeded",
    128: "Echo request",
    129: "Echo reply",
    133: "Router solicitation",
    134: "Router advertisement",
    135: "Neighbor solicitation",
    136: "Neighbor advertisement",
}
DNS_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
    10: "NULL",
}
DNS_WANTS = {
    "A": "IPv4 address",
    "AAAA": "IPv6 address",
    "MX": "mail servers",
    "TXT": "text records",
    "NS": "name servers",
    "PTR": "host name",
    "CNAME": "canonical name",
    "SRV": "service location",
    "HTTPS": "HTTPS settings",
    "ANY": "every record",
    "SOA": "zone authority",
    "NULL": "raw record",
}
RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name (NXDOMAIN)", 5: "Refused"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3", 0x0300: "SSL 3.0"}
TLS_RECORDS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data", 24: "Heartbeat"}
TLS_HANDSHAKES = {
    1: "Client Hello",
    2: "Server Hello",
    4: "New session ticket",
    8: "Encrypted extensions",
    11: "Certificate",
    12: "Server key exchange",
    13: "Certificate request",
    14: "Server hello done",
    15: "Certificate verify",
    16: "Client key exchange",
    20: "Finished",
}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}
TLS_PORTS = frozenset({443, 853, 993, 995, 8443, 465, 636})
HTTP_PORTS = frozenset({80, 8000, 8008, 8080, 8888})
SECRET_WORDS = ("password", "passwd", "pass", "pwd", "secret", "token")


def _svc(port: int) -> str:
    return f"{port} ({SERVICES[port]})" if port in SERVICES else str(port)


def _mask(secret: str) -> str:
    return (secret[:1] + "•" * (min(len(secret), 10) - 1)) if secret else ""


def _text(data: bytes, limit: int = 120) -> str:
    text = data[:limit].decode("latin-1")
    return "".join(c if c.isprintable() else "." for c in text)


def os_guess(ttl: int) -> str:
    """The usual operating system for a TTL as seen on the wire (after a few hops)."""
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux, macOS, Android or iOS"
    if ttl <= 128:
        return "Windows"
    return "Network device (router, switch or firewall)"


# ----------------------------------------------------------------------------- application layers
def _dns(view: PacketView, data: bytes) -> bool:
    try:
        msg = dpkt.dns.DNS(data)
    except (dpkt.dpkt.UnpackError, IndexError, ValueError, struct.error):
        return False
    mdns = 5353 in (view.sport, view.dport)
    name = "mDNS" if mdns else "DNS"
    questions = [(q.name, DNS_TYPES.get(q.type, str(q.type))) for q in msg.qd]
    answers = []
    for rr in msg.an:
        kind = DNS_TYPES.get(rr.type, str(rr.type))
        if (rr.type, len(rr.rdata)) in ((dpkt.dns.DNS_A, 4), (dpkt.dns.DNS_AAAA, 16)):
            value = _ip(rr.rdata)
        elif rr.type in (dpkt.dns.DNS_CNAME, dpkt.dns.DNS_PTR, dpkt.dns.DNS_NS):
            value = getattr(rr, "cname", "") or getattr(rr, "ptrname", "") or getattr(rr, "nsname", "")
        elif rr.type == dpkt.dns.DNS_MX:
            value = getattr(rr, "mxname", "")
        elif rr.type == dpkt.dns.DNS_TXT:
            value = " ".join(t.decode("latin-1") if isinstance(t, bytes) else str(t) for t in getattr(rr, "text", []))
        else:
            value = f"{len(rr.rdata)} bytes"
        answers.append((rr.name, kind, rr.ttl, value))
    response = msg.qr == dpkt.dns.DNS_R
    fields: Fields = [("Transaction ID", f"0x{msg.id:04x}"), ("Type", "Response" if response else "Query")]
    if response:
        fields.append(("Result", RCODES.get(msg.rcode, str(msg.rcode))))
    for q, t in questions:
        fields.append(("Question", f"{q} ({t})"))
    for n, t, ttl, v in answers:
        fields.append(("Answer", f"{n} {t} {v} (TTL {ttl}s)"))
    q, t = questions[0] if questions else ("?", "A")
    view.protocol = name
    if not response:
        view.info = f"Standard query 0x{msg.id:04x} {t} {q}"
        view.explain = (
            f"{view.src} asks {'the local network' if mdns else 'the DNS server ' + view.dst} for the "
            f"{DNS_WANTS.get(t, t + ' record')} of {q}."
        )
    else:
        values = [v for _, _, _, v in answers]
        view.info = f"Standard query response 0x{msg.id:04x} {t} {q}" + (" " + " ".join(values[:3]) if values else "")
        if msg.rcode == 3:
            view.explain = f"The DNS server says {q} does not exist."
        elif values:
            shown = ", ".join(values[:3]) + (f" and {len(values) - 3} more" if len(values) > 3 else "")
            view.explain = f"The DNS server answers: {q} is {shown}."
        else:
            view.explain = f"The DNS server answers the query for {q} with no records."
    summary = f"{'Response' if response else 'Query'}: {q} {t}"
    view.layers.append(Layer("Domain Name System" if not mdns else "Multicast DNS", summary, fields))
    return True


def _http(view: PacketView, data: bytes) -> bool:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    first = lines[0].decode("latin-1", "replace")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        key, sep, value = line.decode("latin-1", "replace").partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    fields: Fields = []
    if first.startswith("HTTP/"):
        parts = first.split(" ", 2)
        code, reason = (parts[1] if len(parts) > 1 else "?"), (parts[2] if len(parts) > 2 else "")
        fields.append(("Status", f"{code} {reason}".strip()))
        for key in ("server", "content-type", "content-length", "location", "set-cookie"):
            if key in headers:
                value = headers[key] if key != "set-cookie" else headers[key].split("=")[0] + "=…"
                fields.append((key.title(), value))
        view.protocol, view.info = "HTTP", first
        kind = headers.get("content-type", "").split(";")[0]
        view.explain = f"{view.src} replies {code} {reason}".strip() + (f" with {kind}" if kind else "") + "."
        if code in ("301", "302", "303", "307", "308") and "location" in headers:
            view.explain = f"{view.src} redirects the browser to {headers['location']}."
        if code in ("401", "403"):
            view.explain = f"{view.src} refuses access ({code} {reason})."
        view.layers.append(Layer("Hypertext Transfer Protocol", first, fields))
        return True
    parts = first.split(" ")
    if len(parts) < 3 or not parts[2].startswith("HTTP/"):
        return False
    method, uri = parts[0], parts[1]
    host = headers.get("host", view.dst)
    fields += [("Request", first), ("Host", host)]
    for key in ("user-agent", "referer", "content-type", "content-length"):
        if key in headers:
            fields.append((key.title(), headers[key]))
    for line in lines[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() in (b"authorization", b"proxy-authorization", b"cookie"):
            view.secrets.extend(v for v in value.strip().split(b" ")[1:] or [value.strip()] if v)
            if key.strip().lower() == b"cookie":
                view.secrets.extend(c.partition(b"=")[2] for c in value.split(b";") if b"=" in c)
    for part in body.split(b"&"):
        name, _, value = part.partition(b"=")
        if value and any(w.encode() in name.lower() for w in SECRET_WORDS):
            view.secrets.append(value)
    if "authorization" in headers:
        scheme = headers["authorization"].split(" ")[0]
        fields.append(("Authorization", f"{scheme} (credentials masked)"))
    if "cookie" in headers:
        fields.append(("Cookie", f"{len(headers['cookie'].split(';'))} cookies (values hidden)"))
    secret = False
    if body:
        form = parse_qs(body.decode("utf-8", "replace"))
        shown = []
        for key, values in form.items():
            hidden = any(w in key.lower() for w in SECRET_WORDS)
            secret = secret or hidden
            shown.append(f"{key}={_mask(values[0]) if hidden else values[0][:40]}")
        fields.append(("Form data" if form else "Body", ", ".join(shown) if form else f"{len(body)} bytes"))
    view.protocol = "HTTP"
    view.info = f"{method} {uri[:100]} {parts[2]}"
    url = f"http://{host}{uri}"
    view.explain = f"{view.src} requests {url}"
    if method == "POST":
        view.explain = f"{view.src} submits a form to {url}" + (" including a password, in cleartext" if secret else "")
    view.explain += "."
    if "authorization" in headers:
        view.explain += " It sends login credentials in the Authorization header, readable by anyone on the path."
    view.layers.append(Layer("Hypertext Transfer Protocol", f"{method} {uri[:80]}", fields))
    return True


def _tls(view: PacketView, data: bytes) -> bool:
    if len(data) < 5 or data[0] not in TLS_RECORDS or data[1] != 3:
        return False
    rtype, version, length = data[0], struct.unpack("!H", data[1:3])[0], struct.unpack("!H", data[3:5])[0]
    fields: Fields = [
        ("Record", TLS_RECORDS[rtype]),
        ("Version", TLS_VERSIONS.get(version, hex(version))),
        ("Length", f"{length} bytes"),
    ]
    view.protocol = "TLS"
    target = view.dst
    if rtype == 22 and len(data) > 9:
        hs = data[5]
        name = TLS_HANDSHAKES.get(hs, f"Handshake type {hs}")
        fields.append(("Handshake", name))
        if hs in (1, 2):
            sni, alpn, chosen = _hello_extensions(data[5:], client=hs == 1)
            if sni:
                fields.append(("Server name (SNI)", sni))
                target = sni
            if alpn:
                fields.append(("Application protocols", ", ".join(alpn)))
            if chosen:
                fields.append(("Negotiated version", chosen))
        view.info = name + (f" (SNI={target})" if hs == 1 and target != view.dst else "")
        if hs == 1:
            view.explain = (
                f"{view.src} starts an encrypted session with {target}. From here on the contents "
                "cannot be read, only who talks to whom."
            )
        elif hs == 2:
            view.explain = f"{view.src} accepts the encrypted session" + (
                f" using {fields[-1][1]}." if fields[-1][0] == "Negotiated version" else "."
            )
        else:
            view.explain = f"{view.src} and {view.dst} continue setting up encryption ({name.lower()})."
    elif rtype == 23:
        view.info = f"Application Data, {length} bytes"
        view.explain = f"{length:,} bytes of encrypted data from {view.src} to {view.dst}. The contents cannot be read."
    elif rtype == 21:
        view.info = "Alert"
        view.explain = f"{view.src} sends a TLS alert, usually to close the encrypted session."
    else:
        view.info = TLS_RECORDS[rtype]
        view.explain = f"{view.src} switches to the agreed encryption keys."
    view.layers.append(Layer("Transport Layer Security", view.info, fields))
    return True


def _hello_extensions(hs: bytes, client: bool) -> tuple[str, list[str], str]:
    """Pull the server name, ALPN and (server side) negotiated version out of a Hello message."""
    sni, alpn, chosen = "", [], ""
    try:
        pos = 4 + 2 + 32  # handshake header, version, random
        sid = hs[pos]
        pos += 1 + sid
        if client:
            pos += 2 + struct.unpack("!H", hs[pos : pos + 2])[0]  # cipher suites
            pos += 1 + hs[pos]  # compression methods
        else:
            pos += 2 + 1  # chosen cipher suite and compression
        end = pos + 2 + struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2
        while pos + 4 <= min(end, len(hs)):
            etype, elen = struct.unpack("!HH", hs[pos : pos + 4])
            body = hs[pos + 4 : pos + 4 + elen]
            if etype == 0 and client and len(body) > 5:
                sni = body[5 : 5 + struct.unpack("!H", body[3:5])[0]].decode("latin-1")
            elif etype == 16 and len(body) > 2:
                i = 2
                while i < len(body):
                    n = body[i]
                    alpn.append(body[i + 1 : i + 1 + n].decode("latin-1"))
                    i += 1 + n
            elif etype == 43 and not client and len(body) == 2:
                chosen = TLS_VERSIONS.get(struct.unpack("!H", body)[0], "")
            pos += 4 + elen
    except (IndexError, struct.error):
        pass
    return sni, alpn, chosen


def _line_protocol(view: PacketView, data: bytes, name: str, server_port: int) -> bool:
    line = data.split(b"\r\n")[0].decode("latin-1", "replace").strip()
    if not line:
        return False
    from_server = view.sport == server_port
    shown = line
    verb, _, arg = line.partition(" ")
    upper = verb.upper()
    if not from_server:
        if upper == "PASS":
            view.secrets.append(arg.encode("latin-1"))
            shown = f"PASS {_mask(arg)}"
        elif name == "IMAP" and " LOGIN " in f" {line.upper()} ":
            words = line.split(" ")
            if len(words) > 3:
                view.secrets.append(words[3].strip('"').encode("latin-1"))
            shown = " ".join(words[:3]) + " " + _mask(words[3] if len(words) > 3 else "")
        elif upper == "AUTH":
            view.secrets.extend(w.encode("latin-1") for w in line.split(" ")[2:])
            shown = " ".join(line.split(" ")[:2]) + " …"
    view.protocol, view.info = name, shown[:120]
    if from_server:
        view.explain = f"The {name} server replies: {line[:100]}"
    elif upper == "USER":
        view.explain = f"{view.src} logs in to {name} as user {arg}, without encryption."
    elif upper == "PASS":
        view.explain = (
            f"{view.src} sends its {name} password in cleartext. It is masked here, but anyone "
            "capturing this traffic can read it."
        )
    elif name == "IMAP" and "LOGIN" in line.upper():
        view.explain = f"{view.src} logs in to IMAP with a username and password in cleartext (masked here)."
    elif upper == "AUTH":
        view.explain = f"{view.src} authenticates to {name}; the credentials are only base64-encoded, not encrypted."
    else:
        view.explain = f"{view.src} sends the {name} command {verb.upper()}."
    view.layers.append(
        Layer(f"{name} ({'response' if from_server else 'request'})", shown[:100], [("Line", shown[:200])])
    )
    return True


def _dhcp(view: PacketView, data: bytes) -> bool:
    try:
        msg = dpkt.dhcp.DHCP(data)
    except (dpkt.dpkt.UnpackError, IndexError, ValueError, struct.error):
        return False
    opts = dict(msg.opts)
    kind = DHCP_TYPES.get(opts.get(53, b"\x00")[0], "Message")
    client = _mac(msg.chaddr[:6])
    host = opts.get(12, b"").decode("latin-1")
    fields: Fields = [("Message", kind), ("Client MAC", client)]
    if host:
        fields.append(("Host name", host))
    offered = _ip(struct.pack("!I", msg.yiaddr)) if msg.yiaddr else ""
    if offered:
        fields.append(("Your IP", offered))
    if 50 in opts and len(opts[50]) == 4:
        fields.append(("Requested IP", _ip(opts[50])))
    view.protocol, view.info = "DHCP", f"DHCP {kind}" + (f" - {host}" if host else "")
    who = host or client
    view.explain = {
        "Discover": f"{who} looks for a DHCP server to get an IP address.",
        "Offer": f"The DHCP server {view.src} offers {offered or 'an address'} to {client}.",
        "Request": f"{who} asks to use the offered IP address.",
        "ACK": f"The DHCP server confirms {offered or 'the address'} for {client}.",
        "Release": f"{who} gives its IP address back.",
    }.get(kind, f"DHCP {kind.lower()} from {who}.")
    view.layers.append(Layer("Dynamic Host Configuration Protocol", view.info, fields))
    return True


def _ntp(view: PacketView, data: bytes) -> bool:
    if len(data) < 48:
        return False
    mode, stratum = data[0] & 7, data[1]
    view.protocol = "NTP"
    view.info = {3: "NTP client request", 4: "NTP server reply"}.get(mode, f"NTP mode {mode}")
    view.explain = (
        f"{view.src} asks {view.dst} for the current time."
        if mode == 3
        else f"{view.src} tells {view.dst} the current time (stratum {stratum})."
    )
    view.layers.append(Layer("Network Time Protocol", view.info, [("Mode", str(mode)), ("Stratum", str(stratum))]))
    return True


def _application(view: PacketView, proto: str, data: bytes) -> bool:
    ports = (view.sport, view.dport)
    if 53 in ports or 5353 in ports:
        return _dns(view, data)
    if proto == "UDP" and (67 in ports or 68 in ports):
        return _dhcp(view, data)
    if proto == "UDP" and 123 in ports:
        return _ntp(view, data)
    if proto != "TCP":
        return False
    if data[:4] == b"SSH-":
        banner = data.split(b"\r\n")[0].decode("latin-1", "replace")
        view.protocol, view.info = "SSH", banner
        view.explain = f"{view.src} announces its SSH software: {banner}. The rest of the session is encrypted."
        view.layers.append(Layer("SSH Protocol", banner, [("Banner", banner)]))
        return True
    if 22 in ports:
        view.protocol, view.info = "SSH", f"Encrypted packet, {len(data)} bytes"
        view.explain = f"{len(data):,} bytes of encrypted SSH traffic. The contents cannot be read."
        view.layers.append(Layer("SSH Protocol", "Encrypted packet", [("Length", f"{len(data)} bytes")]))
        return True
    looks_tls = data[:1] in (b"\x16", b"\x17") and data[1:2] == b"\x03"
    if (ports[0] in TLS_PORTS or ports[1] in TLS_PORTS or looks_tls) and _tls(view, data):
        return True
    if (view.sport in HTTP_PORTS or view.dport in HTTP_PORTS or data[:5] in (b"GET /", b"POST ", b"HTTP/")) and _http(
        view, data
    ):
        return True
    for port, name in ((21, "FTP"), (110, "POP3"), (143, "IMAP"), (25, "SMTP"), (587, "SMTP")):
        if port in ports:
            return _line_protocol(view, data, name, port)
    return False


# ----------------------------------------------------------------------------- transport and below
TCP_FLAGS = [
    (0x02, "SYN"),
    (0x10, "ACK"),
    (0x08, "PSH"),
    (0x01, "FIN"),
    (0x04, "RST"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
]


def _tcp_flags(flags: int) -> str:
    return ", ".join(name for bit, name in TCP_FLAGS if flags & bit) or "none"


def _tcp(view: PacketView, tcp, ip_layer) -> None:
    flags = tcp.flags
    names = _tcp_flags(flags)
    payload = bytes(tcp.data)
    fields: Fields = [
        ("Source port", _svc(tcp.sport)),
        ("Destination port", _svc(tcp.dport)),
        ("Sequence number", str(tcp.seq)),
        ("Acknowledgment", str(tcp.ack) if flags & 0x10 else "-"),
        ("Flags", f"0x{flags:03x} ({names})"),
        ("Window", str(tcp.win)),
        ("Payload", f"{len(payload)} bytes"),
    ]
    try:
        opts = []
        for kind, value in dpkt.tcp.parse_opts(tcp.opts):
            if kind == dpkt.tcp.TCP_OPT_MSS and len(value) == 2:
                opts.append(f"MSS {struct.unpack('!H', value)[0]}")
            elif kind == dpkt.tcp.TCP_OPT_WSCALE and value:
                opts.append(f"window scale {value[0]}")
            elif kind == dpkt.tcp.TCP_OPT_SACKOK:
                opts.append("SACK permitted")
            elif kind == dpkt.tcp.TCP_OPT_TIMESTAMP:
                opts.append("timestamps")
        if opts:
            fields.append(("Options", ", ".join(opts)))
    except (ValueError, struct.error):
        pass
    view.layers.append(
        Layer("Transmission Control Protocol", f"Src Port: {tcp.sport}, Dst Port: {tcp.dport}, [{names}]", fields)
    )
    view.protocol = "TCP"
    view.info = f"{tcp.sport} → {tcp.dport} [{names}] Seq={tcp.seq}" + (f" Len={len(payload)}" if payload else "")
    s, d = view.src, view.dst
    server = tcp.dport if (tcp.dport in SERVICES or tcp.dport < tcp.sport) else tcp.sport
    svc = f"port {server}" + (f" ({SERVICES[server]})" if server in SERVICES else "")
    if flags & 0x02 and not flags & 0x10:
        stealth = ""
        view.explain = f"{s} asks {d} to open a connection on {svc}."
        if flags & 0x01:
            stealth = " The SYN and FIN flags together never occur in normal traffic."
        view.explain += stealth
    elif flags & 0x02 and flags & 0x10:
        view.explain = f"{s} accepts the connection from {d} on {svc}: the port is open."
    elif flags & 0x04:
        view.explain = (
            f"{s} refuses the connection on {svc}: the port is closed."
            if flags & 0x10 and not payload
            else f"{s} abruptly resets its connection with {d}."
        )
    elif flags == 0:
        view.explain = (
            f"{s} sends a TCP packet with no flags set to {d} ({svc}). Real traffic never does this; "
            "it is a NULL scan probe."
        )
    elif flags & 0x01 and flags & 0x20 and flags & 0x08 and not flags & 0x10:
        view.explain = f"{s} sends a FIN+PSH+URG packet to {d} ({svc}): an Xmas scan probe, not normal traffic."
    elif flags == 0x01:
        view.explain = f"{s} sends a lone FIN to {d} ({svc}) without a connection: a FIN scan probe."
    elif flags & 0x01:
        view.explain = f"{s} finishes sending and closes its side of the connection with {d}."
    elif payload:
        view.explain = f"{s} sends {len(payload):,} bytes on {svc} to {d}."
    else:
        view.explain = f"{s} acknowledges data received from {d}."
    if payload:
        _application(view, "TCP", payload)


def _udp(view: PacketView, udp) -> None:
    payload = bytes(udp.data)
    view.layers.append(
        Layer(
            "User Datagram Protocol",
            f"Src Port: {udp.sport}, Dst Port: {udp.dport}",
            [
                ("Source port", _svc(udp.sport)),
                ("Destination port", _svc(udp.dport)),
                ("Length", str(udp.ulen)),
                ("Payload", f"{len(payload)} bytes"),
            ],
        )
    )
    view.protocol = "UDP"
    view.info = f"{udp.sport} → {udp.dport} Len={len(payload)}"
    view.explain = f"{view.src} sends a {len(payload):,}-byte UDP message to {view.dst} on port {_svc(udp.dport)}."
    if payload:
        _application(view, "UDP", payload)


def _icmp(view: PacketView, icmp, v6: bool) -> None:
    names = ICMP6_TYPES if v6 else ICMP_TYPES
    kind = names.get(icmp.type, f"Type {icmp.type}")
    fields: Fields = [("Type", f"{icmp.type} ({kind})"), ("Code", str(icmp.code))]
    echo_request, echo_reply = (128, 129) if v6 else (8, 0)
    s, d = view.src, view.dst
    if icmp.type in (echo_request, echo_reply):
        try:
            ident, seq = struct.unpack("!HH", bytes(icmp.data)[:4])
            fields += [("Identifier", str(ident)), ("Sequence", str(seq))]
            kind += f" id=0x{ident:04x} seq={seq}"
        except struct.error:
            pass
    view.protocol, view.info = "ICMPv6" if v6 else "ICMP", kind
    if icmp.type == echo_request:
        view.explain = f"{s} pings {d} to check whether it is reachable."
    elif icmp.type == echo_reply:
        view.explain = f"{s} answers a ping from {d}: it is up."
    elif not v6 and icmp.type == 3:
        view.explain = f"{s} tells {d} that {UNREACHABLE.get(icmp.code, 'the destination is unreachable')}."
    elif icmp.type == (3 if v6 else 11):
        view.explain = f"{s} tells {d} its packet ran out of hops on the way, as traceroute provokes on purpose."
    elif v6 and icmp.type == 135:
        view.explain = f"{s} asks which device has an IPv6 address (the IPv6 version of ARP)."
    elif v6 and icmp.type == 136:
        view.explain = f"{s} announces the hardware address for an IPv6 address."
    else:
        view.explain = f"{s} sends {d} an ICMP {kind.lower()} message."
    view.layers.append(Layer("Internet Control Message Protocol" + ("v6" if v6 else ""), kind, fields))


def dissect(no: int, ts: float, buf: bytes, datalink: int) -> PacketView:
    """Decode one raw frame into layers and a plain-English explanation.

    Passwords, authentication tokens and cookie values are masked in the explanation and
    overwritten with ``*`` in the raw bytes, so they never reach a report.
    """
    view = _dissect(no, ts, buf, datalink)
    raw = view.raw
    for secret in view.secrets:
        if len(secret) >= 2:
            raw = raw.replace(secret, b"*" * len(secret))
    view.raw = raw
    return view


def _dissect(no: int, ts: float, buf: bytes, datalink: int) -> PacketView:
    view = PacketView(no=no, ts=ts, length=len(buf), raw=buf[:RAW_LIMIT])
    moment = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
    view.layers.append(
        Layer("Frame", f"Frame {no}: {len(buf)} bytes", [("Arrival time", moment), ("Length", f"{len(buf)} bytes")])
    )
    try:
        src_mac, dst_mac, l3 = _network_layer(datalink, buf)
    except Exception:  # malformed frames are explained, never fatal
        view.info = view.explain = "Malformed or unsupported frame."
        return view
    if src_mac:
        eth_type = struct.unpack("!H", buf[12:14])[0] if len(buf) >= 14 and datalink == 1 else 0
        broadcast = dst_mac == "ff:ff:ff:ff:ff:ff"
        view.layers.append(
            Layer(
                "Ethernet II",
                f"Src: {src_mac}, Dst: {dst_mac}",
                [
                    ("Source MAC", src_mac),
                    ("Destination MAC", dst_mac + (" (broadcast: every device)" if broadcast else "")),
                    ("Type", ETHERTYPES.get(eth_type, hex(eth_type)) if eth_type else "-"),
                ],
            )
        )
        view.src, view.dst = src_mac, dst_mac

    if isinstance(l3, dpkt.arp.ARP):
        op = {1: "request", 2: "reply"}.get(l3.op, str(l3.op))
        sip = _ip(l3.spa) if len(l3.spa) == 4 else "?"
        tip = _ip(l3.tpa) if len(l3.tpa) == 4 else "?"
        smac = _mac(l3.sha)
        view.layers.append(
            Layer(
                "Address Resolution Protocol",
                f"({op})",
                [
                    ("Operation", op),
                    ("Sender MAC", smac),
                    ("Sender IP", sip),
                    ("Target MAC", _mac(l3.tha)),
                    ("Target IP", tip),
                ],
            )
        )
        view.protocol, view.src, view.dst = "ARP", smac, view.dst or "broadcast"
        if l3.op == 1 and sip == tip:
            view.info = f"Gratuitous ARP for {sip}"
            view.explain = f"{smac} announces to the network that it owns {sip}."
        elif l3.op == 1:
            view.info = f"Who has {tip}? Tell {sip}"
            view.explain = f"{sip} asks the whole network: which device has {tip}?"
        else:
            view.info = f"{sip} is at {smac}"
            view.explain = f"{smac} answers: {sip} is at {smac}. Devices will now send {sip}'s traffic to it."
        return view

    if isinstance(l3, dpkt.ip.IP):
        flags = [n for on, n in ((l3.df, "Don't fragment"), (l3.mf, "More fragments")) if on]
        view.src, view.dst = _ip(l3.src), _ip(l3.dst)
        guess = os_guess(l3.ttl)
        view.layers.append(
            Layer(
                "Internet Protocol Version 4",
                f"Src: {view.src}, Dst: {view.dst}",
                [
                    ("Source", view.src),
                    ("Destination", view.dst),
                    ("Time to live", f"{l3.ttl}" + (f" (typical of {guess})" if guess else "")),
                    ("Protocol", f"{l3.p} ({IP_PROTOCOLS.get(l3.p, 'other')})"),
                    ("Total length", f"{l3.len} bytes"),
                    ("Identification", f"0x{l3.id:04x}"),
                    ("Flags", ", ".join(flags) or "none"),
                ],
            )
        )
        if l3.offset:
            view.protocol, view.info = "IPv4", "Fragmented IP packet"
            view.explain = f"A fragment of a larger packet from {view.src} to {view.dst}."
            return view
        l4, v6 = l3.data, False
    elif isinstance(l3, dpkt.ip6.IP6):
        view.src, view.dst = _ip(l3.src), _ip(l3.dst)
        view.layers.append(
            Layer(
                "Internet Protocol Version 6",
                f"Src: {view.src}, Dst: {view.dst}",
                [
                    ("Source", view.src),
                    ("Destination", view.dst),
                    ("Hop limit", str(l3.hlim)),
                    ("Next header", f"{l3.nxt} ({IP_PROTOCOLS.get(l3.nxt, 'other')})"),
                    ("Payload length", f"{l3.plen} bytes"),
                ],
            )
        )
        l4, v6 = l3.data, True
    else:
        view.info = "Non-IP frame"
        view.explain = "A link-layer frame that does not carry IP traffic."
        return view

    if isinstance(l4, dpkt.tcp.TCP):
        view.sport, view.dport = l4.sport, l4.dport
        _tcp(view, l4, l3)
    elif isinstance(l4, dpkt.udp.UDP):
        view.sport, view.dport = l4.sport, l4.dport
        _udp(view, l4)
    elif isinstance(l4, dpkt.icmp.ICMP | dpkt.icmp6.ICMP6):
        _icmp(view, l4, v6 or isinstance(l4, dpkt.icmp6.ICMP6))
    else:
        proto = IP_PROTOCOLS.get(l3.p if not v6 else l3.nxt, "IP")
        view.protocol, view.info = proto, f"{proto} packet"
        view.explain = f"{view.src} sends a {proto} packet to {view.dst}."
    return view


def service_label(port: int) -> str:
    return service_name(port)
