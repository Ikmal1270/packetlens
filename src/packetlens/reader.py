"""Streams packets out of pcap and pcapng files.

Parsing uses dpkt, which is several times faster than scapy for read-only
work. Ethernet, Linux cooked capture (SLL and SLL2), raw IP and BSD loopback
link types are supported, with IPv4 and IPv6.
"""

from __future__ import annotations

import gzip
import socket
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

import dpkt

from .models import Packet

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
GZIP_MAGIC = b"\x1f\x8b"

# Ports whose payloads the detectors read. Everything else is dropped early.
PAYLOAD_PORTS = frozenset({21, 23, 25, 53, 67, 68, 80, 110, 143, 587, 8000, 8008, 8080, 8888})
TLS_PORTS = frozenset({443, 853, 993, 995, 8443})  # only TLS handshakes are kept, for the server name
PAYLOAD_LIMIT = 2048


class CaptureError(Exception):
    """The capture file is missing, unreadable or not a pcap/pcapng file."""


def _mac(raw: bytes) -> str:
    return raw.hex(":")


def _ip(raw: bytes) -> str:
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    return socket.inet_ntop(socket.AF_INET6, raw)


def _open(path: Path) -> BinaryIO:
    if not path.exists():
        raise CaptureError(f"{path}: no such file")
    if not path.is_file():
        raise CaptureError(f"{path}: not a file")
    fh: BinaryIO = path.open("rb")
    if fh.read(2) == GZIP_MAGIC:
        fh.close()
        return gzip.open(path, "rb")  # type: ignore[return-value]
    fh.seek(0)
    return fh


def _reader(fh: BinaryIO):
    magic = fh.read(4)
    fh.seek(0)
    try:
        if magic == PCAPNG_MAGIC:
            return dpkt.pcapng.Reader(fh)
        return dpkt.pcap.Reader(fh)
    except (ValueError, dpkt.dpkt.NeedData) as exc:
        raise CaptureError(f"not a pcap or pcapng file ({exc})") from exc


def _network_layer(datalink: int, buf: bytes):
    """Return (src_mac, dst_mac, l3) for one frame, where l3 is a dpkt object."""
    if datalink == dpkt.pcap.DLT_EN10MB:
        eth = dpkt.ethernet.Ethernet(buf)
        return _mac(eth.src), _mac(eth.dst), eth.data
    if datalink == dpkt.pcap.DLT_LINUX_SLL:
        sll = dpkt.sll.SLL(buf)
        return _mac(sll.hdr[: sll.hlen]) if sll.hlen else "", "", sll.data
    if datalink == 276:  # LINKTYPE_LINUX_SLL2
        proto = struct.unpack("!H", buf[:2])[0]
        inner = buf[20:]
        if proto == 0x0800:
            return "", "", dpkt.ip.IP(inner)
        if proto == 0x86DD:
            return "", "", dpkt.ip6.IP6(inner)
        if proto == 0x0806:
            return "", "", dpkt.arp.ARP(inner)
        return "", "", None
    if datalink in (dpkt.pcap.DLT_RAW, 12, 14, 101, 228, 229):
        version = buf[0] >> 4 if buf else 0
        if version == 4:
            return "", "", dpkt.ip.IP(buf)
        if version == 6:
            return "", "", dpkt.ip6.IP6(buf)
        return "", "", None
    if datalink in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
        loop = dpkt.loopback.Loopback(buf)
        return "", "", loop.data
    raise CaptureError(f"unsupported link type {datalink}")


def _decode(ts: float, buf: bytes, datalink: int, no: int = 0) -> Packet:
    pkt = Packet(ts=ts, length=len(buf), proto="OTHER", no=no)
    try:
        pkt.src_mac, pkt.dst_mac, l3 = _network_layer(datalink, buf)
    except (dpkt.dpkt.UnpackError, IndexError, struct.error):
        return pkt

    if isinstance(l3, dpkt.arp.ARP):
        pkt.proto = "ARP"
        pkt.arp_op = l3.op
        if len(l3.spa) == 4 and len(l3.tpa) == 4:
            pkt.arp_sender_ip = _ip(l3.spa)
            pkt.arp_target_ip = _ip(l3.tpa)
        pkt.arp_sender_mac = _mac(l3.sha)
        pkt.src, pkt.dst = pkt.arp_sender_ip, pkt.arp_target_ip
        return pkt

    if isinstance(l3, dpkt.ip.IP):
        if l3.offset:  # a non-first fragment carries no L4 header
            pkt.src, pkt.dst = _ip(l3.src), _ip(l3.dst)
            return pkt
    elif not isinstance(l3, dpkt.ip6.IP6):
        return pkt

    try:
        pkt.src, pkt.dst = _ip(l3.src), _ip(l3.dst)
    except (ValueError, OSError):
        return pkt
    pkt.ttl = l3.ttl if isinstance(l3, dpkt.ip.IP) else l3.hlim
    l4 = l3.data

    if isinstance(l4, dpkt.tcp.TCP):
        pkt.proto = "TCP"
        pkt.sport, pkt.dport, pkt.tcp_flags = l4.sport, l4.dport, l4.flags
        payload = l4.data
    elif isinstance(l4, dpkt.udp.UDP):
        pkt.proto = "UDP"
        pkt.sport, pkt.dport = l4.sport, l4.dport
        payload = l4.data
    elif isinstance(l4, dpkt.icmp.ICMP):
        pkt.proto, pkt.icmp_type = "ICMP", l4.type
        return pkt
    elif isinstance(l4, dpkt.icmp6.ICMP6):
        pkt.proto, pkt.icmp_type = "ICMPv6", l4.type
        return pkt
    else:
        return pkt

    if payload and (
        pkt.sport in PAYLOAD_PORTS
        or pkt.dport in PAYLOAD_PORTS
        or (payload[:1] == b"\x16" and (pkt.dport in TLS_PORTS or pkt.sport in TLS_PORTS))
    ):
        pkt.payload = bytes(payload[:PAYLOAD_LIMIT])
    return pkt


def read_frames(path: str | Path) -> Iterator[tuple[int, float, bytes, int]]:
    """Yield (number, timestamp, raw bytes, link type) for every frame, in file order."""
    path = Path(path)
    with _open(path) as fh:
        reader = _reader(fh)
        datalink = reader.datalink()
        try:
            for no, (ts, buf) in enumerate(reader, start=1):
                yield no, float(ts), bytes(buf), datalink
        except dpkt.dpkt.NeedData:
            return  # a truncated final record: keep what was read


def read_packets(path: str | Path) -> Iterator[Packet]:
    """Yield every packet in a pcap, pcapng or gzipped capture, in file order."""
    for no, ts, buf, datalink in read_frames(path):
        yield _decode(ts, buf, datalink, no)
