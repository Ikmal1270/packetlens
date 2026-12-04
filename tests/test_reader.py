"""Capture formats and link types the reader understands, and how it fails on bad input."""

from __future__ import annotations

import gzip
import shutil

import pytest
from scapy.all import IP, TCP, UDP, CookedLinux, Ether, wrpcap, wrpcapng

import pcapgen
from packetlens.reader import CaptureError, read_packets


def write(path, packets, fmt="pcap"):
    for i, pkt in enumerate(packets):
        pkt.time = pcapgen.T0 + i
    (wrpcapng if fmt == "pcapng" else wrpcap)(str(path), packets)
    return path


SAMPLE = [
    Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
    / IP(src="10.0.0.1", dst="10.0.0.2")
    / TCP(sport=1234, dport=80, flags="S"),
    Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01")
    / IP(src="10.0.0.2", dst="10.0.0.1")
    / UDP(sport=53, dport=5353),
]


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_reads_pcap_and_pcapng(tmp_path, fmt):
    packets = list(read_packets(write(tmp_path / f"x.{fmt}", [p.copy() for p in SAMPLE], fmt)))
    assert [(p.proto, p.src, p.dst, p.sport, p.dport) for p in packets] == [
        ("TCP", "10.0.0.1", "10.0.0.2", 1234, 80),
        ("UDP", "10.0.0.2", "10.0.0.1", 53, 5353),
    ]
    assert packets[0].tcp_flags == 0x02
    assert packets[1].ts - packets[0].ts == pytest.approx(1)


def test_reads_gzipped_capture(tmp_path):
    plain = write(tmp_path / "x.pcap", [p.copy() for p in SAMPLE])
    zipped = tmp_path / "x.pcap.gz"
    with plain.open("rb") as src, gzip.open(zipped, "wb") as dst:
        shutil.copyfileobj(src, dst)
    assert len(list(read_packets(zipped))) == 2


def test_reads_linux_cooked_capture(tmp_path):
    path = write(tmp_path / "sll.pcap", [CookedLinux() / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(dport=22)])
    (pkt,) = read_packets(path)
    assert (pkt.proto, pkt.src, pkt.dport) == ("TCP", "10.1.1.1", 22)


def test_reads_raw_ip_capture(tmp_path):
    path = write(tmp_path / "raw.pcap", [IP(src="10.2.2.2", dst="10.2.2.3") / UDP(dport=161)])
    (pkt,) = read_packets(path)
    assert (pkt.proto, pkt.dst, pkt.dport) == ("UDP", "10.2.2.3", 161)


def test_capture_cut_off_mid_record_keeps_complete_packets(tmp_path):
    path = write(tmp_path / "x.pcap", [p.copy() for p in SAMPLE])
    data = path.read_bytes()
    last = len(SAMPLE[-1])
    path.write_bytes(data[: -(last + 8)])  # cut inside the last record's header
    assert len(list(read_packets(path))) == 1


def test_capture_cut_off_mid_packet_keeps_what_arrived(tmp_path):
    path = write(tmp_path / "x.pcap", [p.copy() for p in SAMPLE])
    path.write_bytes(path.read_bytes()[:-10])
    packets = list(read_packets(path))
    assert len(packets) == 2 and packets[0].proto == "TCP"


def test_missing_file(tmp_path):
    with pytest.raises(CaptureError, match="no such file"):
        list(read_packets(tmp_path / "nope.pcap"))


def test_not_a_capture(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_text("hello, this is not a pcap file at all")
    with pytest.raises(CaptureError, match="not a pcap"):
        list(read_packets(path))


def test_directory_is_rejected(tmp_path):
    with pytest.raises(CaptureError, match="not a file"):
        list(read_packets(tmp_path))
