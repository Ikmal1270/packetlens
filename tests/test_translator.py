"""The packet translator: decoding, plain-English explanations, extracted information and the explorer."""

from __future__ import annotations

import base64
import gzip
import json
import re

import pytest
from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

import pcapgen
from packetlens import Severity, analyze
from packetlens.cli import main
from packetlens.dissect import RAW_LIMIT, dissect, os_guess
from packetlens.reader import read_frames
from packetlens.report import html

C, S = "10.0.0.5", "10.0.0.9"


def explain(tmp_path, pkt):
    """Write one packet, read it back and dissect it."""
    pkt.time = pcapgen.T0
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [pkt])
    return dissect(*next(read_frames(path)))


def eth():
    return Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")


# --------------------------------------------------------------------------- explanations
def test_tcp_handshake_and_refusal(tmp_path):
    syn = explain(tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=50000, dport=22, flags="S"))
    assert syn.protocol == "TCP"
    assert syn.explain == f"{C} asks {S} to open a connection on port 22 (SSH)."
    ok = explain(tmp_path, eth() / IP(src=S, dst=C) / TCP(sport=22, dport=50000, flags="SA"))
    assert "the port is open" in ok.explain
    refused = explain(tmp_path, eth() / IP(src=S, dst=C) / TCP(sport=23, dport=50000, flags="RA"))
    assert "the port is closed" in refused.explain


@pytest.mark.parametrize(("flags", "words"), [("", "NULL scan"), ("FPU", "Xmas scan"), ("F", "FIN scan")])
def test_scan_probes_are_called_out(tmp_path, flags, words):
    view = explain(tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=40000, dport=80, flags=flags))
    assert words in view.explain


def test_dns_query_and_answer(tmp_path):
    q = explain(
        tmp_path, eth() / IP(src=C, dst=S) / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    assert q.protocol == "DNS"
    assert q.explain == f"{C} asks the DNS server {S} for the IPv4 address of example.com."
    a = explain(
        tmp_path,
        eth()
        / IP(src=S, dst=C)
        / UDP(sport=53, dport=5000)
        / DNS(qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34")),
    )
    assert a.explain == "The DNS server answers: example.com is 93.184.216.34."
    nx = explain(
        tmp_path,
        eth() / IP(src=S, dst=C) / UDP(sport=53, dport=5000) / DNS(qr=1, rcode=3, qd=DNSQR(qname="nope.example")),
    )
    assert "does not exist" in nx.explain


def test_http_request_masks_passwords_everywhere(tmp_path):
    body = b"user=alice&password=Hunter2!x"
    req = b"POST /login HTTP/1.1\r\nHost: shop.local\r\nCookie: sid=SESSIONTOKEN123\r\n\r\n" + body
    view = explain(tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=50000, dport=80, flags="PA") / Raw(req))
    assert view.protocol == "HTTP"
    assert view.explain == f"{C} submits a form to http://shop.local/login including a password, in cleartext."
    fields = dict(view.layers[-1].fields)
    assert fields["Form data"] == "user=alice, password=H••••••••"
    assert fields["Cookie"] == "1 cookies (values hidden)"
    assert b"Hunter2!x" not in view.raw and b"SESSIONTOKEN123" not in view.raw
    assert b"*********" in view.raw


def test_http_basic_auth_is_redacted(tmp_path):
    token = base64.b64encode(b"admin:secret99")
    req = b"GET /api HTTP/1.1\r\nHost: nas.local\r\nAuthorization: Basic " + token + b"\r\n\r\n"
    view = explain(tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=50000, dport=8080, flags="PA") / Raw(req))
    assert "Authorization header" in view.explain
    assert token not in view.raw


def test_http_response(tmp_path):
    resp = b"HTTP/1.1 302 Found\r\nLocation: https://shop.local/\r\n\r\n"
    view = explain(tmp_path, eth() / IP(src=S, dst=C) / TCP(sport=80, dport=50000, flags="PA") / Raw(resp))
    assert view.explain == f"{S} redirects the browser to https://shop.local/."


def test_tls_client_hello_names_the_site(tmp_path):
    hello = pcapgen.client_hello("bank.example.com")
    view = explain(tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=50000, dport=443, flags="PA") / Raw(hello))
    assert view.protocol == "TLS"
    assert view.info == "Client Hello (SNI=bank.example.com)"
    assert "encrypted session with bank.example.com" in view.explain
    assert dict(view.layers[-1].fields)["Application protocols"] == "h2, http/1.1"


def test_ftp_password_is_masked(tmp_path):
    view = explain(
        tmp_path, eth() / IP(src=C, dst=S) / TCP(sport=50000, dport=21, flags="PA") / Raw(b"PASS letmein\r\n")
    )
    assert view.protocol == "FTP"
    assert view.info == "PASS l••••••"
    assert "in cleartext" in view.explain
    assert b"letmein" not in view.raw


def test_arp_and_gratuitous_arp(tmp_path):
    ask = explain(
        tmp_path,
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, psrc=C, hwsrc="00:11:22:33:44:55", pdst=S, hwdst="00:00:00:00:00:00"),
    )
    assert ask.explain == f"{C} asks the whole network: which device has {S}?"
    gratuitous = explain(
        tmp_path,
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, psrc=C, hwsrc="00:11:22:33:44:55", pdst=C, hwdst="00:00:00:00:00:00"),
    )
    assert "announces" in gratuitous.explain


def test_icmp(tmp_path):
    ping = explain(tmp_path, eth() / IP(src=C, dst=S) / ICMP(type=8))
    assert ping.explain == f"{C} pings {S} to check whether it is reachable."
    closed = explain(tmp_path, eth() / IP(src=S, dst=C) / ICMP(type=3, code=3))
    assert closed.explain == f"{S} tells {C} that the port is closed."


def test_dhcp_discover_gives_the_host_name(tmp_path):
    cap = pcapgen.Capture()
    cap.dhcp(0, "00:11:22:33:44:55", "FINANCE-PC", "10.0.0.50")
    path = cap.write(tmp_path / "dhcp.pcap")
    discover = dissect(*next(read_frames(path)))
    assert discover.info == "DHCP Discover - FINANCE-PC"
    assert discover.explain == "FINANCE-PC looks for a DHCP server to get an IP address."


def test_malformed_frames_never_crash(tmp_path):
    for junk in (b"", b"\x00", b"\xff" * 14, bytes(range(60)), b"\x00" * 14 + b"\x45" + b"\x00" * 5):
        view = dissect(1, pcapgen.T0, junk, 1)
        assert view.explain


def test_raw_bytes_are_capped(tmp_path):
    view = explain(tmp_path, eth() / IP(src=C, dst=S) / UDP(dport=9) / Raw(bytes(1200)))
    assert view.length > RAW_LIMIT and len(view.raw) == RAW_LIMIT


def test_os_guess():
    assert os_guess(128) == "Windows"
    assert os_guess(63).startswith("Linux")
    assert os_guess(250).startswith("Network device")
    assert os_guess(0) == ""


# --------------------------------------------------------------------------- engine, extraction, explorer
@pytest.fixture(scope="session")
def full_report(demo):
    return analyze(demo, max_packets=50_000)


def test_every_packet_is_decoded_and_flagged_ones_are_linked(full_report):
    assert len(full_report.packets) == full_report.stats.packets
    assert not full_report.packets_truncated
    by_no = {p.no: p for p in full_report.packets}
    for index, alert in enumerate(full_report.alerts):
        assert alert.packets, alert.rule
        for no in alert.packets[:50]:
            assert index in by_no[no].alerts


def test_decoding_keeps_flagged_packets_beyond_the_limit(demo):
    report = analyze(demo, max_packets=100)
    assert report.packets_truncated
    numbers = [p.no for p in report.packets]
    assert numbers[:100] == list(range(1, 101))
    assert any(p.no > 100 and p.alerts for p in report.packets)


def test_severity_filter_keeps_packet_links_right(demo):
    report = analyze(demo, max_packets=50_000)
    report.keep_severity(Severity.HIGH)
    assert all(a.severity >= Severity.HIGH for a in report.alerts)
    for view in report.packets:
        for i in view.alerts:
            assert view.no in report.alerts[i].packets


def test_extracted_information(full_report):
    ex = full_report.artifacts
    hosts = {h["ip"]: h for h in ex["hosts"]}
    laptop = hosts[pcapgen.VICTIM]
    assert laptop["names"] == ["OFFICE-LAPTOP-23"]
    assert laptop["os_guess"] == "Windows"
    assert pcapgen.ATTACKER_MAC in laptop["macs"]  # the ARP spoofer claimed this address
    server = hosts[pcapgen.SERVER]
    assert {"21 (FTP)", "22 (SSH)", "80 (HTTP)"} <= set(server["open_ports"])
    assert hosts["142.250.4.100"]["macs"] == []  # internet hosts: the MAC would be the router's
    assert {"www.google.com", "api.github.com"} <= {d["name"] for d in ex["domains"]}
    assert {t["name"] for t in ex["tls_servers"]} == set(pcapgen.SITES)
    hydra = next(r for r in ex["http_requests"] if "Hydra" in r["user_agent"])
    assert hydra["url"] == "http://intranet.local/wp-login.php" and hydra["status"] == "200 OK"


def test_html_explorer_data_and_safety(full_report):
    page = html.render(full_report)
    blob = re.search(r'id="packet-data" type="application/octet-stream">([^<]*)<', page).group(1)
    rows = json.loads(gzip.decompress(base64.b64decode(blob)))
    assert len(rows) == full_report.stats.packets
    first = rows[0]
    assert first[0] == 1 and first[4] == "DHCP" and "OFFICE-LAPTOP-23" in first[7]
    raw = b"".join(base64.b64decode(r[10]) for r in rows)
    for secret in (b"Summer2026!", b"Backup#2025"):
        assert secret not in raw
    assert "innerHTML" not in html.PACKET_JS  # capture content is only ever set as text


# --------------------------------------------------------------------------- packets command
def test_packets_command_lists_and_filters(demo, capsys):
    assert main(["packets", str(demo), "--proto", "DNS", "-n", "3"]) == 0
    out = capsys.readouterr().out
    assert "asks the DNS server" in out and "3 packets" in out


def test_packets_command_flagged_json(demo, capsys):
    assert main(["packets", str(demo), "--flagged", "--proto", "FTP", "--json", "-"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["info"] for r in rows] == ["USER alice", "PASS S•••••••••", "230 User logged in"]
    assert all(r["alerts"] for r in rows)
    assert b"Summer2026!".hex() not in "".join(r["raw_hex"] for r in rows)


def test_packets_command_one_packet(demo, capsys):
    assert main(["packets", str(demo), "--packet", "14"]) == 0
    out = capsys.readouterr().out
    assert "Packet 14" in out and "Transport Layer Security" in out and "Raw bytes" in out


def test_packets_command_no_match(demo, capsys):
    assert main(["packets", str(demo), "--host", "10.99.99.99"]) == 0
    assert "No packets match" in capsys.readouterr().out
