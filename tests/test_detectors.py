"""Each detector catches its attack, reports the right evidence, and stays quiet on normal traffic."""

from __future__ import annotations

import pytest

import pcapgen
from conftest import rules_of
from packetlens import Severity, analyze
from packetlens.config import load_config
from packetlens.detectors.base import SlidingCount, SlidingDistinct, compress_ports, entropy
from packetlens.detectors.dns import split_domain


def only(report, rule):
    found = [a for a in report.alerts if a.rule == rule]
    assert found, f"{rule} not raised; got {rules_of(report)}"
    return found


# --------------------------------------------------------------------------- normal traffic
def test_normal_traffic_raises_nothing(build):
    report = analyze(build("baseline"))
    assert report.stats.packets > 500
    assert report.alerts == []


def test_long_normal_traffic_raises_nothing(tmp_path):
    cap = pcapgen.Capture(seed=99)
    pcapgen.baseline(cap, 0, 900)
    assert analyze(cap.write(tmp_path / "long.pcap")).alerts == []


# --------------------------------------------------------------------------- reconnaissance
def test_syn_port_scan(build):
    report = analyze(build("syn-scan", lambda c: pcapgen.port_scan(c, 30)))
    (alert,) = only(report, "PL-SCAN-PORT")
    assert alert.src == pcapgen.ATTACKER and alert.dst == pcapgen.SERVER
    assert alert.evidence["ports_probed"] == 1024
    assert alert.evidence["scan_type"] == "TCP SYN (half-open) scan"
    assert alert.severity is Severity.HIGH
    assert alert.evidence["open_ports_found"] == "21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS)"  # 3306 is out of range
    assert alert.technique.id == "T1046"


@pytest.mark.parametrize(("flags", "kind"), [("F", "TCP FIN scan"), ("", "TCP NULL scan"), ("FPU", "TCP Xmas scan")])
def test_stealth_scans_are_named_and_rated_higher(build, flags, kind):
    report = analyze(build(f"scan-{flags or 'null'}", lambda c: pcapgen.port_scan(c, 30, range(1, 201), flags=flags)))
    (alert,) = only(report, "PL-SCAN-PORT")
    assert alert.evidence["scan_type"] == kind
    assert alert.severity is Severity.HIGH  # 200 ports is medium, bumped one level for stealth


def test_small_scan_below_threshold_is_ignored(build):
    report = analyze(build("tiny-scan", lambda c: pcapgen.port_scan(c, 30, range(20, 30))))
    assert "PL-SCAN-PORT" not in rules_of(report)


def test_ipv6_scan(build):
    report = analyze(build("v6-scan", lambda c: pcapgen.ipv6_scan(c, 10)))
    (alert,) = only(report, "PL-SCAN-PORT")
    assert alert.src == "fd00::66" and alert.dst == "fd00::10"


def test_ping_sweep(build):
    report = analyze(build("ping", lambda c: pcapgen.ping_sweep(c, 10)))
    (alert,) = only(report, "PL-SCAN-PING")
    assert alert.evidence["hosts_pinged"] == 254
    assert alert.technique.id == "T1018"


# --------------------------------------------------------------------------- denial of service
def test_syn_flood_from_spoofed_sources(build):
    report = analyze(build("synflood", lambda c: pcapgen.syn_flood(c, 20, seconds=6, pps=700)))
    (alert,) = only(report, "PL-DOS-SYN")
    assert alert.dst == pcapgen.SERVER
    assert alert.evidence["peak_packets_per_second"] >= 700
    assert alert.evidence["spoofed_sources_likely"] == "yes"
    assert alert.src.endswith("sources")
    assert alert.technique.id == "T1499.001"


def test_icmp_flood_from_one_source(build):
    report = analyze(build("icmpflood", lambda c: pcapgen.icmp_flood(c, 20)))
    (alert,) = only(report, "PL-DOS-ICMP")
    assert alert.src == "203.0.113.50"
    assert alert.evidence["spoofed_sources_likely"] == "no"


def test_udp_flood(build):
    report = analyze(build("udpflood", lambda c: pcapgen.udp_flood(c, 20)))
    (alert,) = only(report, "PL-DOS-UDP")
    assert alert.evidence["target_port"] == "9999 (9999)"
    assert alert.severity is Severity.MEDIUM


def test_short_burst_is_not_a_flood(build):
    report = analyze(build("burst", lambda c: pcapgen.syn_flood(c, 20, seconds=1, pps=900)))
    assert "PL-DOS-SYN" not in rules_of(report)


# --------------------------------------------------------------------------- credential attacks
def test_ssh_brute_force(build):
    report = analyze(build("ssh-brute", lambda c: pcapgen.ssh_bruteforce(c, 10, attempts=120)))
    (alert,) = only(report, "PL-BRUTE-SVC")
    assert alert.count == 120
    assert alert.evidence["service"] == "22/tcp (SSH)"
    assert alert.severity is Severity.HIGH


def test_rdp_brute_force(build):
    report = analyze(build("rdp-brute", lambda c: pcapgen.ssh_bruteforce(c, 10, attempts=30, port=3389)))
    (alert,) = only(report, "PL-BRUTE-SVC")
    assert "RDP" in alert.title


def test_http_login_brute_force(build):
    report = analyze(build("http-brute", lambda c: pcapgen.http_bruteforce(c, 10)))
    (alert,) = only(report, "PL-BRUTE-HTTP")
    assert alert.evidence["login_url"] == "http://intranet.local/wp-login.php"
    assert alert.evidence["post_requests"] == 60
    assert alert.evidence["top_usernames"] == "admin"
    assert "200 x59" in alert.evidence["responses"] and "302 x1" in alert.evidence["responses"]


def test_admin_ssh_session_is_not_brute_force(build):
    assert "PL-BRUTE-SVC" not in rules_of(analyze(build("baseline")))


# --------------------------------------------------------------------------- man in the middle
def test_arp_spoofing_between_gateway_and_victim(build):
    report = analyze(build("arp", lambda c: pcapgen.arp_spoof(c, 5, seconds=40)))
    alerts = only(report, "PL-ARP-SPOOF")
    assert {a.dst for a in alerts} == {pcapgen.GATEWAY, pcapgen.VICTIM}
    for alert in alerts:
        assert alert.src == pcapgen.ATTACKER_MAC
        assert alert.severity is Severity.CRITICAL
        assert alert.evidence["spoofing_mac"] == pcapgen.ATTACKER_MAC
    gateway = next(a for a in alerts if a.dst == pcapgen.GATEWAY)
    assert gateway.evidence["original_mac"] == pcapgen.GATEWAY_MAC


# --------------------------------------------------------------------------- DNS
def test_dns_tunneling(build):
    report = analyze(build("dns-tunnel", lambda c: pcapgen.dns_tunnel(c, 10)))
    (alert,) = only(report, "PL-DNS-TUNNEL")
    assert alert.dst == "sync-cdn-telemetry.com"
    assert alert.evidence["unique_subdomains"] == 150
    assert alert.evidence["average_entropy_bits"] > 4
    assert "TXT" in alert.evidence["query_types"]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a.b.example.com", ("a.b", "example.com")),
        ("www.uitm.edu.my", ("www", "uitm.edu.my")),
        ("x.bbc.co.uk.", ("x", "bbc.co.uk")),
        ("example.com", ("", "example.com")),
    ],
)
def test_split_domain(name, expected):
    assert split_domain(name) == expected


# --------------------------------------------------------------------------- cleartext credentials
def test_ftp_credentials_are_reported_but_masked(build):
    report = analyze(build("ftp", lambda c: pcapgen.ftp_login(c, 10)))
    (alert,) = only(report, "PL-CRED-CLEAR")
    assert alert.severity is Severity.HIGH  # the server accepted the login
    assert alert.evidence["login_succeeded"].startswith("yes")
    assert alert.evidence["examples"].startswith("alice / S")
    assert "Summer2026!" not in str(alert.to_dict())


def test_http_basic_auth(build):
    report = analyze(build("basic", lambda c: pcapgen.http_basic_auth(c, 10)))
    (alert,) = only(report, "PL-CRED-CLEAR")
    assert alert.evidence["protocol"] == "HTTP Basic auth"
    assert "svc_backup" in alert.evidence["examples"]
    assert "Backup#2025" not in str(alert.to_dict())


def test_cleartext_check_can_be_switched_off(build):
    config = load_config(overrides={"cleartext": {"enabled": False}})
    report = analyze(build("ftp", lambda c: pcapgen.ftp_login(c, 10)), config)
    assert "PL-CRED-CLEAR" not in rules_of(report)


# --------------------------------------------------------------------------- the full demo
def test_demo_capture_finds_the_whole_attack_chain(demo_report):
    found = set(rules_of(demo_report))
    assert found == {
        "PL-ARP-SPOOF",
        "PL-CRED-CLEAR",
        "PL-SCAN-PORT",
        "PL-BRUTE-SVC",
        "PL-DNS-TUNNEL",
        "PL-DOS-SYN",
        "PL-SCAN-PING",
        "PL-BRUTE-HTTP",
        "PL-DOS-ICMP",
    }
    severities = [a.severity for a in demo_report.alerts]
    assert severities == sorted(severities, reverse=True)


def test_thresholds_change_results(demo):
    config = load_config(overrides={"portscan": {"ports": 5000}})
    assert "PL-SCAN-PORT" not in rules_of(analyze(demo, config))


def test_disabling_a_rule(demo):
    report = analyze(demo, disabled={"PL-SCAN-PING"})
    assert "PL-SCAN-PING" not in rules_of(report)
    assert "PL-SCAN-PING" not in report.rules


def test_unknown_rule_is_rejected(demo):
    with pytest.raises(ValueError, match="unknown rule"):
        analyze(demo, disabled={"PL-NOPE"})


# --------------------------------------------------------------------------- helpers
def test_sliding_distinct_forgets_old_items():
    window = SlidingDistinct(10)
    assert window.add(0, "a") == 1
    assert window.add(5, "b") == 2
    assert window.add(5, "a") == 2
    assert window.add(14, "c") == 3  # the first "a" left the window, the second is still in it
    assert window.add(30, "d") == 1


def test_sliding_count():
    window = SlidingCount(60)
    assert [window.add(t) for t in (0, 30, 59, 61, 200)] == [1, 2, 3, 3, 1]


def test_entropy_and_ports():
    assert entropy("") == 0
    assert entropy("aaaa") == 0
    assert entropy("abcd") == 2
    assert compress_ports([5, 1, 2, 3, 9]) == "1-3, 5, 9"
    assert compress_ports(list(range(0, 100, 2)), limit=3).endswith("+47 more")
