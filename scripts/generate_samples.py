"""Rebuild the sample captures in samples/ and the demo report.

pip install -e ".[dev]"
python scripts/generate_samples.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import pcapgen  # noqa: E402
from packetlens import analyze  # noqa: E402
from packetlens.report import write_html, write_json  # noqa: E402

SAMPLES = ROOT / "samples"

SCENARIOS = {
    "port-scan.pcap": lambda c: pcapgen.port_scan(c, 20),
    "ping-sweep.pcap": lambda c: pcapgen.ping_sweep(c, 20),
    "ssh-bruteforce.pcap": lambda c: pcapgen.ssh_bruteforce(c, 20, attempts=120),
    "http-bruteforce.pcap": lambda c: pcapgen.http_bruteforce(c, 20),
    "syn-flood.pcap": lambda c: pcapgen.syn_flood(c, 20, seconds=6, pps=600),
    "arp-spoofing.pcap": lambda c: pcapgen.arp_spoof(c, 20, seconds=60),
    "dns-tunneling.pcap": lambda c: pcapgen.dns_tunnel(c, 20),
    "cleartext-ftp.pcap": lambda c: pcapgen.ftp_login(c, 20),
}


def main() -> None:
    SAMPLES.mkdir(exist_ok=True)
    demo = pcapgen.demo().write(SAMPLES / "demo.pcap")
    print(f"wrote {demo.relative_to(ROOT)}")
    report = analyze(demo, max_packets=50_000)
    write_html(report, SAMPLES / "demo-report.html")
    write_json(report, SAMPLES / "demo-report.json")
    print(f"wrote samples/demo-report.html with {len(report.alerts)} findings")

    for name, scenario in SCENARIOS.items():
        cap = pcapgen.Capture(seed=11)
        pcapgen.baseline(cap, 0, 60)
        scenario(cap)
        path = cap.write(SAMPLES / name)
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
