"""The command line, the configuration file, and the JSON and HTML reports."""

from __future__ import annotations

import json
import re
import sys

import pytest

import pcapgen
from packetlens import analyze
from packetlens.cli import main
from packetlens.config import DEFAULTS, load_config
from packetlens.report import html, to_json

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib


# --------------------------------------------------------------------------- CLI
def test_analyze_writes_reports(demo, tmp_path, capsys):
    out_html, out_json = tmp_path / "r.html", tmp_path / "r.json"
    assert main(["analyze", str(demo), "--html", str(out_html), "--json", str(out_json)]) == 0
    printed = capsys.readouterr().out
    assert "findings" in printed and "SSH brute force" in printed
    assert json.loads(out_json.read_text(encoding="utf-8"))["summary"]["alerts"] == 12
    assert out_html.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_fail_on_sets_exit_code(demo):
    assert main(["analyze", str(demo), "-q", "--fail-on", "critical"]) == 1
    assert main(["analyze", str(demo), "-q", "--fail-on", "critical", "--disable", "PL-ARP-SPOOF"]) == 0


def test_min_severity_filters_findings(demo, capsys):
    main(["analyze", str(demo), "--json", "-", "--min-severity", "high"])
    data = json.loads(capsys.readouterr().out)
    assert {a["severity"] for a in data["alerts"]} == {"critical", "high"}


def test_json_to_stdout_is_pure_json(demo, capsys):
    assert main(["analyze", str(demo), "--json", "-"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["tool"]["name"] == "PacketLens"
    assert data["capture"]["sha256"] and len(data["capture"]["sha256"]) == 64


def test_bad_input_exits_2(tmp_path, capsys):
    assert main(["analyze", str(tmp_path / "missing.pcap")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_bad_severity_is_a_usage_error():
    with pytest.raises(SystemExit) as exc:
        main(["analyze", "x.pcap", "--fail-on", "urgent"])
    assert exc.value.code == 2


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    for rule in ("PL-SCAN-PORT", "PL-DOS-SYN", "PL-BRUTE-HTTP", "PL-ARP-SPOOF", "PL-DNS-TUNNEL", "PL-CRED-CLEAR"):
        assert rule in out


def test_config_command_prints_valid_defaults(capsys, tmp_path):
    assert main(["config"]) == 0
    text = capsys.readouterr().out
    assert tomllib.loads(text) == DEFAULTS
    path = tmp_path / "t.toml"
    path.write_text(text)
    assert load_config(path) == DEFAULTS


def test_no_command_prints_help(capsys):
    assert main([]) == 2
    assert "usage" in capsys.readouterr().out


# --------------------------------------------------------------------------- config
def test_config_overrides_and_validation(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text("[portscan]\nports = 50\nwindow = 30\n")
    config = load_config(path)
    assert config["portscan"]["ports"] == 50
    assert config["portscan"]["window"] == 30.0
    assert config["flood"] == DEFAULTS["flood"]
    with pytest.raises(ValueError, match="unknown config section"):
        load_config(overrides={"nope": {}})
    with pytest.raises(ValueError, match="unknown setting"):
        load_config(overrides={"portscan": {"port": 1}})
    with pytest.raises(ValueError, match="must be int"):
        load_config(overrides={"portscan": {"ports": "many"}})


# --------------------------------------------------------------------------- reports
def test_json_report_shape(demo_report):
    data = json.loads(to_json(demo_report))
    alert = data["alerts"][0]
    assert set(alert) >= {"rule", "title", "severity", "technique", "src", "dst", "first_seen", "evidence"}
    assert alert["technique"]["url"].startswith("https://attack.mitre.org/techniques/")
    assert sum(data["summary"]["by_severity"].values()) == data["summary"]["alerts"]
    assert data["stats"]["timeline"]["packets"]


def test_html_report_is_self_contained(demo_report):
    page = html.render(demo_report)
    assert not re.search(r"<(script|link|img)[^>]+(src|href)=\"https?://", page)
    assert page.count('class="finding"') == len(demo_report.alerts)
    assert "Critical risk" in page
    assert "Summer2026!" not in page  # captured passwords never reach the report


def test_html_report_escapes_capture_content(tmp_path):
    cap = pcapgen.Capture(seed=3)
    pcapgen.baseline(cap, 0, 30)
    original = pcapgen.http_bruteforce

    def evil(c, start):
        for i in range(20):
            body = b"log=<script>alert(1)</script>&pwd=x"
            req = (
                b"POST /login?<img src=x onerror=alert(1)> HTTP/1.1\r\nHost: <b>evil</b>\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            c.tcp_session(start + i * 0.2, pcapgen.ATTACKER, pcapgen.SERVER, 80, request=req)

    evil(cap, 5)
    assert original is pcapgen.http_bruteforce
    page = html.render(analyze(cap.write(tmp_path / "evil.pcap")))
    assert "<script>alert(1)</script>" not in page
    assert "<img src=x" not in page
    assert "&lt;b&gt;evil&lt;/b&gt;" in page


def test_report_for_clean_capture(tmp_path):
    cap = pcapgen.Capture(seed=4)
    pcapgen.baseline(cap, 0, 60)
    page = html.render(analyze(cap.write(tmp_path / "clean.pcap")))
    assert "No threats found" in page


# --------------------------------------------------------------------------- point-and-click mode
def test_dropping_a_capture_writes_and_opens_the_report(demo, tmp_path, monkeypatch):
    import shutil

    from packetlens import app

    capture = tmp_path / "office.pcap"
    shutil.copy(demo, capture)
    opened = []
    monkeypatch.setattr(app.webbrowser, "open", opened.append)
    assert main([str(capture)]) == 0
    report = tmp_path / "office-packetlens-report.html"
    assert report.is_file()
    assert opened == [report.resolve().as_uri()]


def test_double_clicked_exe_asks_for_a_file(monkeypatch):
    from packetlens import app

    monkeypatch.setattr(app, "is_frozen", lambda: True)
    monkeypatch.setattr(app, "choose_capture", lambda: None)
    assert main([]) == 2  # the dialog was cancelled


def test_bad_dropped_file_reports_an_error(tmp_path, capsys):
    bad = tmp_path / "notes.pcap"
    bad.write_text("not a capture")
    assert main([str(bad)]) == 2
    assert "not a pcap" in capsys.readouterr().out
