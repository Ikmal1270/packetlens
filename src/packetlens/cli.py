"""Command line interface: ``packetlens analyze``, ``packetlens rules`` and ``packetlens config``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import __version__, app, packets_cli
from .config import DEFAULTS, load_config
from .detectors import RULES
from .engine import analyze
from .models import Severity
from .reader import CaptureError
from .report import terminal, to_json, write_html, write_json

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

EXAMPLES = """examples:
  packetlens capture.pcap                     analyse and open the HTML report
  packetlens analyze capture.pcap
  packetlens analyze capture.pcapng --html report.html --json report.json
  packetlens analyze capture.pcap --min-severity high --fail-on critical
  packetlens analyze capture.pcap --config thresholds.toml --disable PL-SCAN-PING
  packetlens packets capture.pcap --proto DNS          translate packets into plain English
  packetlens rules
"""


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packetlens",
        description="Find attacks in packet captures and see them on one page.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"PacketLens {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    run = sub.add_parser(
        "analyze",
        help="analyse a pcap or pcapng file",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    run.add_argument("capture", type=Path, help="pcap, pcapng or gzipped capture file")
    run.add_argument("--html", type=Path, metavar="PATH", help="write an interactive HTML report")
    run.add_argument("--json", metavar="PATH", help="write a JSON report ('-' for standard output)")
    run.add_argument("-c", "--config", type=Path, metavar="PATH", help="TOML file of detection thresholds")
    run.add_argument(
        "--disable", action="append", default=[], metavar="RULE", help="skip a rule, e.g. PL-SCAN-PING (repeatable)"
    )
    run.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.LOW,
        metavar="LEVEL",
        help="only report findings at or above low, medium, high or critical",
    )
    run.add_argument(
        "--fail-on",
        type=_severity,
        metavar="LEVEL",
        help="exit with status 1 if a finding is at or above this severity (for CI)",
    )
    run.add_argument(
        "--max-packets",
        type=int,
        default=50_000,
        metavar="N",
        help="packets to decode for the HTML packet explorer, plus every packet behind a finding "
        "(default 50000, 0 to leave the explorer out)",
    )
    run.add_argument("-v", "--verbose", action="store_true", help="show evidence for every finding")
    run.add_argument("-q", "--quiet", action="store_true", help="print nothing to the terminal")
    run.add_argument("--no-color", action="store_true", help="disable colours")

    packets_cli.add_parser(sub)
    sub.add_parser("rules", help="list every detection rule")
    sub.add_parser("config", help="print the default thresholds as TOML, to copy and edit")
    return parser


def _print_rules(console: Console) -> None:
    table = Table(title="PacketLens detection rules", title_justify="left", header_style="dim")
    table.add_column("Rule", style="bold #a78bfa", no_wrap=True)
    table.add_column("Detects")
    table.add_column("MITRE ATT&CK")
    for rule in RULES:
        table.add_row(
            rule.id,
            f"[bold]{rule.title}[/]\n[dim]{rule.summary}[/]",
            f"{rule.technique.id} {rule.technique.name}\n[dim]{rule.technique.tactic}[/]",
        )
    console.print(table)


def _default_toml() -> str:
    def value(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        if isinstance(v, str):
            return f'"{v}"'
        return str(v)

    lines = ["# PacketLens detection thresholds. Delete any line to keep its default."]
    for section, values in DEFAULTS.items():
        lines.append(f"\n[{section}]")
        lines.extend(f"{key} = {value(v)}" for key, v in values.items())
    return "\n".join(lines) + "\n"


def _safe_streams() -> None:
    """Never crash on a console that cannot print Unicode, such as a legacy Windows code page."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")


COMMANDS = {"analyze", "packets", "rules", "config"}


def main(argv: list[str] | None = None) -> int:
    _safe_streams()
    argv = sys.argv[1:] if argv is None else argv

    # PacketLens.exe double-clicked, or a capture dropped onto it: point-and-click mode.
    if not argv and app.is_frozen():
        return app.run()
    if len(argv) == 1 and argv[0] not in COMMANDS and not argv[0].startswith("-") and Path(argv[0]).is_file():
        return app.run(Path(argv[0]))

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_ERROR

    if args.command == "packets":
        return packets_cli.run(args)
    if args.command == "rules":
        _print_rules(Console())
        return EXIT_OK
    if args.command == "config":
        sys.stdout.write(_default_toml())
        return EXIT_OK

    console = Console(stderr=args.json == "-", no_color=args.no_color, highlight=False, quiet=args.quiet)
    err = Console(stderr=True, highlight=False)
    try:
        config = load_config(args.config)
        with console.status(f"Analysing {args.capture.name}…", spinner="dots"):
            report = analyze(
                args.capture, config, disabled=set(args.disable), max_packets=args.max_packets if args.html else 0
            )
    except (CaptureError, ValueError, OSError) as exc:
        err.print(f"[bold red]error:[/] {exc}", soft_wrap=True)
        return EXIT_ERROR

    report.keep_severity(args.min_severity)
    terminal.render(report, console, verbose=args.verbose)

    if args.json == "-":
        sys.stdout.write(to_json(report) + "\n")
    elif args.json:
        console.print(f"[dim]JSON report  →[/] {write_json(report, args.json)}")
    if args.html:
        console.print(f"[dim]HTML report  →[/] {write_html(report, args.html)}")
    console.print()

    if args.fail_on and any(a.severity >= args.fail_on for a in report.alerts):
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
