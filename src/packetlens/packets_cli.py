"""``packetlens packets``: translate packets into plain English in the terminal."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from .dissect import PacketView, dissect
from .engine import analyze
from .models import Alert
from .reader import CaptureError, read_frames
from .report.terminal import COLORS

EXAMPLES = """examples:
  packetlens packets capture.pcap                         the first 50 packets, explained
  packetlens packets capture.pcap --proto DNS -n 20       DNS lookups
  packetlens packets capture.pcap --host 192.168.1.20     one host's traffic
  packetlens packets capture.pcap --flagged               only packets behind a finding
  packetlens packets capture.pcap --packet 231            one packet in full
"""


def add_parser(sub) -> None:
    pk = sub.add_parser(
        "packets",
        help="translate packets into plain English, with filters",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    pk.add_argument("capture", type=Path, help="pcap, pcapng or gzipped capture file")
    pk.add_argument("--host", metavar="ADDR", help="only packets to or from this IP or MAC address")
    pk.add_argument("--port", type=int, metavar="N", help="only packets to or from this port")
    pk.add_argument("--proto", metavar="NAME", help="only this protocol, e.g. DNS, HTTP, TLS, ARP")
    pk.add_argument("--grep", metavar="TEXT", help="only packets whose description contains this text")
    pk.add_argument("--flagged", action="store_true", help="only packets that belong to a finding")
    pk.add_argument("-n", "--limit", type=int, default=50, metavar="N", help="show at most N packets (default 50)")
    pk.add_argument("-p", "--packet", type=int, metavar="NO", help="show one packet in full: layers and raw bytes")
    pk.add_argument("--technical", action="store_true", help="show the Wireshark-style info line instead")
    pk.add_argument("--json", metavar="PATH", help="write the decoded packets as JSON ('-' for standard output)")


def select(args, flagged: dict[int, list[int]]) -> list[PacketView]:
    host = (args.host or "").lower()
    proto = (args.proto or "").upper()
    grep = (args.grep or "").lower()
    views: list[PacketView] = []
    for no, ts, buf, datalink in read_frames(args.capture):
        if args.packet and no != args.packet:
            continue
        if args.flagged and no not in flagged:
            continue
        view = dissect(no, ts, buf, datalink)
        view.alerts = flagged.get(no, [])
        if host and host not in (view.src.lower(), view.dst.lower()):
            continue
        if args.port and args.port not in (view.sport, view.dport):
            continue
        if proto and view.protocol.upper() != proto:
            continue
        if grep and grep not in f"{view.info} {view.explain}".lower():
            continue
        views.append(view)
        if args.packet or len(views) >= args.limit:
            break
    return views


def run(args) -> int:
    console = Console(stderr=args.json == "-", highlight=False)
    err = Console(stderr=True, highlight=False)
    try:
        with console.status(f"Reading {args.capture.name}…", spinner="dots"):
            report = analyze(args.capture)
            flagged: dict[int, list[int]] = {}
            for i, alert in enumerate(report.alerts):
                for no in alert.packets:
                    flagged.setdefault(no, []).append(i)
            views = select(args, flagged)
    except (CaptureError, ValueError, OSError) as exc:
        err.print(f"[bold red]error:[/] {exc}", soft_wrap=True)
        return 2
    start = report.stats.first_ts or 0.0

    if args.json:
        data = json.dumps([v.to_dict(start) for v in views], indent=2)
        if args.json == "-":
            sys.stdout.write(data + "\n")
        else:
            Path(args.json).write_text(data + "\n", encoding="utf-8")
            console.print(f"[dim]JSON  →[/] {args.json}")
        return 0
    if not views:
        console.print(f"[dim]There is no packet {args.packet}.[/]" if args.packet else "[dim]No packets match.[/]")
        return 0
    if args.packet:
        print_packet(console, views[0], start, [report.alerts[i] for i in views[0].alerts])
        return 0

    table = Table(box=box.SIMPLE_HEAD, header_style="dim", expand=True, pad_edge=False)
    table.add_column("No.", justify="right", style="dim", no_wrap=True)
    table.add_column("Time", style="dim", no_wrap=True)
    table.add_column("Source → destination", ratio=2)
    table.add_column("Proto", no_wrap=True, style="bold")
    table.add_column("Info" if args.technical else "What happened", ratio=4)
    for v in views:
        worst = max((report.alerts[i].severity for i in v.alerts), default=None)
        mark = Text("● ", style=COLORS[worst]) if worst else Text("")
        table.add_row(
            str(v.no),
            f"+{v.ts - start:.3f}",
            f"{v.src} → {v.dst}",
            v.protocol,
            mark + Text(v.info if args.technical else v.explain),
        )
    console.print(table)
    note = f"{len(views)} packet{'s' if len(views) != 1 else ''}"
    if len(views) >= args.limit:
        note += f" (limit {args.limit}; use -n for more)"
    console.print(Text(note + ". ● marks packets behind a finding. Add --packet NO to see one in full.", style="dim"))
    return 0


def print_packet(console: Console, view: PacketView, start: float, alerts: list[Alert]) -> None:
    console.print()
    console.print(
        Text.assemble(
            (f"Packet {view.no}", "bold"),
            (f"  ·  {view.protocol}", "bold #c9bcf8"),
            (f"  ·  +{view.ts - start:.6f}s  ·  {view.length} bytes  ·  {view.src} → {view.dst}", "dim"),
        )
    )
    console.print(Text(view.explain))
    for alert in alerts:
        console.print(
            Text.assemble(
                ("● ", COLORS[alert.severity]), "Part of: ", (alert.title, "bold"), (f"  {alert.rule}", "dim")
            )
        )
    console.print()
    tree = Tree(Text("What it carries, layer by layer", style="bold"), guide_style="dim")
    for layer in view.layers:
        branch = tree.add(Text.assemble((layer.name, "bold"), ("  " + layer.summary, "dim")))
        for label, value in layer.fields:
            branch.add(Text.assemble((f"{label}: ", "dim"), value))
    console.print(tree)
    lines = []
    for off in range(0, len(view.raw), 16):
        chunk = view.raw[off : off + 16]
        hexes = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hexes:<47}  {text}")
    title = "Raw bytes" + (f" (first {len(view.raw)} of {view.length})" if view.length > len(view.raw) else "")
    console.print(
        Panel(
            Text("\n".join(lines)), title=title, title_align="left", border_style="dim", box=box.ROUNDED, expand=False
        )
    )
