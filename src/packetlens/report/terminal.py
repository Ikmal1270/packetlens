"""The report printed to the terminal, built with Rich."""

from __future__ import annotations

from rich import box
from rich.columns import Columns
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .. import __version__
from ..engine import Report
from ..models import Severity
from .format import human_bytes, human_duration, label, offset, timestamp

COLORS = {
    Severity.CRITICAL: "bold #5c1326 on #f5a3b5",
    Severity.HIGH: "bold #fbc59a",
    Severity.MEDIUM: "bold #f6dc86",
    Severity.LOW: "bold #a6d6ef",
}
ACCENT = "#c9bcf8"


def badge(severity: Severity) -> Text:
    return Text(
        f" {severity.label.upper()} " if severity is Severity.CRITICAL else severity.label.upper(),
        style=COLORS[severity],
    )


def render(report: Report, console: Console, verbose: bool = False) -> None:
    stats = report.stats
    start = stats.first_ts

    console.print()
    title = Text.assemble(
        ("◉ PacketLens", f"bold {ACCENT}"),
        (f" {__version__}", "dim"),
        ("  ·  ", "dim"),
        (report.capture["file"], "bold"),
    )
    console.rule(title, style=ACCENT, align="left")

    summary = Table.grid(padding=(0, 3))
    for _ in range(5):
        summary.add_column()
    summary.add_row(*(Text(h, style="dim") for h in ("Packets", "Data", "Duration", "Hosts", "Analysed in")))
    summary.add_row(
        Text(f"{stats.packets:,}", style="bold"),
        Text(human_bytes(stats.bytes), style="bold"),
        Text(human_duration(stats.duration), style="bold"),
        Text(f"{len(stats.hosts):,}", style="bold"),
        Text(
            f"{human_duration(report.elapsed)} ({stats.packets / max(report.elapsed, 1e-9):,.0f} pkt/s)", style="bold"
        ),
    )
    console.print(summary)
    console.print(Text(f"{timestamp(stats.first_ts)}  →  {timestamp(stats.last_ts)}", style="dim"))
    console.print()

    counts = report.severity_counts()
    if not report.alerts:
        console.print(
            Panel(
                Text("No threats found. Every rule ran and nothing crossed its threshold.", style="bold green"),
                border_style="green",
                box=box.ROUNDED,
            )
        )
    else:
        line = Text(f"{len(report.alerts)} findings   ", style="bold")
        for sev in sorted(Severity, reverse=True):
            n = counts[sev.label]
            line.append(f"{n} {sev.label}", style=COLORS[sev] if n else "dim")
            line.append("   ")
        console.print(line)
        console.print()

        table = Table(box=box.SIMPLE_HEAD, header_style="dim", expand=True, pad_edge=False)
        table.add_column("Severity", no_wrap=True, width=10)
        table.add_column("Finding", ratio=1)
        table.add_column("ATT&CK", no_wrap=True)
        table.add_column("When", no_wrap=True, style="dim", justify="right")
        for a in report.alerts:
            finding = Text.assemble((a.title, "bold"), "\n", (f"{a.src} → {a.dst}", ""), ("  " + a.rule, "dim"))
            technique = Text.assemble((a.technique.id, ACCENT), "\n", (a.technique.tactic, "dim"))
            table.add_row(badge(a.severity), finding, technique, offset(a.first_seen, start))
        console.print(table)

        if verbose:
            for a in report.alerts:
                facts = Table.grid(padding=(0, 2))
                facts.add_column(style="dim", no_wrap=True)
                facts.add_column()
                for key, value in a.evidence.items():
                    facts.add_row(label(key), str(value))
                body = Group(
                    Text(a.description),
                    Text(),
                    facts,
                    Text(),
                    Text.assemble(("Recommendation  ", "bold"), a.recommendation),
                )
                console.print(
                    Panel(
                        body,
                        title=Text.assemble(badge(a.severity), " ", (a.title, "bold")),
                        title_align="left",
                        border_style="dim",
                        box=box.ROUNDED,
                        subtitle=f"{a.technique.id} {a.technique.name}",
                        subtitle_align="right",
                    )
                )

    ex = report.artifacts
    if ex:
        parts = [
            (ex.get("host_count", 0), "hosts"),
            (len(ex.get("domains", [])), "domains"),
            (len(ex.get("http_requests", [])), "web requests"),
            (len(ex.get("tls_servers", [])), "encrypted sites"),
        ]
        line = Text("Extracted  ", style="dim")
        for i, (n, what) in enumerate(parts):
            line.append(f"{n:,}", style="bold")
            line.append(f" {what}" + ("  ·  " if i < len(parts) - 1 else ""))
        console.print(line)
        console.print()

    talkers = Table(
        title="Top talkers",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        header_style="dim",
        pad_edge=False,
    )
    talkers.add_column("Host")
    talkers.add_column("Sent", justify="right")
    for host, sent in stats.talkers.most_common(5):
        talkers.add_row(host, human_bytes(sent))
    protocols = Table(
        title="Protocols",
        title_justify="left",
        title_style="bold",
        box=box.SIMPLE_HEAD,
        header_style="dim",
        pad_edge=False,
    )
    protocols.add_column("Protocol")
    protocols.add_column("Packets", justify="right")
    protocols.add_column("Share", justify="right")
    for name, n in stats.protocols.most_common(5):
        protocols.add_row(name, f"{n:,}", f"{100 * n / max(1, stats.packets):.1f}%")
    console.print(Columns([talkers, protocols], padding=(0, 6)))
