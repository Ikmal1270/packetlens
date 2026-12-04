"""Point-and-click mode, used when PacketLens.exe is double-clicked or a capture is dropped onto it.

It picks a capture (from the command line or a file dialog), analyses it, prints the
summary, saves the HTML report next to the capture and opens it in the browser.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
import webbrowser
from pathlib import Path

from rich.console import Console

from .engine import analyze
from .reader import CaptureError
from .report import terminal, write_html

FILETYPES = [("Packet captures", "*.pcap *.pcapng *.cap *.pcap.gz *.pcapng.gz"), ("All files", "*.*")]


def is_frozen() -> bool:
    """True when running as the bundled PacketLens.exe rather than from Python."""
    return bool(getattr(sys, "frozen", False))


def launched_by_double_click() -> bool:
    """True when Windows opened a console just for this program (Explorer, not a terminal).

    Then the window would close the moment PacketLens finishes, so it waits for a key.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes

        processes = (ctypes.c_uint * 4)()
        return ctypes.windll.kernel32.GetConsoleProcessList(processes, 4) <= 2
    except (AttributeError, OSError):  # pragma: no cover - not Windows
        return False


def choose_capture() -> Path | None:
    """Ask for a capture file with the system's file dialog. None if cancelled or unavailable."""
    try:
        import tkinter
        from tkinter import filedialog
    except ImportError:  # pragma: no cover - Python built without Tk
        return None
    root = tkinter.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        name = filedialog.askopenfilename(title="Choose a packet capture to analyse", filetypes=FILETYPES)
    finally:
        root.destroy()
    return Path(name) if name else None


def report_path(capture: Path) -> Path:
    """Save beside the capture, or in the temp folder if that folder is read-only."""
    stem = capture.name.split(".")[0] or "capture"
    beside = capture.with_name(f"{stem}-packetlens-report.html")
    if os.access(capture.parent, os.W_OK):
        return beside
    return Path(tempfile.gettempdir()) / beside.name


def run(capture: Path | None = None, console: Console | None = None, open_browser: bool = True) -> int:
    console = console or Console(highlight=False)
    try:
        if capture is None:
            console.print("[bold #c9bcf8]◉ PacketLens[/]  Choose a .pcap or .pcapng file to analyse…")
            capture = choose_capture()
            if capture is None:
                console.print(
                    "[dim]No file chosen. Run [bold]PacketLens analyze FILE[/] from a terminal, "
                    "or drop a capture onto PacketLens.exe.[/]"
                )
                return 2
        with console.status(f"Analysing {capture.name}…", spinner="dots"):
            report = analyze(capture, max_packets=50_000)
        terminal.render(report, console)
        out = write_html(report, report_path(capture))
        console.print(f"[dim]HTML report  →[/] {out}")
        if open_browser:
            webbrowser.open(out.resolve().as_uri())
            console.print("[dim]Opened the report in your browser.[/]")
        return 0
    except (CaptureError, OSError, ValueError) as exc:
        console.print(f"[bold red]error:[/] {exc}", soft_wrap=True)
        return 2
    finally:
        if launched_by_double_click():
            console.print()
            with contextlib.suppress(EOFError):
                input("Press Enter to close…")
