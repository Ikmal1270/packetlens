"""Human-readable formatting shared by every report."""

from __future__ import annotations

from datetime import datetime, timezone


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"  # pragma: no cover


def human_duration(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, sec = divmod(round(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes:02d}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours:02d}h"


def human_number(n: float) -> str:
    for unit, size in (("B", 1e9), ("M", 1e6), ("k", 1e3)):
        if abs(n) >= size:
            return f"{n / size:.1f}{unit}".replace(".0", "")
    return f"{n:,.0f}"


def timestamp(ts: float | None, with_date: bool = True) -> str:
    if ts is None:
        return "-"
    moment = datetime.fromtimestamp(ts, tz=timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC" if with_date else "%H:%M:%S")


def offset(ts: float, start: float | None) -> str:
    """Time since the start of the capture, as +mm:ss or +h:mm:ss."""
    if start is None:
        return ""
    delta = int(max(0, ts - start))
    hours, rest = divmod(delta, 3600)
    minutes, seconds = divmod(rest, 60)
    return f"+{hours}:{minutes:02d}:{seconds:02d}" if hours else f"+{minutes:02d}:{seconds:02d}"


def label(key: str) -> str:
    """Turn an evidence key such as ``ports_probed`` into ``Ports probed``."""
    acronyms = {"arp": "ARP", "ip": "IP", "ips": "IPs", "mac": "MAC", "url": "URL", "dns": "DNS", "ssh": "SSH"}
    text = " ".join(acronyms.get(w, w) for w in key.split("_")).replace("syn ack", "SYN-ACK")
    return text[0].upper() + text[1:]
