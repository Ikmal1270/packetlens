"""Inline SVG charts for the HTML report. No JavaScript libraries, so reports work offline."""

from __future__ import annotations

import math
from html import escape

from ..models import Alert
from .format import human_bytes, human_number, offset, timestamp

SEVERITY_VAR = {4: "var(--critical)", 3: "var(--high)", 2: "var(--medium)", 1: "var(--low)"}
SERIES = ["var(--c1)", "var(--c2)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)", "var(--muted-2)"]


def _nice_step(raw: float) -> float:
    if raw <= 0:
        return 1
    exp = 10 ** math.floor(math.log10(raw))
    for step in (1, 2, 2.5, 5, 10):
        if raw <= step * exp:
            return step * exp
    return 10 * exp  # pragma: no cover


TIME_STEPS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)


def _lanes(alerts: list[Alert]) -> list[tuple[Alert, int]]:
    """Pack alerts into as few rows as possible without overlaps (earliest first)."""
    ends: list[float] = []
    placed = []
    for a in sorted(alerts, key=lambda a: a.first_seen):
        for row, end in enumerate(ends):
            if a.first_seen > end:
                ends[row] = a.last_seen
                break
        else:
            row = len(ends)
            ends.append(a.last_seen)
        placed.append((a, row))
    return placed


def timeline(tl: dict, alerts: list[Alert], start_ts: float | None) -> str:
    """Packets over time as an area chart, with rows of alert markers underneath."""
    packets = tl["packets"]
    if not packets:
        return '<p class="empty">No packets.</p>'
    size, t0 = tl["bucket_seconds"], tl["start"]
    n = len(packets)
    span = n * size
    placed = _lanes(alerts)
    rows = max((row for _, row in placed), default=-1) + 1
    W, L, R, T, chart_h = 1100, 56, 16, 14, 170
    lane0 = T + chart_h + 44
    H = lane0 + max(1, rows) * 18 + 6
    step = _nice_step(max(packets) / 4)
    top = step * 4
    x_of = lambda sec: L + (W - L - R) * min(1.0, max(0.0, (sec - t0) / span))
    y = lambda v: T + chart_h * (1 - v / top)
    mid = lambda i: x_of(t0 + (i + 0.5) * size)

    out = [
        f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="Packets over time with alerts">',
        '<defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0" stop-color="var(--accent)" stop-opacity=".55"/>'
        '<stop offset="1" stop-color="var(--accent)" stop-opacity="0"/></linearGradient></defs>',
    ]
    for k in range(5):
        yy = y(step * k)
        out.append(f'<line x1="{L}" x2="{W - R}" y1="{yy:.1f}" y2="{yy:.1f}" class="grid"/>')
        out.append(
            f'<text x="{L - 10}" y="{yy + 4:.1f}" class="axis" text-anchor="end">{human_number(step * k)}</text>'
        )
    pts = " ".join(f"{mid(i):.1f},{y(v):.1f}" for i, v in enumerate(packets))
    out.append(f'<polygon points="{mid(0):.1f},{y(0):.1f} {pts} {mid(n - 1):.1f},{y(0):.1f}" fill="url(#area)"/>')
    out.append(
        f'<polyline points="{pts}" fill="none" stroke="var(--accent-2)" stroke-width="2" stroke-linejoin="round"/>'
    )
    col = (W - L - R) / n
    for i, v in enumerate(packets):
        sec = t0 + i * size
        out.append(
            f'<rect x="{L + i * col:.1f}" y="{T}" width="{col:.1f}" height="{chart_h}" class="hover">'
            f"<title>{escape(timestamp(sec, False))} UTC ({escape(offset(sec, start_ts))}): "
            f"{v:,} packets, {escape(human_bytes(tl['bytes'][i]))}</title></rect>"
        )
    # time axis on round intervals
    tick = next((s for s in TIME_STEPS if span / s <= 7), TIME_STEPS[-1])
    base = start_ts if start_ts is not None else t0
    k = 0
    while k * tick <= span + 1e-9:
        sec = base + k * tick
        xx = x_of(sec)
        out.append(f'<line x1="{xx:.1f}" x2="{xx:.1f}" y1="{T + chart_h}" y2="{T + chart_h + 5}" class="grid"/>')
        anchor = "end" if xx > W - R - 24 else "start" if xx < L + 24 else "middle"
        out.append(
            f'<text x="{xx:.1f}" y="{T + chart_h + 20}" class="axis" text-anchor="{anchor}">'
            f"{escape(offset(sec, start_ts) if start_ts is not None else timestamp(sec, False))}</text>"
        )
        k += 1
    out.append(f'<text x="{L - 10}" y="{lane0 + 4}" class="axis" text-anchor="end">Alerts</text>')
    for row in range(max(1, rows)):
        yy = lane0 + row * 18
        out.append(f'<line x1="{L}" x2="{W - R}" y1="{yy}" y2="{yy}" class="lane"/>')
    for a, row in sorted(placed, key=lambda p: p[0].severity):
        x1, x2 = x_of(a.first_seen), x_of(a.last_seen)
        yy = lane0 + row * 18
        color = SEVERITY_VAR[int(a.severity)]
        tip = escape(
            f"{a.title} ({a.severity.label}), {offset(a.first_seen, start_ts)} to {offset(a.last_seen, start_ts)}"
        )
        out.append(
            f'<a href="#{escape(_anchor(a))}"><g class="marker">'
            f'<line x1="{x1:.1f}" x2="{x1:.1f}" y1="{T}" y2="{yy}" stroke="{color}" class="drop"/>'
            f'<rect x="{x1 - 4:.1f}" y="{yy - 6}" width="{max(8, x2 - x1 + 8):.1f}" height="12" rx="6" '
            f'fill="{color}"/><title>{tip}</title></g></a>'
        )
    out.append("</svg>")
    return "".join(out)


def _anchor(alert: Alert) -> str:
    return f"f-{alert.rule.lower()}-{int(alert.first_seen * 1000)}"


anchor = _anchor


def bars(rows: list[tuple[str, float, str]], unit=human_bytes, color: str = "var(--accent)") -> str:
    """Horizontal bars, HTML rather than SVG so long labels wrap and stay selectable."""
    if not rows:
        return '<p class="empty">Nothing to show.</p>'
    top = max(v for _, v, _ in rows) or 1
    out = ['<div class="bars">']
    for name, value, hint in rows:
        out.append(
            f'<div class="bar-row" title="{escape(hint)}"><span class="bar-label">{escape(name)}</span>'
            f'<span class="bar-track"><span class="bar-fill" style="width:{max(1.5, 100 * value / top):.1f}%;'
            f'background:{color}"></span></span><span class="bar-value">{escape(unit(value))}</span></div>'
        )
    out.append("</div>")
    return "".join(out)


def donut(parts: list[tuple[str, int]], total: int) -> str:
    """Protocol mix as a donut with a legend. Small slices are folded into 'Other'."""
    if not parts or not total:
        return '<p class="empty">Nothing to show.</p>'
    main = parts[:6]
    rest = sum(v for _, v in parts[6:])
    if rest:
        main.append(("Other", rest))
    R, r, C = 70, 46, 80
    out = ['<div class="donut"><svg viewBox="0 0 160 160" role="img" aria-label="Protocol mix">']
    angle = -math.pi / 2
    for i, (name, value) in enumerate(main):
        frac = value / total
        if frac >= 0.9999:
            out.append(
                f'<circle cx="{C}" cy="{C}" r="{(R + r) / 2}" fill="none" stroke="{SERIES[i]}" '
                f'stroke-width="{R - r}"><title>{escape(name)}: 100%</title></circle>'
            )
            break
        a2 = angle + frac * 2 * math.pi
        large = 1 if frac > 0.5 else 0
        p = [
            (C + R * math.cos(angle), C + R * math.sin(angle)),
            (C + R * math.cos(a2), C + R * math.sin(a2)),
            (C + r * math.cos(a2), C + r * math.sin(a2)),
            (C + r * math.cos(angle), C + r * math.sin(angle)),
        ]
        out.append(
            f'<path d="M{p[0][0]:.2f},{p[0][1]:.2f} A{R},{R} 0 {large} 1 {p[1][0]:.2f},{p[1][1]:.2f} '
            f'L{p[2][0]:.2f},{p[2][1]:.2f} A{r},{r} 0 {large} 0 {p[3][0]:.2f},{p[3][1]:.2f} Z" '
            f'fill="{SERIES[i]}" class="slice"><title>{escape(name)}: {value:,} packets '
            f"({100 * frac:.1f}%)</title></path>"
        )
        angle = a2
    out.append(
        f'<text x="{C}" y="{C - 2}" text-anchor="middle" class="donut-n">{human_number(total)}</text>'
        f'<text x="{C}" y="{C + 16}" text-anchor="middle" class="axis">packets</text></svg><ul class="legend">'
    )
    for i, (name, value) in enumerate(main):
        out.append(
            f'<li><i style="background:{SERIES[i]}"></i><span>{escape(name)}</span>'
            f"<b>{100 * value / total:.1f}%</b></li>"
        )
    out.append("</ul></div>")
    return "".join(out)
