"""A single self-contained HTML report: no external requests, safe to email or archive."""

from __future__ import annotations

import base64
import json
import zlib
from collections import defaultdict
from html import escape

from .. import __version__
from ..engine import Report
from ..mitre import TACTIC_ORDER
from ..models import Alert, Severity
from ..stats import service_name
from . import charts
from .format import human_bytes, human_duration, label, offset, timestamp

REPO_URL = "https://github.com/Ikmal1270/packetlens"

VERDICT = {
    None: ("clear", "No threats found", "Every rule ran over the whole capture and nothing crossed its threshold."),
    Severity.LOW: ("low", "Low risk", "Only low-severity activity was found."),
    Severity.MEDIUM: ("medium", "Medium risk", "Suspicious activity that is worth reviewing."),
    Severity.HIGH: ("high", "High risk", "Attack activity that needs investigation."),
    Severity.CRITICAL: ("critical", "Critical risk", "Active attacks that need a response now."),
}

LOGO = (
    '<svg viewBox="0 0 32 32" class="logo" aria-hidden="true"><circle cx="13.5" cy="13.5" r="9.5" fill="none" '
    'stroke="currentColor" stroke-width="2.6"/><path d="M20.6 20.6 28 28" stroke="currentColor" stroke-width="3.2" '
    'stroke-linecap="round"/><path d="M7.5 14.5h2.6l1.6-4 2.6 8 1.7-4h2.5" fill="none" stroke="var(--accent-2)" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def _sev(severity: Severity) -> str:
    return f'<span class="sev sev-{severity.label}">{severity.label}</span>'


def _alert_card(a: Alert, start: float | None, index: int = 0) -> str:
    rows = "".join(f"<tr><th>{escape(label(k))}</th><td>{escape(str(v))}</td></tr>" for k, v in a.evidence.items())
    when = f"{offset(a.first_seen, start)} → {offset(a.last_seen, start)}" if start else timestamp(a.first_seen)
    search = " ".join([a.title, a.rule, a.src, a.dst, a.technique.id, a.technique.name, a.technique.tactic]).lower()
    packets_button = (
        f'<button class="btn show-packets" data-alert="{index}">Show the {len(a.packets):,} packets '
        "behind this finding →</button>"
        if a.packets
        else ""
    )
    return f"""
<details class="finding" id="{escape(charts.anchor(a))}" data-sev="{a.severity.label}" data-search="{escape(search)}">
  <summary>
    <span class="stripe s-{a.severity.label}"></span>
    {_sev(a.severity)}
    <span class="f-main"><span class="f-title">{escape(a.title)}</span>
      <span class="f-meta"><code>{escape(a.rule)}</code><span>{escape(a.src)} <i>→</i> {escape(a.dst)}</span></span></span>
    <span class="f-tech"><b>{escape(a.technique.id)}</b><span>{escape(a.technique.tactic)}</span></span>
    <span class="f-when">{escape(when)}</span>
    <span class="chev" aria-hidden="true"></span>
  </summary>
  <div class="f-body">
    <p class="f-desc">{escape(a.description)}</p>
    <div class="f-grid">
      <div><h4>Evidence</h4><table class="kv">{rows}
        <tr><th>First seen</th><td>{escape(timestamp(a.first_seen))}</td></tr>
        <tr><th>Last seen</th><td>{escape(timestamp(a.last_seen))} ({escape(human_duration(a.duration))})</td></tr>
        <tr><th>Events</th><td>{a.count:,}</td></tr></table></div>
      <div><h4>What to do</h4><p>{escape(a.recommendation)}</p>
        <h4>MITRE ATT&amp;CK</h4>
        <a class="mitre" href="{escape(a.technique.url)}" target="_blank" rel="noopener">
          <b>{escape(a.technique.id)}</b> {escape(a.technique.name)}<span>{escape(a.technique.tactic)} ↗</span></a>
        {packets_button}</div>
    </div>
  </div>
</details>"""


def _attack_matrix(alerts: list[Alert]) -> str:
    if not alerts:
        return '<p class="empty">No techniques observed.</p>'
    by_tactic: dict[str, dict[str, list[Alert]]] = defaultdict(lambda: defaultdict(list))
    for a in alerts:
        by_tactic[a.technique.tactic][a.technique.id].append(a)
    cols = []
    for tactic in TACTIC_ORDER:
        if tactic not in by_tactic:
            continue
        tiles = []
        for tid, items in sorted(by_tactic[tactic].items()):
            t = items[0].technique
            worst = max(i.severity for i in items)
            tiles.append(
                f'<a class="tech s-{worst.label}" href="{escape(t.url)}" target="_blank" rel="noopener">'
                f"<b>{escape(tid)}</b><span>{escape(t.name)}</span>"
                f"<em>{len(items)} finding{'s' if len(items) != 1 else ''}</em></a>"
            )
        cols.append(f'<div class="tactic"><h4>{escape(tactic)}</h4>{"".join(tiles)}</div>')
    return '<div class="matrix">' + '<span class="flow">→</span>'.join(cols) + "</div>"


def _offenders(alerts: list[Alert]) -> str:
    hosts: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if " " not in a.src:  # skip aggregate sources such as "6,403 sources"
            hosts[a.src].append(a)
    if not hosts:
        return '<p class="empty">No single source stands out.</p>'
    ranked = sorted(hosts.items(), key=lambda kv: (-max(a.severity for a in kv[1]), -len(kv[1])))[:6]
    rows = []
    for host, items in ranked:
        worst = max(a.severity for a in items)
        tactics = sorted({a.technique.tactic for a in items}, key=TACTIC_ORDER.index)
        rows.append(
            f'<li><span class="dot s-{worst.label}"></span><code>{escape(host)}</code>'
            f'<span class="muted">{len(items)} finding{"s" if len(items) != 1 else ""} · '
            f"{escape(', '.join(tactics))}</span></li>"
        )
    return '<ul class="offenders">' + "".join(rows) + "</ul>"


def _packet_blob(report: Report) -> str:
    """Decoded packets as gzip-compressed JSON in base64, about a tenth of plain JSON.

    Packets are decoded and compressed one at a time, so memory stays flat however many there are.
    """
    if not report.frames:
        return ""
    start = report.stats.first_ts or 0.0
    gz = zlib.compressobj(6, zlib.DEFLATED, 31)  # wbits 31: gzip container, which browsers can decompress
    parts = [gz.compress(b"[")]
    for i, view in enumerate(report.iter_packets()):
        row = json.dumps(view.to_row(start), separators=(",", ":"), default=str)
        parts.append(gz.compress(((", " if i else "") + row).encode()))
    parts.append(gz.compress(b"]"))
    parts.append(gz.flush())
    return base64.b64encode(b"".join(parts)).decode()


def _packets_section() -> str:
    return """
    <p class="lead">Every packet translated into plain English. Pick one to see what it carries, layer by layer,
      down to its raw bytes. Packets that belong to a finding are highlighted.</p>
    <div class="pk-tools">
      <input id="pk-q" class="search" type="search" placeholder="Filter by host, port, protocol or any text" aria-label="Filter packets">
      <select id="pk-proto" aria-label="Protocol"><option value="">All protocols</option></select>
      <label class="check"><input type="checkbox" id="pk-flag"> Only packets in findings</label>
      <div class="seg" role="group" aria-label="Description style"><button data-view="plain" class="on">Plain English</button><button data-view="tech">Technical</button></div>
    </div>
    <div id="pk-finding" class="pk-finding" hidden><span></span><button class="btn small" id="pk-clear">Show all packets</button></div>
    <div class="pk-table">
      <div class="pk-row pk-headrow"><span>No.</span><span>Time</span><span>Source</span><span>Destination</span><span>Protocol</span><span>Length</span><span id="pk-col">What happened</span></div>
      <div id="pk-list" class="pk-list" tabindex="0" aria-label="Packet list"><div id="pk-spacer"></div></div>
    </div>
    <p class="muted pk-shown" id="pk-shown"></p>
    <div id="pk-detail" class="pk-detail"><p class="empty">Select a packet above to see its details.</p></div>
    <noscript><p class="empty">The packet explorer needs JavaScript.</p></noscript>"""


def render(report: Report) -> str:
    stats, alerts = report.stats, report.alerts
    start = stats.first_ts
    data = report.to_dict()
    counts = report.severity_counts()
    worst = max((a.severity for a in alerts), default=None)
    v_class, v_title, v_text = VERDICT[worst]
    tactics = {a.technique.tactic for a in alerts}
    headline = (
        f"{len(alerts)} finding{'s' if len(alerts) != 1 else ''} across {len(tactics)} ATT&CK "
        f"tactic{'s' if len(tactics) != 1 else ''}. Start with: <b>{escape(alerts[0].title)}</b>."
        if alerts
        else v_text
    )
    sev_chips = "".join(
        f'<button class="chip c-{s}" data-filter="{s}"><b>{n}</b> {s}</button>' for s, n in counts.items()
    )
    sev_mini = "".join(
        f'<span class="mini s-{s}" style="flex:{n}" title="{n} {s}"></span>' for s, n in counts.items() if n
    )
    findings = "".join(_alert_card(a, start, i) for i, a in enumerate(alerts)) or (
        '<div class="clear-box">No findings. PacketLens ran '
        f"{len(report.rules)} rules over {stats.packets:,} packets and none of them fired.</div>"
    )
    conv_rows = "".join(
        f"<tr><td><code>{escape(c['a'])}</code></td><td><code>{escape(c['b'])}</code></td>"
        f"<td>{c['packets']:,}</td><td>{escape(human_bytes(c['bytes']))}</td></tr>"
        for c in data["stats"]["top_conversations"][:8]
    )
    talkers = [(h, b, f"{h} sent {human_bytes(b)}") for h, b in stats.talkers.most_common(8)]
    ports = [
        (f"{p} · {service_name(p)}" if service_name(p) != str(p) else str(p), n, f"{n:,} packets to port {p}")
        for p, n in stats.dst_ports.most_common(8)
    ]
    window = f"{timestamp(stats.first_ts)} → {timestamp(stats.last_ts, False)} UTC" if start else "-"
    payload = json.dumps(data, default=str).replace("</", "<\\/")
    packet_blob = _packet_blob(report)
    ex = report.artifacts or {}
    flagged = sum(1 for f in report.frames if f[4])
    packet_note = f"{len(report.frames):,} of {stats.packets:,} packets decoded · {flagged:,} linked to findings" + (
        " · the first packets plus every packet behind a finding" if report.packets_truncated else ""
    )
    tabs = [
        ("hosts", "Hosts", ex.get("host_count", 0)),
        ("domains", "Domains", len(ex.get("domains", []))),
        ("http", "Web requests", len(ex.get("http_requests", []))),
        ("tls", "Encrypted sites", len(ex.get("tls_servers", []))),
        ("ua", "User agents", len(ex.get("user_agents", []))),
    ]
    tab_buttons = "".join(
        f'<button class="tab{" on" if i == 0 else ""}" data-tab="{k}" role="tab"><b>{n:,}</b> {escape(t)}</button>'
        for i, (k, t, n) in enumerate(tabs)
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="PacketLens {__version__}">
<title>{escape(report.capture["file"])} · PacketLens threat report</title>
<style>{CSS}</style>
</head>
<body>
<header class="top">
  <div class="wrap top-in">
    <div class="brand">{LOGO}<span>PacketLens</span><em>Threat report</em></div>
    <nav class="jump"><a href="#findings">Findings</a><a href="#packets">Packets</a><a href="#extracted">Extracted</a><a href="#traffic">Traffic</a></nav>
    <div class="actions">
      <button id="export" class="btn" title="Download the full report as JSON">Export JSON</button>
      <button id="theme" class="btn icon" title="Switch light and dark" aria-label="Switch light and dark"><svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true"><circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor"/></svg></button>
    </div>
  </div>
</header>
<main class="wrap">
  <section class="hero">
    <div>
      <p class="eyebrow">Capture</p>
      <h1>{escape(report.capture["file"])}</h1>
      <p class="meta"><span>{escape(window)}</span><span>SHA-256 <code title="{escape(report.capture["sha256"])}">{escape(report.capture["sha256"][:16])}…</code></span>
        <span>{escape(human_bytes(report.capture["size_bytes"]))} on disk</span><span>Analysed {escape(report.capture["analyzed_at"].replace("T", " ").replace("+00:00", " UTC"))}</span></p>
    </div>
    <div class="verdict v-{v_class}">
      <span class="v-label">{escape(v_title)}</span>
      <p>{headline}</p>
    </div>
  </section>

  <section class="kpis">
    <div class="kpi"><span>Packets</span><b>{stats.packets:,}</b><em>{stats.packets / max(stats.duration, 1):,.0f} per second</em></div>
    <div class="kpi"><span>Data</span><b>{escape(human_bytes(stats.bytes))}</b><em>{escape(human_bytes(stats.bytes / max(1, stats.packets)))} average packet</em></div>
    <div class="kpi"><span>Duration</span><b>{escape(human_duration(stats.duration))}</b><em>{len(stats.hosts):,} hosts seen</em></div>
    <div class="kpi"><span>Findings</span><b>{len(alerts)}</b><div class="minibar">{sev_mini}</div></div>
  </section>

  <section class="card">
    <div class="card-head"><h2>Traffic and attacks over time</h2><span class="muted">Hover for detail · click a marker to open its finding</span></div>
    {charts.timeline(stats.timeline(), alerts, start)}
    <div class="sev-legend"><span><i class="s-critical"></i>Critical</span><span><i class="s-high"></i>High</span><span><i class="s-medium"></i>Medium</span><span><i class="s-low"></i>Low</span></div>
  </section>

  <section class="card">
    <div class="card-head"><h2>Attack chain</h2><span class="muted">Findings mapped to MITRE ATT&amp;CK, in kill-chain order</span></div>
    {_attack_matrix(alerts)}
  </section>

  <section class="card" id="findings">
    <div class="card-head"><h2>Findings</h2>
      <div class="tools"><button class="chip c-all active" data-filter="all"><b>{len(alerts)}</b> all</button>{sev_chips}
        <input id="q" type="search" placeholder="Search host, rule, technique" aria-label="Search findings">
        <button id="expand" class="btn small">Expand all</button></div></div>
    <div class="findings">{findings}</div>
    <p id="nomatch" class="empty" hidden>No findings match.</p>
  </section>

  <section class="card" id="packets">
    <div class="card-head"><h2>Packets</h2><span class="muted">{escape(packet_note) if report.frames else ""}</span></div>
    {_packets_section() if report.frames else '<p class="empty">Packet decoding was turned off for this report. Run with <code>--html</code> to include it.</p>'}
  </section>

  <section class="card" id="extracted">
    <div class="card-head"><h2>Extracted information</h2><span class="muted">Gathered from every packet in the capture</span></div>
    <div class="tabs" role="tablist">{tab_buttons}</div>
    <input id="ex-q" class="search" type="search" placeholder="Filter this table" aria-label="Filter extracted information">
    <div class="table-wrap ex-wrap"><table class="data" id="ex-table"></table></div>
    <p class="muted" id="ex-note"></p>
  </section>

  <section class="grid2" id="traffic">
    <div class="card"><div class="card-head"><h2>Hosts behind the findings</h2></div>{_offenders(alerts)}</div>
    <div class="card"><div class="card-head"><h2>Protocol mix</h2></div>{charts.donut(stats.protocols.most_common(), stats.packets)}</div>
    <div class="card"><div class="card-head"><h2>Top talkers</h2><span class="muted">Bytes sent</span></div>{charts.bars(talkers)}</div>
    <div class="card"><div class="card-head"><h2>Top destination ports</h2><span class="muted">Packets</span></div>{charts.bars(ports, unit=lambda v: f"{v:,.0f}", color="var(--c2)")}</div>
  </section>

  <section class="card">
    <div class="card-head"><h2>Top conversations</h2></div>
    <div class="table-wrap"><table class="data"><thead><tr><th>Host A</th><th>Host B</th><th>Packets</th><th>Data</th></tr></thead><tbody>{conv_rows}</tbody></table></div>
  </section>
</main>
<footer class="wrap foot">
  <span>Generated by <a href="{REPO_URL}" target="_blank" rel="noopener">PacketLens {__version__}</a> in {escape(human_duration(report.elapsed))} · {len(report.rules)} rules · times in UTC</span>
  <span>Findings are leads for investigation, not proof. Confirm them against host and application logs.</span>
</footer>
<script id="report-data" type="application/json">{payload}</script>
<script id="packet-data" type="application/octet-stream">{packet_blob}</script>
<script>{JS}</script>
<script>{PACKET_JS}</script>
</body>
</html>"""


CSS = """
:root{--bg:#f1f2f5;--bg2:#e8eaee;--card:#ffffff;--card2:#f7f8fa;--line:#e3e5ea;--line2:#d4d7de;--ink:#2a2c33;--soft:#4b4e58;
--muted:#7d808b;--muted-2:#c3c6ce;--accent:#b9a7f5;--accent-2:#6e58cc;--accent-ink:#3f2f8f;
--critical:#f5a3b5;--high:#fbc59a;--medium:#f6dc86;--low:#a6d6ef;--ok:#a8e2c6;
--critical-ink:#9d2944;--high-ink:#99501a;--medium-ink:#7d6300;--low-ink:#1d6a91;--ok-ink:#2b7a56;
--c1:#b9a7f5;--c2:#a6d6ef;--c3:#a8e2c6;--c4:#f5b8d3;--c5:#f6dc86;--c6:#fbc59a;color-scheme:light}
:root[data-theme=dark]{--bg:#1d1e23;--bg2:#17181c;--card:#25262c;--card2:#2b2c33;--line:#34363e;--line2:#41434d;--ink:#eceef2;--soft:#c8cad2;
--muted:#9598a3;--muted-2:#565964;--accent:#b9a7f5;--accent-2:#c9bcf8;--accent-ink:#2a1f66;
--critical-ink:#f7b4c3;--high-ink:#fcd0ad;--medium-ink:#f8e3a0;--low-ink:#bde1f3;--ok-ink:#bde9d3;color-scheme:dark}
*{box-sizing:border-box}[hidden]{display:none!important}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,"Segoe UI",Inter,system-ui,-apple-system,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
code,.mono{font-family:ui-monospace,"Cascadia Code","SF Mono",Consolas,Menlo,monospace;font-size:.92em}
a{color:var(--accent-2)}.wrap{max-width:1180px;margin:0 auto;padding:0 24px}.muted{color:var(--muted);font-size:13px}
.top{position:sticky;top:0;z-index:5;background:color-mix(in srgb,var(--bg) 85%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.top-in{display:flex;align-items:center;justify-content:space-between;height:60px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:-.01em}.brand em{font-style:normal;font-weight:500;color:var(--muted);border-left:1px solid var(--line2);padding-left:10px}
.logo{width:26px;height:26px;color:var(--ink)}.actions{display:flex;gap:8px}
.btn{font:inherit;font-size:13px;font-weight:600;color:var(--ink);background:var(--card);border:1px solid var(--line2);border-radius:9px;padding:7px 13px;cursor:pointer}
.btn:hover{border-color:var(--accent)}.btn.icon{width:36px;padding:0;display:grid;place-items:center}.btn.small{padding:5px 10px}
.hero{display:grid;grid-template-columns:1.3fr 1fr;gap:24px;align-items:end;padding:38px 0 26px}
.eyebrow{margin:0;color:var(--accent-2);font:600 12px/1 ui-monospace,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase}
h1{margin:8px 0 10px;font-size:34px;line-height:1.15;letter-spacing:-.02em;word-break:break-all}
.meta{display:flex;flex-wrap:wrap;gap:6px 18px;margin:0;color:var(--muted);font-size:13px}
.verdict{border-radius:16px;padding:18px 20px;border:1px solid var(--line2);background:var(--card);position:relative;overflow:hidden}
.verdict:before{content:"";position:absolute;inset:0 auto 0 0;width:5px;background:var(--vc)}
.verdict p{margin:6px 0 0;color:var(--soft);font-size:14px}
.v-label{font-weight:800;font-size:20px;color:var(--vi);letter-spacing:-.01em}
.v-critical{--vc:var(--critical);--vi:var(--critical-ink);background:color-mix(in srgb,var(--critical) 22%,var(--card))}.v-high{--vc:var(--high);--vi:var(--high-ink);background:color-mix(in srgb,var(--high) 20%,var(--card))}.v-medium{--vc:var(--medium);--vi:var(--medium-ink);background:color-mix(in srgb,var(--medium) 20%,var(--card))}.v-low{--vc:var(--low);--vi:var(--low-ink);background:color-mix(in srgb,var(--low) 20%,var(--card))}.v-clear{--vc:var(--ok);--vi:var(--ok-ink);background:color-mix(in srgb,var(--ok) 20%,var(--card))}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;display:flex;flex-direction:column;gap:2px}
.kpi span{color:var(--muted);font-size:13px}.kpi b{font-size:26px;letter-spacing:-.02em}.kpi em{font-style:normal;color:var(--muted);font-size:12.5px}
.minibar{display:flex;gap:3px;height:8px;margin-top:8px;border-radius:4px;overflow:hidden;background:var(--line)}.mini{display:block}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:20px 22px;margin-bottom:18px;min-width:0}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}
h2{margin:0;font-size:17px;letter-spacing:-.01em}h4{margin:0 0 8px;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.chart{width:100%;height:auto;display:block}.grid{stroke:var(--line);stroke-width:1}.lane{stroke:var(--line2);stroke-dasharray:3 4}
.axis{fill:var(--muted);font:11.5px ui-monospace,Consolas,monospace}.hover{fill:transparent}.hover:hover{fill:color-mix(in srgb,var(--accent) 10%,transparent)}
.marker .drop{stroke-width:1.2;stroke-dasharray:2 3;opacity:.55}.marker:hover rect{stroke:var(--ink);stroke-width:1.5}
.sev-legend{display:flex;gap:16px;margin-top:8px;color:var(--muted);font-size:12.5px}.sev-legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.s-critical{background:var(--critical);--sc:var(--critical)}.s-high{background:var(--high);--sc:var(--high)}.s-medium{background:var(--medium);--sc:var(--medium)}.s-low{background:var(--low);--sc:var(--low)}
.matrix{display:flex;align-items:stretch;gap:10px;overflow-x:auto;padding-bottom:4px}.flow{align-self:center;color:var(--muted-2);font-size:20px}
.tactic{min-width:190px;flex:1;background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px}
.tech{display:flex;flex-direction:column;gap:2px;text-decoration:none;color:var(--ink);background:var(--card);border:1px solid var(--line2);border-left:4px solid var(--sc);border-radius:9px;padding:9px 11px;margin-top:8px}
.tech:hover{border-color:var(--sc)}.tech{background:var(--card)}.tech b{font:700 12.5px ui-monospace,Consolas,monospace;color:var(--accent-2)}.tech span{font-size:13px;line-height:1.35}.tech em{font-style:normal;font-size:12px;color:var(--muted)}
.tools{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.chip{font:inherit;font-size:12.5px;color:var(--soft);background:transparent;border:1px solid var(--line2);border-radius:999px;padding:4px 11px;cursor:pointer;text-transform:capitalize}
.chip b{color:var(--ink);margin-right:2px}.chip.active{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}.chip.active b{color:var(--accent-ink)}
#q{font:inherit;font-size:13px;color:var(--ink);background:var(--bg2);border:1px solid var(--line2);border-radius:9px;padding:6px 11px;min-width:230px}
#q:focus{outline:2px solid var(--accent);outline-offset:1px}
.findings{display:flex;flex-direction:column;gap:8px}
.finding{border:1px solid var(--line);border-radius:12px;background:var(--card2);overflow:hidden}.finding[open]{border-color:var(--line2)}
.finding:target{box-shadow:0 0 0 2px var(--accent)}
summary{list-style:none;display:grid;grid-template-columns:4px 84px 1fr 170px 120px 18px;align-items:center;gap:14px;padding:12px 16px 12px 0;cursor:pointer}
summary::-webkit-details-marker{display:none}.stripe{align-self:stretch;margin:-12px 0}
.sev{display:inline-block;text-align:center;font:700 11px/1 ui-monospace,Consolas,monospace;letter-spacing:.06em;text-transform:uppercase;padding:6px 0;border-radius:6px;width:84px}
.sev-critical{background:var(--critical);color:#5c1326}.sev-high{background:color-mix(in srgb,var(--high) 55%,transparent);color:var(--high-ink)}
.sev-medium{background:color-mix(in srgb,var(--medium) 60%,transparent);color:var(--medium-ink)}.sev-low{background:color-mix(in srgb,var(--low) 55%,transparent);color:var(--low-ink)}
.f-main{display:flex;flex-direction:column;min-width:0}.f-title{font-weight:650}.f-meta{display:flex;gap:12px;flex-wrap:wrap;color:var(--muted);font-size:13px}.f-meta i{font-style:normal;color:var(--muted-2)}
.f-tech{display:flex;flex-direction:column;font-size:12.5px;color:var(--muted)}.f-tech b{font:700 12.5px ui-monospace,Consolas,monospace;color:var(--accent-2)}
.f-when{font:12.5px ui-monospace,Consolas,monospace;color:var(--muted);text-align:right}
.chev{width:9px;height:9px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(45deg);transition:transform .15s}
.finding[open] .chev{transform:rotate(-135deg)}
.f-body{padding:4px 22px 20px 22px;border-top:1px solid var(--line)}.f-desc{color:var(--soft);margin:14px 0 16px}
.f-grid{display:grid;grid-template-columns:1.3fr 1fr;gap:24px}.f-grid p{margin:0 0 16px;color:var(--soft);font-size:14px}
.kv{border-collapse:collapse;width:100%;font-size:13.5px}.kv th{text-align:left;font-weight:500;color:var(--muted);padding:5px 14px 5px 0;white-space:nowrap;vertical-align:top;width:1%}
.kv td{padding:5px 0;word-break:break-word;font-family:ui-monospace,Consolas,monospace;font-size:12.5px}.kv tr+tr{border-top:1px dashed var(--line)}
.mitre{display:block;text-decoration:none;color:var(--ink);border:1px solid var(--line2);border-radius:10px;padding:10px 12px;font-size:13.5px}
.mitre:hover{border-color:var(--accent)}.mitre b{font-family:ui-monospace,Consolas,monospace;color:var(--accent-2)}.mitre span{display:block;color:var(--muted);font-size:12.5px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}.grid2 .card{margin-bottom:0}.grid2{margin-bottom:18px}
.bars{display:flex;flex-direction:column;gap:9px}.bar-row{display:grid;grid-template-columns:150px 1fr 80px;gap:12px;align-items:center;font-size:13px}
.bar-label{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:10px;background:var(--bg2);border-radius:5px;overflow:hidden}.bar-fill{display:block;height:100%;border-radius:5px}
.bar-value{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.donut{display:flex;align-items:center;gap:22px}.donut svg{width:170px;flex:none}.slice:hover{opacity:.85}
.donut-n{fill:var(--ink);font:800 22px ui-sans-serif,"Segoe UI",sans-serif}
.legend{list-style:none;margin:0;padding:0;flex:1;display:flex;flex-direction:column;gap:7px;font-size:13.5px}
.legend li{display:grid;grid-template-columns:12px 1fr auto;gap:10px;align-items:center}.legend i{width:12px;height:12px;border-radius:3px}.legend b{font-variant-numeric:tabular-nums;color:var(--soft)}
.offenders{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:12px}.offenders li{display:grid;grid-template-columns:10px auto 1fr;gap:10px;align-items:center}
.dot{width:10px;height:10px;border-radius:50%}.offenders .muted{text-align:right}
.table-wrap{overflow-x:auto}.data{border-collapse:collapse;width:100%;font-size:13.5px}
.data th{text-align:left;color:var(--muted);font-weight:500;font-size:12.5px;padding:8px 12px;border-bottom:1px solid var(--line2)}
.data td{padding:8px 12px;border-bottom:1px solid var(--line);font-variant-numeric:tabular-nums}.data tr:hover td{background:var(--card2)}
.empty{color:var(--muted);margin:6px 0}.clear-box{padding:22px;border:1px dashed var(--ok);border-radius:12px;color:var(--ok-ink);background:color-mix(in srgb,var(--ok) 18%,var(--card));text-align:center}
.foot{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;color:var(--muted);font-size:12.5px;padding-top:6px;padding-bottom:40px}
.jump{display:flex;gap:4px;margin-left:auto;margin-right:12px}.jump a{color:var(--soft);text-decoration:none;font-size:13.5px;padding:6px 10px;border-radius:8px}
.jump a:hover{background:var(--card2);color:var(--ink)}
.lead{margin:-4px 0 14px;color:var(--soft);font-size:14px}
.search{font:inherit;font-size:13px;color:var(--ink);background:var(--bg2);border:1px solid var(--line2);border-radius:9px;padding:7px 11px;min-width:260px}
.search:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px}
.pk-tools{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.pk-tools select{font:inherit;font-size:13px;color:var(--ink);background:var(--card);border:1px solid var(--line2);border-radius:9px;padding:6px 10px}
.check{display:flex;gap:6px;align-items:center;font-size:13px;color:var(--soft);cursor:pointer}
.seg{display:inline-flex;border:1px solid var(--line2);border-radius:9px;overflow:hidden;margin-left:auto}
.seg button{font:inherit;font-size:12.5px;border:0;background:var(--card);color:var(--soft);padding:6px 12px;cursor:pointer}
.seg button.on{background:var(--accent);color:var(--accent-ink);font-weight:600}
.pk-finding{display:flex;align-items:center;justify-content:space-between;gap:10px;background:color-mix(in srgb,var(--accent) 22%,var(--card));border:1px solid var(--accent);border-radius:10px;padding:8px 12px;margin-bottom:10px;font-size:13.5px}
.pk-table{border:1px solid var(--line);border-radius:12px;overflow:hidden;background:var(--card)}
.pk-row{display:grid;grid-template-columns:62px 84px minmax(0,1fr) minmax(0,1fr) 76px 62px minmax(0,2.6fr);gap:10px;align-items:center;height:32px;padding:0 12px;font-size:12.8px;border-bottom:1px solid var(--line);white-space:nowrap}
.pk-row span{overflow:hidden;text-overflow:ellipsis}
.pk-headrow{background:var(--card2);color:var(--muted);font-weight:600;font-size:12px;height:34px}
.pk-list{height:460px;overflow-y:auto;position:relative;outline:none}
.pk-list .pk-row{position:absolute;left:0;right:0;cursor:pointer;font-variant-numeric:tabular-nums}
.pk-list .pk-row:hover{background:var(--card2)}
.pk-row.sel{background:color-mix(in srgb,var(--accent) 30%,var(--card))!important}
.pk-row.f-critical{background:color-mix(in srgb,var(--critical) 26%,var(--card));box-shadow:inset 4px 0 0 var(--critical)}
.pk-row.f-high{background:color-mix(in srgb,var(--high) 24%,var(--card));box-shadow:inset 4px 0 0 var(--high)}
.pk-row.f-medium{background:color-mix(in srgb,var(--medium) 24%,var(--card));box-shadow:inset 4px 0 0 var(--medium)}
.pk-row.f-low{background:color-mix(in srgb,var(--low) 24%,var(--card));box-shadow:inset 4px 0 0 var(--low)}
.pk-no,.pk-t,.pk-len{font-family:ui-monospace,Consolas,monospace;color:var(--muted)}
.pk-proto{font:600 11.5px ui-monospace,Consolas,monospace}
.pk-shown{margin:8px 2px 14px}
.pk-detail{border:1px solid var(--line);border-radius:12px;background:var(--card2);padding:16px 18px}
.pk-dhead{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:baseline;margin-bottom:6px}
.pk-dhead h3{margin:0;font-size:16px}.pk-dhead .muted{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.pk-explain{font-size:15.5px;line-height:1.5;margin:4px 0 12px;color:var(--ink)}
.pk-badges{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.pk-badge{font-size:12.5px;text-decoration:none;color:var(--ink);border-radius:999px;padding:3px 10px;border:1px solid var(--line2);background:var(--card)}
.pk-badge i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
.pk-cols{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:18px}
.layer{border:1px solid var(--line);border-radius:10px;background:var(--card);margin-bottom:8px;overflow:hidden}
.layer>summary{display:flex;gap:10px;padding:8px 12px;cursor:pointer;font-size:13px;grid-template-columns:none}
.layer>summary b{white-space:nowrap}.layer>summary span{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.layer table{width:100%;border-collapse:collapse;font-size:12.5px;border-top:1px solid var(--line)}
.layer th{text-align:left;font-weight:500;color:var(--muted);padding:5px 12px;width:36%;vertical-align:top}
.layer td{padding:5px 12px 5px 0;font-family:ui-monospace,Consolas,monospace;word-break:break-word}
.hex{max-width:560px;margin:0;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;font:12px/1.55 ui-monospace,Consolas,monospace;overflow:auto;max-height:340px;color:var(--soft);white-space:pre}
.hex .o{color:var(--muted-2)}.hex .a{color:var(--accent-2)}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.tab{font:inherit;font-size:13px;color:var(--soft);background:transparent;border:1px solid var(--line2);border-radius:9px;padding:6px 12px;cursor:pointer}
.tab b{color:var(--ink);margin-right:3px}.tab.on{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}.tab.on b{color:var(--accent-ink)}
.ex-wrap{margin-top:12px;max-height:520px;overflow:auto;border:1px solid var(--line);border-radius:12px}
.ex-wrap .data th{position:sticky;top:0;background:var(--card2)}
.data td.wrap{white-space:normal;word-break:break-word;max-width:420px}
.linkish{background:none;border:0;padding:0;font:inherit;color:var(--accent-2);cursor:pointer;text-decoration:underline;text-decoration-color:color-mix(in srgb,var(--accent-2) 40%,transparent)}
.tagx{display:inline-block;font-size:11.5px;border-radius:6px;padding:1px 7px;background:color-mix(in srgb,var(--critical) 40%,transparent);color:var(--critical-ink)}
.show-packets{margin-top:14px;width:100%}
@media (max-width:900px){.pk-row{grid-template-columns:54px minmax(0,1fr) minmax(0,1fr) 64px minmax(0,2fr)}.pk-row .pk-t,.pk-row .pk-len,.pk-headrow span:nth-child(2),.pk-headrow span:nth-child(6){display:none}.pk-cols{grid-template-columns:1fr}.jump{display:none}}
@media (max-width:900px){.hero,.grid2,.f-grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,1fr)}
summary{grid-template-columns:4px 84px 1fr 18px}.f-tech,.f-when{display:none}}
@media print{.top,.tools,#expand{display:none}.finding{break-inside:avoid}details>.f-body{display:block}}
"""

JS = """
(function(){
  var root=document.documentElement;
  try{var saved=localStorage.getItem('packetlens-theme');}catch(e){}
  if(saved){root.dataset.theme=saved;}
  document.getElementById('theme').onclick=function(){
    var next=root.dataset.theme==='dark'?'light':'dark';root.dataset.theme=next;
    try{localStorage.setItem('packetlens-theme',next);}catch(e){}
  };
  var filter='all',q=document.getElementById('q'),items=[].slice.call(document.querySelectorAll('.finding'));
  function apply(){
    var term=(q.value||'').trim().toLowerCase(),shown=0;
    items.forEach(function(el){
      var ok=(filter==='all'||el.dataset.sev===filter)&&(!term||el.dataset.search.indexOf(term)>=0);
      el.hidden=!ok;if(ok)shown++;
    });
    document.getElementById('nomatch').hidden=shown>0||!items.length;
  }
  [].forEach.call(document.querySelectorAll('.chip'),function(chip){
    chip.onclick=function(){
      filter=chip.dataset.filter;
      [].forEach.call(document.querySelectorAll('.chip'),function(c){c.classList.toggle('active',c===chip);});
      apply();
    };
  });
  q.oninput=apply;
  var expand=document.getElementById('expand');
  expand.onclick=function(){
    var open=expand.textContent==='Expand all';
    items.forEach(function(el){if(!el.hidden)el.open=open;});
    expand.textContent=open?'Collapse all':'Expand all';
  };
  function openHash(){var el=location.hash&&document.getElementById(location.hash.slice(1));if(el&&el.tagName==='DETAILS'){el.open=true;}}
  window.addEventListener('hashchange',openHash);openHash();
  document.getElementById('export').onclick=function(){
    var data=document.getElementById('report-data').textContent;
    var blob=new Blob([data],{type:'application/json'});var a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download=(JSON.parse(data).capture.file||'report')+'.packetlens.json';
    document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},0);
  };
})();
"""


PACKET_JS = r"""
(function(){
  var DATA=JSON.parse(document.getElementById('report-data').textContent);
  var ALERTS=DATA.alerts||[], EX=DATA.extracted||{}, SEVS=['low','medium','high','critical'];
  function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e;}
  function fmtBytes(n){var u=['B','KB','MB','GB'],i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return (i?n.toFixed(1):n)+' '+u[i];}
  function rel(t){if(t==null)return '';var m=Math.floor(t/60),s=(t%60);return '+'+String(m).padStart(2,'0')+':'+s.toFixed(3).padStart(6,'0');}
  function sevOf(idx){var w=-1;idx.forEach(function(i){var a=ALERTS[i];if(a){w=Math.max(w,SEVS.indexOf(a.severity));}});return w<0?'':SEVS[w];}

  /* ---------------- extracted information ---------------- */
  var tab='hosts', exQ=document.getElementById('ex-q'), exT=document.getElementById('ex-table'), exNote=document.getElementById('ex-note');
  var COLS={
    hosts:[['IP address',function(r){return {host:r.ip};}],['Names',function(r){return r.names.join(', ');}],['MAC address',function(r){return r.macs.join(', ');}],
           ['Likely OS (from TTL)',function(r){return r.os_guess;}],['Open ports seen',function(r){return r.open_ports.join(', ');}],
           ['Sent',function(r){return r.sent_packets.toLocaleString()+' pkts · '+fmtBytes(r.sent_bytes);}],['Received',function(r){return r.received_packets.toLocaleString()+' pkts · '+fmtBytes(r.received_bytes);}]],
    domains:[['Domain',function(r){return r.name;}],['Asked for',function(r){return Object.keys(r.types).join(', ');}],['Resolved to',function(r){return r.nxdomain&&!r.answers.length?{tag:'does not exist'}:r.answers.join(', ');}],
             ['Asked by',function(r){return {hosts:r.clients};}],['Queries',function(r){return r.queries;}]],
    http:[['Packet',function(r){return {packet:r.no};}],['Client',function(r){return {host:r.client};}],['Method',function(r){return r.method;}],['URL',function(r){return r.url;}],
          ['Status',function(r){return r.status;}],['User agent',function(r){return r.user_agent;}]],
    tls:[['Site (server name)',function(r){return r.name;}],['Server IPs',function(r){return {hosts:r.servers};}],['Clients',function(r){return {hosts:r.clients};}],
         ['Sessions',function(r){return r.sessions;}],['Protocols',function(r){return r.alpn.join(', ');}]],
    ua:[['User agent',function(r){return r.user_agent;}],['Requests',function(r){return r.requests;}]]
  };
  var SRC={hosts:'hosts',domains:'domains',http:'http_requests',tls:'tls_servers',ua:'user_agents'};
  function cell(v){
    var td=el('td');
    if(v&&typeof v==='object'){
      if(v.host!=null){var b=el('button','linkish',v.host);b.onclick=function(){filterHost(v.host);};td.appendChild(b);}
      else if(v.hosts){v.hosts.forEach(function(h,i){if(i)td.appendChild(document.createTextNode(', '));var b=el('button','linkish',h);b.onclick=function(){filterHost(h);};td.appendChild(b);});}
      else if(v.packet!=null){var p=el('button','linkish','#'+v.packet);p.onclick=function(){openPacket(v.packet);};td.appendChild(p);}
      else if(v.tag){td.appendChild(el('span','tagx',v.tag));}
    } else {td.textContent=v==null?'':String(v);if(String(v).length>40)td.className='wrap';}
    return td;
  }
  function renderEx(){
    var rows=EX[SRC[tab]]||[], cols=COLS[tab], q=(exQ.value||'').toLowerCase();
    if(q)rows=rows.filter(function(r){return JSON.stringify(r).toLowerCase().indexOf(q)>=0;});
    exT.textContent='';var thead=el('thead'),tr=el('tr');cols.forEach(function(c){tr.appendChild(el('th',null,c[0]));});thead.appendChild(tr);exT.appendChild(thead);
    var tb=el('tbody');rows.slice(0,500).forEach(function(r){var row=el('tr');cols.forEach(function(c){row.appendChild(cell(c[1](r)));});tb.appendChild(row);});exT.appendChild(tb);
    var total=(tab==='hosts'&&!q)?(EX.host_count||rows.length):rows.length;
    exNote.textContent=rows.length?(total>Math.min(rows.length,500)?'Showing the first '+Math.min(rows.length,500).toLocaleString()+' of '+total.toLocaleString()+(tab==='hosts'?', busiest first.':'. Filter to narrow it down.'):rows.length.toLocaleString()+' rows.')+(tab==='hosts'?' Click an address to see its packets.':''):'Nothing found in this capture.';
  }
  [].forEach.call(document.querySelectorAll('.tab'),function(b){b.onclick=function(){tab=b.dataset.tab;[].forEach.call(document.querySelectorAll('.tab'),function(x){x.classList.toggle('on',x===b);});renderEx();};});
  exQ.oninput=renderEx;renderEx();

  /* ---------------- packets ---------------- */
  var list=document.getElementById('pk-list');
  if(!list){window.filterHost=function(){};return;}
  var spacer=document.getElementById('pk-spacer'),detail=document.getElementById('pk-detail'),shown=document.getElementById('pk-shown');
  var pq=document.getElementById('pk-q'),pproto=document.getElementById('pk-proto'),pflag=document.getElementById('pk-flag');
  var banner=document.getElementById('pk-finding'),ROW=32,ROWS=[],VIEW=[],sel=null,mode='plain',alertFilter=null,byNo={};
  function filterHost(h){pq.value=h;alertFilter=null;banner.hidden=true;apply();document.getElementById('packets').scrollIntoView({behavior:'smooth'});}
  window.filterHost=filterHost;
  function apply(){
    var q=(pq.value||'').trim().toLowerCase(),pr=pproto.value,fl=pflag.checked;
    VIEW=ROWS.filter(function(r){
      if(alertFilter!=null&&r[8].indexOf(alertFilter)<0)return false;
      if(fl&&!r[8].length)return false;
      if(pr&&r[4]!==pr)return false;
      if(q){if(!r._s)r._s=(r[0]+' '+r[2]+' '+r[3]+' '+r[4]+' '+r[6]+' '+r[7]).toLowerCase();if(r._s.indexOf(q)<0)return false;}
      return true;
    });
    spacer.style.height=(VIEW.length*ROW)+'px';list.scrollTop=0;draw();
    shown.textContent=VIEW.length.toLocaleString()+' of '+ROWS.length.toLocaleString()+' packets shown';
  }
  function draw(){
    var top=list.scrollTop,h=list.clientHeight,first=Math.max(0,Math.floor(top/ROW)-8),last=Math.min(VIEW.length,Math.ceil((top+h)/ROW)+8);
    [].slice.call(list.querySelectorAll('.pk-row')).forEach(function(n){n.remove();});
    for(var i=first;i<last;i++){
      var r=VIEW[i],row=el('div','pk-row');row.style.top=(i*ROW)+'px';
      var sv=sevOf(r[8]);if(sv)row.classList.add('f-'+sv);if(sel===r[0])row.classList.add('sel');
      row.appendChild(el('span','pk-no',r[0]));row.appendChild(el('span','pk-t',rel(r[1])));row.appendChild(el('span',null,r[2]));
      row.appendChild(el('span',null,r[3]));row.appendChild(el('span','pk-proto',r[4]));row.appendChild(el('span','pk-len',r[5]));
      var what=el('span',null,mode==='plain'?r[7]:r[6]);what.title=mode==='plain'?r[6]:r[7];row.appendChild(what);
      row.dataset.no=r[0];row.onclick=(function(rr){return function(){select(rr);};})(r);
      list.appendChild(row);
    }
  }
  list.addEventListener('scroll',function(){window.requestAnimationFrame(draw);});
  list.addEventListener('keydown',function(e){
    if(e.key!=='ArrowDown'&&e.key!=='ArrowUp')return;e.preventDefault();
    var i=VIEW.findIndex(function(r){return r[0]===sel;});i=Math.max(0,Math.min(VIEW.length-1,i+(e.key==='ArrowDown'?1:-1)));
    if(VIEW[i]){select(VIEW[i]);var y=i*ROW;if(y<list.scrollTop||y>list.scrollTop+list.clientHeight-ROW)list.scrollTop=y-list.clientHeight/2;}
  });
  function hexdump(b64){
    var bin=atob(b64),out=document.createDocumentFragment();
    for(var o=0;o<bin.length;o+=16){
      var hex='',asc='';
      for(var j=0;j<16;j++){if(o+j<bin.length){var c=bin.charCodeAt(o+j);hex+=(c<16?'0':'')+c.toString(16)+' ';asc+=(c>31&&c<127)?bin[o+j]:'.';}else{hex+='   ';}if(j===7)hex+=' ';}
      out.appendChild(el('span','o',o.toString(16).padStart(4,'0')+'  '));out.appendChild(document.createTextNode(hex+' '));out.appendChild(el('span','a',asc));out.appendChild(document.createTextNode('\n'));
    }
    return out;
  }
  function select(r){
    sel=r[0];draw();detail.textContent='';
    var head=el('div','pk-dhead');head.appendChild(el('h3',null,'Packet '+r[0]+' · '+r[4]));
    head.appendChild(el('span','muted',rel(r[1])+' · '+r[5]+' bytes · '+r[2]+' → '+r[3]));detail.appendChild(head);
    detail.appendChild(el('p','pk-explain',r[7]));
    if(r[8].length){
      var bs=el('div','pk-badges');
      r[8].forEach(function(i){var a=ALERTS[i];if(!a)return;var link=el('a','pk-badge');link.href='#'+a.anchor;
        var dot=el('i');dot.style.background='var(--'+a.severity+')';link.appendChild(dot);link.appendChild(document.createTextNode('Part of: '+a.title));bs.appendChild(link);});
      detail.appendChild(bs);
    }
    var cols=el('div','pk-cols'),left=el('div'),right=el('div');
    left.appendChild(el('h4',null,'What it carries, layer by layer'));
    r[9].forEach(function(L,k){
      var d=el('details','layer');if(k===r[9].length-1||k>=2)d.open=(k===r[9].length-1);
      var su=el('summary');su.appendChild(el('b',null,L[0]));su.appendChild(el('span',null,L[1]));d.appendChild(su);
      var t=el('table');L[2].forEach(function(f){var tr=el('tr');tr.appendChild(el('th',null,f[0]));tr.appendChild(el('td',null,f[1]));t.appendChild(tr);});
      d.appendChild(t);left.appendChild(d);
    });
    right.appendChild(el('h4',null,'Raw bytes'+(r[5]>256?' (first 256 of '+r[5]+')':'')));
    var pre=el('pre','hex');pre.appendChild(hexdump(r[10]));right.appendChild(pre);
    cols.appendChild(left);cols.appendChild(right);detail.appendChild(cols);
  }
  function openPacket(no){var r=byNo[no];if(!r)return;alertFilter=null;banner.hidden=true;pq.value='';pflag.checked=false;pproto.value='';apply();
    var i=VIEW.indexOf(r);list.scrollTop=Math.max(0,i*ROW-list.clientHeight/2);select(r);document.getElementById('packets').scrollIntoView({behavior:'smooth'});}
  window.openPacket=openPacket;
  pq.oninput=apply;pproto.onchange=apply;pflag.onchange=apply;
  document.getElementById('pk-clear').onclick=function(){alertFilter=null;banner.hidden=true;apply();};
  [].forEach.call(document.querySelectorAll('.seg button'),function(b){b.onclick=function(){mode=b.dataset.view;
    [].forEach.call(document.querySelectorAll('.seg button'),function(x){x.classList.toggle('on',x===b);});
    document.getElementById('pk-col').textContent=mode==='plain'?'What happened':'Info';draw();};});
  [].forEach.call(document.querySelectorAll('.show-packets'),function(b){b.onclick=function(){
    alertFilter=+b.dataset.alert;pq.value='';pproto.value='';pflag.checked=false;var a=ALERTS[alertFilter];
    banner.querySelector('span').textContent='Showing the packets behind: '+a.title;banner.hidden=false;apply();
    if(VIEW[0])select(VIEW[0]);document.getElementById('packets').scrollIntoView({behavior:'smooth'});};});

  var blob=document.getElementById('packet-data').textContent.trim();
  if(!blob)return;
  if(!window.DecompressionStream){detail.textContent='This browser cannot open the packet list. Use a current version of Chrome, Edge, Firefox or Safari.';return;}
  var bytes=Uint8Array.from(atob(blob),function(c){return c.charCodeAt(0);});
  new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text().then(function(text){
    ROWS=JSON.parse(text);var protos={};
    ROWS.forEach(function(r){byNo[r[0]]=r;protos[r[4]]=(protos[r[4]]||0)+1;});
    Object.keys(protos).sort().forEach(function(p){var o=el('option',null,p+' ('+protos[p].toLocaleString()+')');o.value=p;pproto.appendChild(o);});
    apply();
  });
})();
"""
