"""A single self-contained HTML report: no external requests, safe to email or archive."""

from __future__ import annotations

import json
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


def _alert_card(a: Alert, start: float | None) -> str:
    rows = "".join(f"<tr><th>{escape(label(k))}</th><td>{escape(str(v))}</td></tr>" for k, v in a.evidence.items())
    when = f"{offset(a.first_seen, start)} → {offset(a.last_seen, start)}" if start else timestamp(a.first_seen)
    search = " ".join([a.title, a.rule, a.src, a.dst, a.technique.id, a.technique.name, a.technique.tactic]).lower()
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
          <b>{escape(a.technique.id)}</b> {escape(a.technique.name)}<span>{escape(a.technique.tactic)} ↗</span></a></div>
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
    findings = "".join(_alert_card(a, start) for a in alerts) or (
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

  <section class="grid2">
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
<script>{JS}</script>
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
*{box-sizing:border-box}html{scroll-behavior:smooth}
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
