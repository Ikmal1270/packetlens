"""Report writers: terminal, JSON and HTML."""

from __future__ import annotations

import json
from pathlib import Path

from ..engine import Report
from . import html


def to_json(report: Report, indent: int | None = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, default=str)


def write_json(report: Report, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(to_json(report) + "\n", encoding="utf-8")
    return path


def write_html(report: Report, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(html.render(report), encoding="utf-8")
    return path


__all__ = ["to_json", "write_html", "write_json"]
