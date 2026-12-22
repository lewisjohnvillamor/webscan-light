"""CSV export of findings — for spreadsheets, ticket imports and triage.

Works for both the website ScanResult and any ToolReport, since both expose
``sorted_findings``. One row per finding with the fields a triager wants.
"""
from __future__ import annotations

import csv
import io

COLUMNS = ["severity", "confidence", "title", "port", "cve", "cwe", "cvss_v3",
           "epss_score", "cisa_kev", "recommendation", "references"]


def _cell(value) -> str:
    """Text for one cell; never something a spreadsheet would run as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _number(value: float | None) -> str:
    return "" if value is None else f"{value:g}"


def render_csv(report) -> str:
    return render_csv_data(report.as_dict())


def render_csv_data(data: dict) -> str:
    """Render from a report's JSON form, as kept for stored scans."""
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\n")
    writer.writerow(["target", _cell(data.get("target"))])
    writer.writerow(COLUMNS)
    for f in data.get("findings", []):
        c = f.get("classification") or {}
        cisa = c.get("cisa_kev")
        writer.writerow([_cell(value) for value in (
            f.get("severity"),
            f.get("confidence"),
            f.get("title"),
            f.get("port"),
            ", ".join(c.get("cve") or []),
            ", ".join(c.get("cwe") or []),
            _number(c.get("cvss_v3")),
            _number(c.get("epss_score")),
            "" if cisa is None else str(cisa),
            (f.get("recommendation") or "").replace("\n", " ").strip(),
            " ".join(f.get("references") or []),
        )])
    return buf.getvalue()
