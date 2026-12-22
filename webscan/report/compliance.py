"""Compliance mapping: turn findings into an OWASP/PCI-DSS/ASVS report pack."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape

from webscan import __version__

# CWE -> (PCI-DSS v3.2.1 requirement, OWASP ASVS 4.0 section). Coarse but useful;
# None where the standard has no requirement that clearly covers the weakness.
CWE_MAP: dict[str, tuple[str | None, str | None]] = {
    "CWE-16": ("2.2 Secure configuration", "V14.1 Build & Deploy"),
    "CWE-79": ("6.5.7 Cross-site scripting", "V5.3 Output Encoding"),
    "CWE-89": ("6.5.1 Injection flaws", "V5.3 Injection Prevention"),
    "CWE-200": ("6.5.5 Improper error handling / information leakage", "V14.3 Information Disclosure"),
    "CWE-209": ("6.5.5 Improper error handling / information leakage", "V7.4 Error Handling"),
    "CWE-256": ("8.2.1 Protect stored credentials", "V2.4 Credential Storage"),
    "CWE-295": ("4.1 Trusted certificates", "V9.2 Server Communications"),
    "CWE-312": ("6.5.3 Insecure cryptographic storage", "V8.3 Sensitive Private Data"),
    "CWE-319": ("4.1 Encrypt transmission", "V9.1 Data in Transit"),
    "CWE-327": ("4.1 Strong cryptography", "V6.2 Algorithms"),
    "CWE-388": ("6.5.5 Improper error handling / information leakage", "V7.4 Error Handling"),
    "CWE-434": (None, "V12.1 File Upload"),
    "CWE-489": ("2.2 Secure configuration", "V14.3 Information Disclosure"),
    "CWE-548": ("2.2 Secure configuration", "V4.3 Other Access Control"),
    "CWE-598": (None, "V8.3 Sensitive Private Data"),
    "CWE-601": (None, "V5.1 Input Validation"),
    "CWE-614": ("6.5.10 Session management", "V3.4 Cookie-based Session"),
    "CWE-615": (None, "V14.3 Information Disclosure"),
    "CWE-770": (None, "V11.1 Business Logic (anti-automation)"),
    "CWE-798": ("6.3.1 No hard-coded creds", "V2.10 Service Authentication"),
    "CWE-829": (None, "V14.2 Dependency"),
    "CWE-942": ("6.5.8 Improper access control", "V14.5 HTTP Request Header Validation"),
    "CWE-1004": ("6.5.10 Session management", "V3.4 Cookie-based Session"),
    "CWE-1021": (None, "V14.4 HTTP Security Headers"),
    "CWE-1035": ("6.2 Patch known vulnerabilities", "V14.2 Dependency"),
    "CWE-1104": ("6.2 Patch known vulnerabilities", "V14.2 Dependency"),
}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _controls(cwes: list[str], index: int) -> str:
    return "; ".join(sorted({CWE_MAP[c][index] for c in cwes if c in CWE_MAP and CWE_MAP[c][index]}))


def _table(columns: list[str], rows: list[tuple[str, ...]]) -> str:
    """A findings table whose first column is the severity."""
    head = "".join(f'<th scope="col">{escape(column)}</th>' for column in columns)
    body = "\n".join(
        f'<tr><td><span class="sev-chip" style="--sev-color:var(--{sev.lower()});'
        f'--sev-bg:var(--{sev.lower()}-bg)">{escape(sev)}</span></td>'
        + "".join(f"<td>{escape(cell or '—')}</td>" for cell in cells) + "</tr>"
        for sev, *cells in rows)
    return ('<div class="card" style="padding:6px"><div class="table-scroll" style="border:0">'
            f'<table class="data"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div></div>')


def render(scan_row: dict) -> str:
    data = json.loads(scan_row.get("json") or "{}")
    findings = sorted(data.get("findings", []), key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
    mapped, unmapped = [], []
    for f in findings:
        classification = f.get("classification") or {}
        cwes = classification.get("cwe") or []
        sev = f.get("severity") if f.get("severity") in SEV_ORDER else "Info"
        lead = (sev, f.get("title") or "", ", ".join(cwes))
        controls = ("; ".join(classification.get("owasp_2021") or []), _controls(cwes, 0), _controls(cwes, 1))
        if any(controls):
            mapped.append(lead + controls)
        else:
            unmapped.append(lead)

    lead_columns = ["Severity", "Finding", "CWE"]
    if mapped:
        body = (f'<p class="section-hint">{len(mapped)} of {len(findings)} findings map to at least one control.</p>'
                + _table([*lead_columns, "OWASP 2021", "PCI-DSS v3.2.1", "OWASP ASVS 4.0"], mapped))
    else:
        body = '<div class="empty-state">No findings to map.</div>'
    if unmapped:
        body += ('<h2 class="section">Not mapped</h2><p class="section-hint">No control is recorded here for '
                 'these findings. Review them separately.</p>' + _table(lead_columns, unmapped))

    from .html import _environment
    styles = _environment().get_template("_styles.html.j2").render()
    generated = datetime.now(timezone.utc).strftime("%b %d, %Y %H:%M UTC")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Compliance mapping — {escape(scan_row.get('target') or '')}</title>{styles}</head>
<body><div class="sheet">
<header class="masthead"><span class="code">webscan</span>
<h1>Compliance Mapping</h1><span class="spacer"></span>
<span class="scan-type-pill">{escape(scan_row.get('tool_name') or '')}</span>
<div class="sub">Target: {escape(scan_row.get('target') or '')}</div></header>
<div class="notice">Findings mapped to OWASP Top 10 (2021), PCI-DSS v3.2.1 and OWASP ASVS 4.0.
This is an aid to compliance work, not a formal attestation.</div>
<h2 class="section">Control mapping</h2>
{body}
<footer><span>Generated by webscan-light v{__version__}</span><span>{generated}</span></footer>
</div></body></html>"""
