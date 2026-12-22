"""SQL injection detector (active, non-destructive).

Uses three classic, low-impact signals: database error messages, boolean
differential (AND 1=1 vs AND 1=2), and an optional time-based probe. It reads
only; it never modifies data and sends no destructive statements.
"""
from __future__ import annotations

import re

from webscan.core.http import HttpClient, normalize_target
from webscan.core.models import Classification, Confidence, Finding, Severity, Table
from webscan.core.toolreport import Section, ToolReport

from .base import ToolOptions, tool
from .injection import InjectionPoint, confirmed_delay, discover

SQL_ERRORS = [
    (re.compile(r"(?i)SQL syntax.*MySQL"), "MySQL"),
    (re.compile(r"(?i)valid MySQL result"), "MySQL"),
    (re.compile(r"(?i)\bORA-\d{5}"), "Oracle"),
    (re.compile(r"(?i)PostgreSQL.*ERROR"), "PostgreSQL"),
    (re.compile(r"(?i)Unclosed quotation mark after the character string"), "MSSQL"),
    (re.compile(r"(?i)Microsoft OLE DB Provider for SQL Server"), "MSSQL"),
    (re.compile(r"(?i)SQLite/JDBCDriver"), "SQLite"),
    (re.compile(r"(?i)sqlite3.OperationalError"), "SQLite"),
    (re.compile(r"(?i)SQLSTATE\["), "generic SQL"),
    (re.compile(r"(?i)\bpsql:.*ERROR"), "PostgreSQL"),
]
ERROR_PROBES = ["'", '"', "')", "';"]


def _error_dbms(text: str, baseline: str = "") -> str | None:
    for pattern, dbms in SQL_ERRORS:
        if pattern.search(text) and not pattern.search(baseline):
            return dbms
    return None


def _boolean_differs(client: HttpClient, point: InjectionPoint) -> bool:
    """True when a true condition keeps the page as it is and a false one changes it, repeatably."""
    original = point.original
    true, false = f"{original}' AND '1'='1", f"{original}' AND '1'='2"
    # True-false-false-true: content that merely alternates or rotates breaks the pattern.
    replies = [point.send(client, value) for value in (original, true, false, false, true)]
    if not all(r.ok for r in replies) or replies[1].status_code != replies[2].status_code:
        return False
    base, true1, false1, false2, true2 = (len(r.text) for r in replies)
    delta = abs(true1 - false1)
    noise = max(abs(true1 - true2), abs(false1 - false2), abs(base - true1))
    return delta > 40 and noise * 4 < delta


@tool(id="sqli", name="SQLi Detector", category="Exploit", glyph="💉", order=71,
      target_hint="URL with parameters", active=True,
      description="Actively test parameters for SQL injection (error, boolean and time based).")
def run(target: str, options: ToolOptions) -> ToolReport:
    base = normalize_target(target, keep_query=True)
    report = ToolReport(tool="sqli", tool_name="SQLi Detector", target=base)
    report.params = [("Target", base), ("Mode", "active (read-only probes)")]

    if not options.authorized:
        report.errors.append(
            "Active testing is disabled. Re-run with --authorized (CLI) or tick the "
            "authorization box (UI) to confirm you are permitted to test this target.")
        return report.finish("Blocked")

    client = HttpClient(timeout=max(options.timeout, 12), verify_tls=options.verify_tls, delay=options.delay,
                        cookie=options.cookie, cookie_url=base)
    points = discover(client, base, max_pages=options.max_items or 10, max_depth=2, render=options.render,
                      cookie=options.cookie)
    report.stats = [("Injection points", str(len(points)))]
    if not points:
        report.sections.append(Section(title="Injection points",
                                       intro="No GET/POST parameters were found to test."))
        return report.finish()

    tested_rows: list[list[str]] = []
    for point in points:
        original = point.original
        result = "no signal"
        detected = None
        baseline = point.send(client, original)

        # 1) Error-based.
        for probe in ERROR_PROBES if baseline.ok else []:
            resp = point.send(client, f"{original}{probe}")
            dbms = _error_dbms(resp.text, baseline.text) if resp.ok else None
            if dbms:
                detected = ("error-based", dbms, f"{original}{probe}")
                result = f"error-based ({dbms})"
                break

        # 2) Boolean-based differential.
        if not detected and _boolean_differs(client, point):
            detected = ("boolean-based", "differential response", "' AND '1'='1 vs '1'='2")
            result = "boolean-based (response differs)"

        # 3) Time-based (opt-in via active; kept to one careful probe).
        if not detected and options.extra.get("time_based") == "1":
            elapsed = confirmed_delay(
                client, point, lambda n, base=original: f"{base}'; SELECT pg_sleep({n})-- -", long=4, short=2)
            if elapsed:
                detected = ("time-based", "delayed response", f"{original}'; SELECT pg_sleep(4)-- -")
                result = f"time-based ({elapsed:.1f}s delay)"

        tested_rows.append([point.method, point.param, result])

        if detected:
            technique, evidence, payload = detected
            report.findings.append(Finding(
                test_id="sqli", title=f"SQL injection in parameter '{point.param}' ({technique})",
                severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
                table=Table(columns=["Method", "Parameter", "Technique", "Evidence"],
                            rows=[[point.method, point.param, technique, evidence]]),
                risk_description="The parameter alters the SQL query. An attacker can read or "
                                 "modify the entire database, bypass authentication, and in many "
                                 "configurations execute commands on the database host.",
                recommendation="Use parameterized queries / prepared statements everywhere and "
                               "apply least-privilege database accounts. Never concatenate input "
                               "into SQL.",
                references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
                classification=Classification(cwe=["CWE-89"], owasp_2021=["A3 - Injection"],
                                              owasp_2017=["A1 - Injection"]),
                request_response=f"{point.method} {point.url}\nparameter {point.param} = {payload}",
            ))

    report.sections.append(Section(
        title=f"Parameters tested ({len(tested_rows)})",
        table=Table(columns=["Method", "Parameter", "Result"], rows=tested_rows),
    ))
    report.stats.append(("HTTP requests", str(client.request_count)))
    return report.finish()
