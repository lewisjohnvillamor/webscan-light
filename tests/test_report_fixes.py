"""Regression tests for the reports, the CLI and notifications."""
from __future__ import annotations

import csv
import io
import json
import os
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

import pytest

from webscan import cli
from webscan.core import database, notify
from webscan.core.durations import format_duration, parse_duration
from webscan.core.models import Classification, Finding, ScanResult, Severity, Table
from webscan.core.toolreport import Section, ToolReport
from webscan.report import compliance, csvout, generic, pdf, sarif
from webscan.report import html as html_report

MARKUP = "x[/nope] [bold] :bomb:"


def _finding(test_id="a", title="T", severity=Severity.LOW, **kwargs) -> Finding:
    return Finding(test_id, title, severity, **kwargs)


def _scan(*findings, status="Finished", target="https://example.com/") -> ScanResult:
    return ScanResult(target=target, status=status, findings=list(findings))


def _tool(*findings, status="Finished", **kwargs) -> ToolReport:
    return ToolReport("xss", "XSS Detector", kwargs.pop("target", "example.com"),
                      findings=list(findings), **kwargs).finish(status)


@pytest.fixture()
def fake_tool(monkeypatch):
    """Make 'webscan run xss' return a prepared report instead of scanning."""
    from webscan.tools.base import get_tool, load_tools
    load_tools()

    def install(outcome):
        def func(target, options):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        monkeypatch.setattr(get_tool("xss"), "func", func)
    return install


# ---- durations -----------------------------------------------------------
@pytest.mark.parametrize("text,seconds", [
    ("90", 90), ("30m", 1800), ("1.5h", 5400), ("1h30m", 5400), ("7d", 604800), (" 2W ", 1209600)])
def test_parse_duration(text, seconds):
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("text", ["", "abc", "0", "0d", "-5", "-1d", "1x", "²", "²d", "1d foo", "9999999d"])
def test_parse_duration_rejects(text):
    with pytest.raises(ValueError):
        parse_duration(text)


def test_format_duration_round_trips():
    assert [format_duration(s) for s in (60, 1800, 5400, 86400, 604800, 0)] == \
        ["1m", "30m", "1h30m", "1d", "7d", "0s"]
    assert parse_duration(format_duration(93_784)) == 93_784


def test_schedule_commands(capsys):
    assert cli.main(["schedule", "website", "example.com", "--every", "soon"]) == 1
    assert cli.main(["schedule", "website", "example.com", "--every=-5"]) == 1
    capsys.readouterr()
    assert cli.main(["schedule", "website", "example.com", "--every", "90m"]) == 0
    out = capsys.readouterr().out
    assert "every 1h30m" in out
    schedule_id = out.split("(id ")[1].split(")")[0]
    cli.main(["schedules"])
    assert "1h30m" in capsys.readouterr().out
    assert cli.main(["schedules", "--remove", schedule_id]) == 0
    assert cli.main(["schedules", "--remove", schedule_id]) == 1
    assert "no schedule" in capsys.readouterr().err


# ---- terminal output -----------------------------------------------------
def test_terminal_output_escapes_scan_data(capsys):
    result = _scan(_finding(title=MARKUP), target=f"https://e/{MARKUP}")
    result.errors = [MARKUP]
    cli._print_terminal(result)
    assert capsys.readouterr().out.count("[/nope] [bold] :bomb:") == 3

    cli._print_tool_terminal(_tool(
        _finding(title=MARKUP), target=MARKUP, errors=[MARKUP],
        sections=[Section(MARKUP, table=Table([MARKUP], [[MARKUP]])), Section(MARKUP, kv=[(MARKUP, MARKUP)])]))
    assert capsys.readouterr().out.count("[/nope] [bold] :bomb:") == 9


def test_terminal_output_survives_a_trailing_backslash(capsys):
    cli._print_terminal(_scan(target="https://e/\\"))
    assert "https://e/\\" in capsys.readouterr().out


def test_terminal_says_when_rows_are_hidden(capsys):
    table = Table(["Host"], [[f"host{i}"] for i in range(41)])
    cli._print_tool_terminal(_tool(_finding(), sections=[Section("Hosts", table=table)]))
    out = capsys.readouterr().out
    assert "1 more row;" in out
    assert "1 finding ·" in out


# ---- scan command --------------------------------------------------------
def test_failed_scan_is_not_graded_or_stored(monkeypatch, capsys, tmp_path):
    failed = _scan(status="Failed", target="https://down.invalid/")
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: failed)
    output = tmp_path / "r.html"
    assert cli.main(["scan", "down.invalid", "-q", "-f", "html", "-o", str(output)]) == 1
    page = output.read_text(encoding="utf-8")
    assert "Scan failed" in page
    assert "Security grade" not in page and "No issues were identified" not in page
    assert database.list_scans(target="down.invalid") == []

    assert cli.main(["scan", "down.invalid", "-q"]) == 1
    out = capsys.readouterr().out
    assert "Scan failed" in out and "No issues identified" not in out


@pytest.mark.parametrize("flag", ["--only", "--skip"])
def test_unknown_test_ids_are_an_error(flag, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: pytest.fail("must not scan"))
    assert cli.main(["scan", "example.com", "-q", flag, "robots,nosuchtest"]) == 1
    assert "nosuchtest" in capsys.readouterr().err


@pytest.mark.parametrize("fmt", ["html", "json", "sarif", "csv"])
def test_scan_creates_the_output_directory(fmt, monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: _scan())
    output = tmp_path / "new" / "dir" / "report"
    assert cli.main(["scan", "example.com", "-q", "-f", fmt, "-o", str(output)]) == 0
    assert output.stat().st_size


def test_unwritable_output_is_a_clean_error(monkeypatch, capsys, tmp_path, fake_tool):
    monkeypatch.setattr(cli, "run_scan", lambda *a, **k: _scan())
    assert cli.main(["scan", "example.com", "-q", "-f", "html", "-o", str(tmp_path)]) == 1
    fake_tool(_tool())
    assert cli.main(["run", "xss", "example.com", "-q", "-f", "csv", "-o", str(tmp_path)]) == 1
    assert capsys.readouterr().err.count("could not write the report") == 2


def test_progress_shows_the_stage_before_checks_start(monkeypatch):
    class Tty(io.StringIO):
        def isatty(self):
            return True
    stream = Tty()
    monkeypatch.setattr(sys, "stderr", stream)
    progress = cli._make_progress()
    progress("Crawling", 0, 0)
    progress("Running checks", 0, 3)
    assert "Crawling…" in stream.getvalue()
    assert "0/3 checks" in stream.getvalue()
    assert "0/0" not in stream.getvalue()


# ---- run command ---------------------------------------------------------
@pytest.mark.parametrize("fmt", ["html", "json", "csv"])
def test_run_creates_the_output_directory(fmt, fake_tool, tmp_path):
    fake_tool(_tool())
    output = tmp_path / "new" / "report"
    assert cli.main(["run", "xss", "example.com", "-q", "-f", fmt, "-o", str(output)]) == 0
    assert output.stat().st_size


@pytest.mark.parametrize("error", [ValueError("bad target"), FileNotFoundError("no such wordlist")])
def test_run_reports_bad_input_without_a_traceback(error, fake_tool, capsys):
    fake_tool(error)
    assert cli.main(["run", "xss", "example.com", "-q"]) == 1
    assert f"error: {error}" in capsys.readouterr().err


def test_run_rejects_a_port_list_without_ports(fake_tool, capsys):
    fake_tool(_tool())
    assert cli.main(["run", "xss", "example.com", "-q", "--ports", "abc"]) == 1
    assert "invalid --ports" in capsys.readouterr().err


def test_blocked_tool_does_not_pass_fail_on(fake_tool, capsys):
    fake_tool(_tool(status="Blocked", errors=["not authorised"]))
    assert cli.main(["run", "xss", "example.com", "-q"]) == 0
    assert "not authorised" in capsys.readouterr().err
    assert cli.main(["run", "xss", "example.com", "-q", "--fail-on", "high"]) == 1
    assert "not authorised" in capsys.readouterr().err


@pytest.mark.parametrize("target,prefix,expected", [
    ("https://example.com/a", "xss-", "webscan-xss-example.com-"),
    ("http://[2001:db8::1]/", "", "webscan-2001-db8-1-"),
    ("[::1", "ssl-", "webscan-ssl-scan-"),
])
def test_default_output_names(target, prefix, expected):
    assert cli._default_output(target, "csv", prefix).name.startswith(expected)


def test_update_reports_failures(monkeypatch, capsys):
    from webscan.intel import feeds

    def failing(self):
        self.errors.append("CISA KEV download failed")
        return set()
    monkeypatch.setattr(feeds.Intel, "kev_ids", failing)
    assert cli.main(["update", "--kev"]) == 1
    captured = capsys.readouterr()
    assert "entries" not in captured.out and "download failed" in captured.err
    assert cli.main(["update", "badpair"]) == 1
    assert "for 0 products" in capsys.readouterr().out


def test_closed_stdout_is_not_a_traceback():
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        done = subprocess.run([sys.executable, "-m", "webscan", "tools"], stdout=write_end,
                              stderr=subprocess.PIPE, text=True, timeout=60)
    finally:
        os.close(write_end)
    assert done.returncode == 1
    assert done.stderr == ""


# ---- PDF -----------------------------------------------------------------
def _script(path, body):
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_failed_pdf_leaves_an_older_file_alone(monkeypatch, tmp_path):
    output = tmp_path / "r.pdf"
    output.write_text("old")
    monkeypatch.setenv("WEBSCAN_CHROME", _script(tmp_path / "chrome", "exit 1"))
    with pytest.raises(pdf.PdfUnavailable):
        pdf.html_to_pdf("<p>x", output)
    assert output.read_text() == "old"


def test_pdf_is_written(monkeypatch, tmp_path):
    fake = _script(tmp_path / "chrome",
                   'for a in "$@"; do case "$a" in --print-to-pdf=*) echo new > "${a#*=}";; esac; done')
    monkeypatch.setenv("WEBSCAN_CHROME", fake)
    assert pdf.html_to_pdf("<p>x", tmp_path / "sub" / "r.pdf").read_text() == "new\n"


@pytest.mark.parametrize("error", [PermissionError("no"), subprocess.TimeoutExpired("chrome", 1)])
def test_pdf_browser_errors_are_reported(error, monkeypatch, tmp_path):
    def run(*args, **kwargs):
        raise error
    monkeypatch.setattr(pdf, "find_chrome", lambda: "/chrome")
    monkeypatch.setattr(pdf.subprocess, "run", run)
    with pytest.raises(pdf.PdfUnavailable):
        pdf.html_to_pdf("<p>x", tmp_path / "r.pdf")


def test_find_chrome_knows_the_newer_playwright_layout(monkeypatch, tmp_path):
    chrome = tmp_path / "chromium-1243" / "chrome-linux64" / "chrome"
    chrome.parent.mkdir(parents=True)
    chrome.touch()
    monkeypatch.delenv("WEBSCAN_CHROME", raising=False)
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(tmp_path))
    monkeypatch.setattr(pdf, "CHROME_CANDIDATES", ())
    monkeypatch.setattr(pdf, "CHROME_PATHS", ())
    assert pdf.find_chrome() == str(chrome)


def test_failed_screenshot_does_not_return_an_older_one(monkeypatch, tmp_path):
    from webscan.core import render
    shot = tmp_path / "s.png"
    shot.write_text("old")
    monkeypatch.setenv("WEBSCAN_CHROME", _script(tmp_path / "chrome", "exit 1"))
    monkeypatch.setattr(render, "available", lambda: True)
    assert render.screenshot("http://127.0.0.1/", shot) is None


# ---- notifications -------------------------------------------------------
class FakeSmtp:
    sent: list = []

    def __init__(self, *args, **kwargs):
        self.tls = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def starttls(self, context):
        self.tls = True

    def login(self, user, password):
        pass

    def send_message(self, message):
        self.sent.append((message, self.tls))


@pytest.fixture()
def smtp(monkeypatch):
    monkeypatch.setattr(FakeSmtp, "sent", [])
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSmtp)
    monkeypatch.setenv("WEBSCAN_SMTP_HOST", "mail.invalid")
    monkeypatch.setenv("WEBSCAN_SMTP_TO", "a@example.com")
    return FakeSmtp.sent


def test_email_treats_empty_settings_as_unset(smtp, monkeypatch):
    monkeypatch.setenv("WEBSCAN_SMTP_USER", "me@example.com")
    for name in ("PORT", "FROM", "TLS"):
        monkeypatch.setenv(f"WEBSCAN_SMTP_{name}", "")
    notify.notify("line one\nline two", "body")
    (message, tls), = smtp
    assert tls
    assert message["From"] == "me@example.com"
    assert message["Subject"] == "line one line two"


def test_bad_smtp_port_never_raises(smtp, monkeypatch, caplog):
    monkeypatch.setenv("WEBSCAN_SMTP_PORT", "abc")
    notify.notify("s", "t")
    assert smtp == []
    assert "email alert failed" in caplog.text


def test_webhook_payload_suits_slack_and_discord(monkeypatch, caplog):
    import requests
    posted = []

    def post(url, json, timeout):
        posted.append(json)
        response = requests.Response()
        response.status_code = 400
        return response
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setenv("WEBSCAN_WEBHOOK_URL", "https://hooks.invalid/SECRET")
    notify.notify("s", "t" * 5000, {"k": 1})
    assert posted[0]["text"].startswith("*s*\n") and posted[0]["webscan"] == {"k": 1}
    assert posted[0]["content"].startswith("**s**\n") and len(posted[0]["content"]) == 2000
    assert "HTTP 400" in caplog.text and "SECRET" not in caplog.text


# ---- exports -------------------------------------------------------------
def test_csv_is_one_table():
    rows = list(csv.DictReader(io.StringIO(csvout.render_csv(_scan(_finding(title="A"), _finding(title="B"))))))
    assert [(r["target"], r["title"]) for r in rows] == [("https://example.com/", "A"), ("https://example.com/", "B")]


def test_sarif_rule_shared_by_several_findings():
    first = _finding("version_vulns", "Vulnerabilities found for nginx", Severity.LOW,
                     risk_description="nginx risk",
                     classification=Classification(cwe=["CWE-1035", "CWE-1035"], cvss_v3=3.1))
    second = _finding("version_vulns", "Vulnerabilities found for jquery", Severity.HIGH,
                      risk_description="jquery risk", classification=Classification(cwe=["CWE-1035"], cvss_v3=8.1))
    run, = json.loads(sarif.render(_scan(first, second)))["runs"]
    rule, = run["tool"]["driver"]["rules"]
    assert rule["id"] == "version_vulns"
    assert "nginx" not in json.dumps(rule) and "jquery" not in json.dumps(rule)
    assert rule["properties"] == {"tags": ["CWE-1035"], "security-severity": "8.1"}
    messages = [r["message"]["text"] for r in run["results"]]
    assert "jquery risk" in messages[0] and "nginx risk" in messages[1]


def test_sarif_keeps_help_that_fits_every_finding():
    run, = json.loads(sarif.render(_scan(_finding("robots", recommendation="Do X."))))["runs"]
    rule, = run["tool"]["driver"]["rules"]
    assert rule["help"]["text"] == "Do X."


def _compliance(*findings) -> str:
    return compliance.render({"json": json.dumps(_scan(*findings).as_dict()), "target": None, "tool_name": None})


def test_compliance_separates_unmapped_findings():
    page = _compliance(_finding(title="Mapped one", classification=Classification(cwe=["CWE-79"])),
                       _finding(title="Loose one", classification=Classification(cwe=["CWE-99999"])))
    mapped, unmapped = page.split("Not mapped")
    assert "1 of 2 findings" in mapped and "Mapped one" in mapped and "Loose one" not in mapped
    assert "Loose one" in unmapped
    assert "PCI-DSS v3.2.1" in page and "PCI-DSS v4" not in page


def test_compliance_without_findings():
    page = _compliance()
    assert "No findings to map." in page and "Not mapped" not in page


# ---- HTML reports --------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ('<a href="https://x.com/a">', '&lt;a href=&#34;<a href="https://x.com/a">https://x.com/a</a>&#34;&gt;'),
    ("see https://a.com, or https://b.com.",
     'see <a href="https://a.com">https://a.com</a>, or <a href="https://b.com">https://b.com</a>.'),
    ("https://a.com/?x=1&y=2", '<a href="https://a.com/?x=1&amp;y=2">https://a.com/?x=1&amp;y=2</a>'),
    ("<b>", "&lt;b&gt;"),
])
def test_linkify(text, expected):
    assert str(html_report._linkify(text)) == expected


def test_only_http_targets_and_references_become_links():
    finding = _finding(references=["javascript:alert(1)", "https://ok.example/"])
    pages = [generic.render(_tool(finding, target="example.com")),
             html_report.render(_scan(finding, target="javascript:alert(2)"))]
    for page in pages:
        assert "javascript:alert(1)" in page
        assert 'href="javascript:' not in page and 'href="example.com"' not in page
        assert 'href="https://ok.example/"' in page
        assert "1 finding, highest severity first" in page


def test_localtime_keeps_offset_minutes(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    try:
        assert html_report._localtime(datetime(2026, 1, 1, tzinfo=timezone.utc)).endswith("05:30:00 UTC+05:30")
    finally:
        monkeypatch.undo()
        time.tzset()


def test_sorted_findings_is_stable():
    findings = [_finding(title="1"), _finding(title="2", severity=Severity.HIGH), _finding(title="3")]
    for report in (_scan(*findings), _tool(*findings)):
        assert [f.title for f in report.sorted_findings] == ["2", "1", "3"]


# ---- web templates -------------------------------------------------------
def test_schedules_page_shows_a_readable_interval():
    from webscan.web.app import templates
    row = {"id": "a", "tool_name": "T", "target": "t", "interval_seconds": 5400}
    for filters, expected in (({"duration": format_duration}, "1h30m"), ({}, "5400s")):
        env = templates.env.overlay()
        env.filters = {name: f for name, f in env.filters.items() if name != "duration"} | filters
        assert f">{expected}</td>" in env.get_template("schedules.html").render(schedules=[row], cards=[])
