"""Regression tests for the HTTP client, database and scheduler."""
from __future__ import annotations

import http.server
import sqlite3
import threading
import time
from datetime import timedelta

import pytest
import requests

from webscan.core import database, history, scheduler
from webscan.core.engine import ScanOptions, run_scan
from webscan.core.http import HttpClient
from webscan.core.models import Finding, Severity
from webscan.core.spider import crawl
from webscan.core.toolreport import ToolReport


@pytest.fixture(autouse=True)
def _db(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSCAN_DB", str(tmp_path / "w.db"))
    monkeypatch.setenv("WEBSCAN_ALLOW_PRIVATE", "1")


class Handler(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *args):
        pass

    def handle_any(self):
        self.seen.append((self.command, self.path, self.headers.get("Cookie"),
                          self.headers.get("Authorization")))
        if self.path == "/cut":  # promises more than it sends
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"partial")
            self.close_connection = True
        elif self.path == "/many":
            body = "".join(f'<a href="/login?n={i}">x</a>' for i in range(500)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/login"):
            self.send_response(302)
            self.send_header("Set-Cookie", "sid=1; Path=/")
            self.send_header("Location", "/home")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/drip":
            self.send_response(200)
            self.end_headers()
            for _ in range(60):
                try:
                    self.wfile.write(b".")
                    self.wfile.flush()
                except OSError:
                    return
                time.sleep(0.1)
        elif self.path == "/bad-gzip":
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", "7")
            self.end_headers()
            self.wfile.write(b"notgzip")
        else:
            body = b"<html>" + b"x" * 200_000 + b"</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    do_GET = do_PUT = do_DELETE = do_CONNECT = do_TRACE = do_OPTIONS = handle_any


@pytest.fixture
def site():
    Handler.seen = []
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


# --- HTTP client
@pytest.mark.parametrize("path", ["/cut", "/bad-gzip"])
def test_broken_bodies_are_an_error_not_a_crash(site, path):
    resp = HttpClient(timeout=3).get(site + path)
    assert not resp.ok or resp.text == "partial"


def test_cookies_set_by_a_redirect_are_seen(site):
    assert HttpClient().get(site + "/login").cookies == ["sid=1; Path=/"]


def test_slow_drip_is_cut_off(site):
    client = HttpClient(timeout=1)
    client.max_seconds = 0.5
    started = time.monotonic()
    client.get(site + "/drip")
    assert time.monotonic() - started < 3


def test_body_is_capped_and_complete_below_the_cap(site):
    assert len(HttpClient().get(site).content) == 200_013
    assert len(HttpClient(max_bytes=70_000).get(site).content) == 70_000


def _cookie_for(client, url):
    return client.session.prepare_request(requests.Request("GET", url)).headers.get("Cookie")


def test_scan_cookie_stays_on_its_own_site():
    client = HttpClient(cookie="sid=1", cookie_url="https://app.example/x")
    assert _cookie_for(client, "https://app.example/y") == "sid=1"
    assert _cookie_for(client, "http://app.example/y") is None
    assert _cookie_for(client, "https://other.example/") is None


@pytest.mark.parametrize("url", ["http://localhost:8000/", "http://127.0.0.1:8000/"])
def test_scan_cookie_works_for_local_targets(url):
    assert _cookie_for(HttpClient(cookie="sid=1", cookie_url=url), url) == "sid=1"


def test_credential_headers_are_bound_and_redacted(site):
    client = HttpClient(extra_headers={"Authorization": "Bearer s3cret"})
    client.bind_credentials(site)
    resp = client.get(site + "/")
    assert Handler.seen[-1][3] == "Bearer s3cret"
    assert "s3cret" not in resp.raw_exchange()
    client.bind_credentials("https://elsewhere.example/")
    client.get(site + "/")
    assert Handler.seen[-1][3] is None


@pytest.mark.parametrize("authorized", [False, True])
def test_write_methods_need_consent(site, authorized):
    run_scan(ScanOptions(target=site, max_pages=1, offline=True, only=["debug_methods"],
                         authorized=authorized))
    sent = {method for method, *_ in Handler.seen}
    assert "TRACE" in sent
    assert ({"PUT", "DELETE", "CONNECT"} <= sent) is authorized
    assert bool({"PUT", "DELETE", "CONNECT"} & sent) is authorized


def test_crawl_requests_are_bounded_and_redirectors_remembered(site):
    result = crawl(HttpClient(), site + "/many", max_pages=5, max_depth=2)
    assert len(result.pages) == 2  # /many and the page every link redirects to
    assert len(result.requested) == 25
    assert "/login?n" in result.injection_points


# --- database
def test_connections_are_closed():
    with database.connect() as conn:
        pass
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")


def test_old_databases_are_upgraded(tmp_path):
    with sqlite3.connect(tmp_path / "w.db") as conn:
        conn.executescript(database._SCHEMA.replace(", options_key TEXT", ""))
    scan_id = history.record(_report(["A"]), options_key="k")
    assert database.recent_scan("ssl", "example.com", 600, "k")["id"] == scan_id
    assert database.recent_scan("ssl", "example.com", 600, "other") is None


def test_history_filter_is_literal():
    history.record(_report(["A"]))
    assert history.list_scans(target="example")
    assert history.list_scans(target="%") == [] == history.list_scans(target="example_com")


# --- scheduler
def _report(titles, status="Finished"):
    report = ToolReport("ssl", "SSL/TLS Scanner", "example.com")
    report.findings = [Finding(t, t, Severity.MEDIUM) for t in titles]
    return report.finish(status)


def test_failed_run_does_not_become_the_baseline(monkeypatch):
    alerts = []
    monkeypatch.setattr(scheduler.notify, "notify", lambda *a, **k: alerts.append(a))
    results = [_report(["A"]), _report([], "Failed"), _report(["A"])]
    monkeypatch.setattr(scheduler, "_run_one", lambda *a: results.pop(0))
    sched = scheduler.add_schedule("ssl", "example.com", 60)
    ran = [scheduler.run_schedule(database.get_schedule(sched["id"])) for _ in range(3)]
    assert ran == [True, False, True]
    assert alerts == []


@pytest.mark.parametrize("broken", ["scan", "alert"])
def test_a_failing_schedule_waits_for_its_next_slot(monkeypatch, broken):
    runs = []

    def run_one(tool, target, options):
        runs.append(target)
        if broken == "scan":
            raise RuntimeError("boom")
        return _report([str(len(runs))])
    monkeypatch.setattr(scheduler, "_run_one", run_one)
    monkeypatch.setattr(scheduler.notify, "notify", lambda *a, **k: 1 / 0)
    scheduler.add_schedule("ssl", "example.com", 3600)
    later = scheduler._now() + timedelta(hours=2)
    for now in (None, None, later, later):
        scheduler.run_due(now)
    assert len(runs) == 2


def test_two_runners_do_not_run_the_same_schedule(monkeypatch):
    monkeypatch.setattr(scheduler, "_run_one", lambda *a: _report(["A"]))
    sched = scheduler.add_schedule("ssl", "example.com", 60)
    assert scheduler.run_schedule(sched)
    assert not scheduler.run_schedule(sched)  # same stale row: already claimed


def test_scheduler_can_be_restarted(monkeypatch):
    calls = threading.Semaphore(0)
    monkeypatch.setattr(scheduler, "run_due", lambda: calls.release())
    s = scheduler.Scheduler(poll_seconds=60)
    for _ in range(2):
        s.start()
        assert calls.acquire(timeout=5)
        s.stop()
