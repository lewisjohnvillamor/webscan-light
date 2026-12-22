"""Web UI hardening: cross-site requests, host names, body limits, file access, cleanup."""
from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import zipfile

import pytest

pytest.importorskip("httpx")

os.environ["WEBSCAN_ALLOW_PRIVATE"] = "1"
os.environ["WEBSCAN_NO_CONSENT"] = "1"

from starlette.testclient import TestClient

from webscan.core import database, history, scheduler
from webscan.core.models import Finding, Severity
from webscan.core.toolreport import ToolReport
from webscan.report import pdf
from webscan.web import app as web
from webscan.web import guards, uploads
from webscan.web.store import JobStore, QueueFull


@pytest.fixture(autouse=True)
def _db(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSCAN_DB", str(tmp_path / "w.db"))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))


@pytest.fixture
def client():
    return TestClient(web.app, follow_redirects=False)


def _zip(name="a.py", content="x = 1\n") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, content)
    return buf.getvalue()


def _report(title="=1+1", tool="ssl"):
    report = ToolReport(tool, "Tool", "example.com")
    report.findings = [Finding("t", title, Severity.LOW)]
    return report.finish()


# --- cross-site requests
@pytest.mark.parametrize("headers", [
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site", "Origin": "http://testserver"},
    {"Origin": "https://other.example"},
    {"Origin": "null"},
])
def test_cross_site_posts_are_refused(client, headers):
    resp = client.post("/schedules/monitor", data={"target": "example.com"}, headers=headers)
    assert resp.status_code == 403
    assert database.list_schedules() == []


@pytest.mark.parametrize("headers", [
    {}, {"Sec-Fetch-Site": "same-origin"}, {"Origin": "http://testserver"},
])
def test_own_forms_and_scripts_are_accepted(client, headers):
    resp = client.post("/schedules/monitor", data={"target": "example.com"}, headers=headers)
    assert resp.status_code == 303
    [sched] = database.list_schedules()
    assert json.loads(sched["options"]) == {"authorized": False}  # consent is not assumed


def test_logger_captures_accept_any_origin_and_host(client):
    token = web.logger.create().token
    resp = client.post(f"/logger/{token}/cb", content=b"hi",
                       headers={"Sec-Fetch-Site": "cross-site", "Host": "callback.example"})
    assert resp.status_code == 200


# --- host names
@pytest.mark.parametrize("host,ok", [
    ("127.0.0.1:8000", True), ("[::1]:8000", True), ("localhost", True), ("testserver", True),
    ("other.example:8000", False), ("", False),
])
def test_unknown_host_names_are_refused_without_a_token(client, host, ok):
    assert (client.get("/history", headers={"Host": host}).status_code == 200) is ok
    assert client.get("/health", headers={"Host": host}).status_code == 200


def test_any_host_name_works_with_a_token_unless_listed(client, monkeypatch):
    monkeypatch.setenv("WEBSCAN_TOKEN", "t0ken")
    auth = {"Authorization": "Bearer t0ken", "Host": "scan.example"}
    assert client.get("/history", headers=auth).status_code == 400
    monkeypatch.delenv("WEBSCAN_ALLOWED_HOSTS")
    assert client.get("/history", headers=auth).status_code == 200


# --- authentication
def test_non_ascii_credentials_are_a_plain_rejection(client, monkeypatch):
    monkeypatch.setenv("WEBSCAN_TOKEN", "t0ken")
    assert client.get("/history", headers={"Authorization": "Bearer é".encode()}).status_code == 401
    assert client.post("/login", data={"token": "é"}).status_code == 200


def test_public_paths_match_exactly(client, monkeypatch):
    monkeypatch.setenv("WEBSCAN_TOKEN", "t0ken")
    for path in ("/login-history", "/healthz", "/logger", "/logger/view/x", "/api/logger/x"):
        assert client.get(path).status_code == 401, path
    for path in ("/health", "/robots.txt", "/login"):
        assert client.get(path).status_code == 200, path


def test_serve_generates_a_token_off_loopback(monkeypatch, capsys):
    uvicorn = pytest.importorskip("uvicorn")
    from webscan import cli
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setenv("WEBSCAN_TOKEN", "")
    cli.main(["serve", "--host", "127.0.0.1"])
    assert os.environ["WEBSCAN_TOKEN"] == ""
    monkeypatch.setenv("WEBSCAN_NO_AUTH", "1")
    cli.main(["serve", "--host", "0.0.0.0"])
    assert os.environ["WEBSCAN_TOKEN"] == ""
    monkeypatch.delenv("WEBSCAN_NO_AUTH")
    cli.main(["serve", "--host", "0.0.0.0"])
    assert len(os.environ["WEBSCAN_TOKEN"]) >= 32
    assert os.environ["WEBSCAN_TOKEN"] in capsys.readouterr().err


# --- server files
def test_web_cannot_name_a_server_file(client, tmp_path):
    words = tmp_path / "words.txt"
    words.write_text("hello\n")
    resp = client.post("/tool/urlfuzzer", data={
        "target": "http://127.0.0.1:9/", "wordlist": str(words), "authorized": "1"})
    assert resp.status_code == 400 and "wordlist" in resp.text
    assert 'name="wordlist"' not in client.get("/tool/urlfuzzer").text


@pytest.mark.parametrize("tool", ["code", "secrets", "deps"])
def test_filesystem_tools_cannot_be_scheduled_or_started(client, tmp_path, tool):
    resp = client.post("/schedules", data={"tool_id": tool, "target": str(tmp_path)})
    assert resp.status_code == 400 and database.list_schedules() == []
    assert f'value="{tool}"' not in client.get("/schedules").text
    with pytest.raises(ValueError):
        JobStore().start_tool(tool, str(tmp_path), None)


@pytest.mark.parametrize("every,status", [("2w", 303), ("soon", 400), ("-5", 400)])
def test_schedule_interval_is_validated(client, every, status):
    data = {"tool_id": "ssl", "target": "example.com", "every": every}
    assert client.post("/schedules", data=data).status_code == status
    assert ("14d" in client.get("/schedules").text) is (status == 303)


def test_active_tool_needs_consent_to_be_scheduled(client):
    data = {"tool_id": "ports", "target": "example.com"}
    assert client.post("/schedules", data=data).status_code == 400
    assert client.post("/schedules", data={**data, "authorized": "1"}).status_code == 303


# --- limits and cleanup
def test_logger_keeps_a_bounded_prefix(client):
    token = web.logger.create().token
    client.post(f"/logger/{token}", content=b"a" * 300_000)
    [captured] = web.logger.get(token).requests
    assert captured.body == "a" * web.MAX_BODY_BYTES + "\n[truncated]"


def test_oversized_bodies_are_refused(client, monkeypatch):
    monkeypatch.setattr(guards, "MAX_FORM_BYTES", 1000)
    assert client.post("/consent", content=b"n=" + b"a" * 2000).status_code == 413

    def chunks():  # no Content-Length to go by
        for _ in range(20):
            yield b"a" * 100
    resp = client.post("/consent", content=chunks(),
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert resp.status_code == 413


@pytest.mark.parametrize("content", [b"not a zip", _zip()[:60], _zip("../../evil.py")])
def test_bad_uploads_leave_nothing_behind(client, tmp_path, content):
    resp = client.post("/upload/code", files={"archive": ("p.zip", content)})
    assert resp.status_code == 400
    assert str(tmp_path) not in resp.text
    assert not list(tmp_path.glob("webscan-upload-*"))


def test_uploads_waiting_for_a_worker_are_capped(client, monkeypatch, tmp_path):
    store = JobStore(max_workers=1, max_uploads=2)
    monkeypatch.setattr(web, "jobs", store)
    release = threading.Event()
    store._pool.submit(release.wait, 20)
    try:
        codes = [client.post("/upload/code", files={"archive": ("p.zip", _zip())},
                             data={"max_items": "x"}).status_code for _ in range(3)]
        assert codes == [303, 303, 503]
        assert len(list(tmp_path.glob("webscan-upload-*"))) == 2
    finally:
        release.set()
        store._pool.shutdown()
    assert not list(tmp_path.glob("webscan-upload-*"))


def test_job_queue_is_bounded():
    store = JobStore(max_workers=1, max_pending=0)
    with pytest.raises(QueueFull):
        store.start_tool("ssl", "example.com", None)


def test_pdf_files_are_deleted_after_sending(client, monkeypatch, tmp_path):
    def fake_pdf(markup, path):
        path.write_bytes(b"%PDF-1.4")
        return path
    monkeypatch.setattr(pdf, "html_to_pdf", fake_pdf)
    scan_id = history.record(_report())
    assert client.get(f"/report/{scan_id}.pdf").content == b"%PDF-1.4"
    assert not list(tmp_path.glob("webscan-pdf-*"))


# --- results
def test_stored_report_formats(client):
    scan_id = history.record(_report())
    rows = client.get(f"/report/{scan_id}.csv").text.splitlines()
    assert any("'=1+1" in row for row in rows)  # not evaluated as a formula
    page = client.get(f"/report/{scan_id}")
    assert page.headers["X-Frame-Options"] == "SAMEORIGIN"  # previewed on the result page
    assert client.get("/").headers["X-Frame-Options"] == "DENY"


def test_cached_scan_is_only_reused_for_the_same_settings(client, monkeypatch):
    monkeypatch.setenv("WEBSCAN_SCAN_TTL", "600")
    ran = []

    class Job:
        id = "j"

    def start_tool(tool_id, target, options, key):
        ran.append(options.ports)
        history.record(_report(tool=tool_id), options_key=key)
        return Job()
    monkeypatch.setattr(web.jobs, "start_tool", start_tool)
    for ports in ("80", "80", "443"):
        client.post("/tool/ports", data={"target": "example.com", "ports": ports, "authorized": "1"})
    assert ran == ["80", "443"]


def test_run_now_runs_only_the_chosen_schedule(client, monkeypatch):
    done, ran = threading.Event(), []

    def run_one(tool, target, options):
        ran.append(target)
        done.set()
        return _report()
    monkeypatch.setattr(scheduler, "_run_one", run_one)
    first = scheduler.add_schedule("ssl", "a.example", 60)
    scheduler.add_schedule("ssl", "b.example", 60)
    client.post(f"/schedules/{first['id']}/run")
    assert done.wait(5)
    web._manual_runs.submit(lambda: None).result(5)
    assert ran == ["a.example"]


def test_upload_limit_constant_covers_the_largest_zip():
    assert guards.MAX_UPLOAD_REQUEST_BYTES > uploads.MAX_ZIP_BYTES
