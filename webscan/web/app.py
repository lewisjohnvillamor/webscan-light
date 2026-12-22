"""Starlette web app: tool launcher, runners, reports and request logger.

Deliberately built on Starlette alone (no FastAPI/pydantic) to keep the
self-hosted footprint small.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import math
import os
import shutil
import tempfile
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Route
from starlette.templating import Jinja2Templates

from webscan import __version__
from webscan.core import database, history, notify, render, scope
from webscan.core import scheduler as scheduler_mod
from webscan.core.engine import ScanOptions
from webscan.core.http import normalize_target
from webscan.core.registry import load_checks
from webscan.report import csvout, generic, jsonout, pdf, sarif
from webscan.report import html as html_report
from webscan.tools.base import ToolOptions, all_tools, get_tool, load_tools

from . import auth, uploads
from .consent import ConsentMiddleware
from .guards import BodyLimitMiddleware, RequestGuardMiddleware
from .logger_store import MAX_BODY_BYTES, LoggedRequest, LoggerStore
from .security import SecurityHeadersMiddleware
from .store import JobStore, QueueFull

log = logging.getLogger("webscan")

# Every outbound connection this server makes is scope-checked (SSRF guard).
scope.activate_connect_guard()

# Ceiling for "max items / pages / hosts" from a web form (matches the form's own max).
MAX_ITEMS = 5000

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

jobs = JobStore()
logger = LoggerStore()

load_checks()
load_tools()

REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'self'"

WEBSITE_CARD = {
    "id": "website", "name": "Website Scanner", "category": "Vulnerability",
    "code": "WEB", "active": False, "local_fs": False,
    "description": "Full 40-test light scan: headers, tech, CVEs, cookies, exposure and more.",
    "target_hint": "URL or hostname",
}


def _tool_cards() -> list[dict]:
    cards = [WEBSITE_CARD]
    for spec in all_tools():
        cards.append({
            "id": spec.id, "name": spec.name, "category": spec.category,
            "code": generic.TOOL_GLYPHS.get(spec.id, "WS"), "active": spec.active,
            "local_fs": spec.local_fs,
            "description": spec.description, "target_hint": spec.target_hint,
        })
    order = {"Recon": 0, "Vulnerability": 1, "Exploit": 2}
    cards.sort(key=lambda c: (order.get(c["category"], 9), c["name"]))
    return cards


def _truthy(value: str | None) -> bool:
    return str(value).lower() in ("true", "1", "on", "yes")


def _safe_next(value: str | None) -> str:
    """Only allow same-site absolute paths (blocks //evil.com and scheme://)."""
    value = (value or "/").strip()
    # Normalise backslashes (browsers treat \ as /) before validating.
    normalised = value.replace("\\", "/")
    if not normalised.startswith("/") or normalised.startswith("//") or "://" in normalised:
        return "/"
    return value


async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "version": __version__, "cards": _tool_cards(), "recent": jobs.recent(),
        "categories": ["Recon", "Vulnerability", "Exploit"],
    })


async def tool_form(request: Request):
    tool_id = request.path_params["tool_id"]
    if tool_id == "website":
        card = WEBSITE_CARD
    else:
        if not get_tool(tool_id):
            raise HTTPException(status_code=404, detail="unknown tool")
        card = next(c for c in _tool_cards() if c["id"] == tool_id)
    return _tool_page(request, card)


def _number(form, name: str, default: float, low: float, high: float) -> float:
    """A form number clamped to a sane range; anything unparsable is the default."""
    try:
        value = float(form.get(name) or default)
    except (TypeError, ValueError):
        return default
    return min(max(value, low), high) if math.isfinite(value) else default


def _text(form, name: str) -> str:
    value = form.get(name)
    return value.strip() if isinstance(value, str) else ""


async def _out_of_scope(target: str) -> str:
    """Why a target may not be scanned from the web UI ("" if it may). Resolves DNS."""
    allowed, reason = await run_in_threadpool(scope.check, target)
    return "" if allowed else reason


async def start(request: Request):
    tool_id = request.path_params["tool_id"]
    spec = get_tool(tool_id)
    if tool_id != "website" and not spec:
        raise HTTPException(status_code=404, detail="unknown tool")
    form = await request.form()
    target = _text(form, "target")
    if not target:
        return _tool_error(request, tool_id, "A target is required.")
    if spec and spec.local_fs:
        return _tool_error(request, tool_id,
                           "This tool reads the server's local filesystem and is disabled in the "
                           "web UI for safety. Run it from the CLI instead, e.g. "
                           f"`webscan run {tool_id} /path/to/project`.")
    if _text(form, "wordlist"):
        return _tool_error(request, tool_id,
                           "Custom wordlists are files on the server and can only be used from the "
                           f"CLI: `webscan run {tool_id} <target> --wordlist /path/to/list.txt`.")

    reason = await _out_of_scope(target)
    if reason:
        return _tool_error(
            request, tool_id,
            f"Blocked: {reason}. This target is out of scope for the web UI. "
            "Set WEBSCAN_ALLOW_PRIVATE=1 to permit private/internal targets.")

    common = {
        "offline": _truthy(form.get("offline")), "verify_tls": not _truthy(form.get("insecure")),
        "delay": _number(form, "delay", 0.0, 0.0, 10.0), "render": _truthy(form.get("render")),
        "cookie": _text(form, "cookie"), "authorized": _truthy(form.get("authorized")),
    }
    try:
        if tool_id == "website":
            try:
                normalize_target(target)
            except ValueError as exc:
                return _tool_error(request, tool_id, str(exc))
            job = jobs.start_website(ScanOptions(
                target=target, timeout=_number(form, "timeout", 15.0, 1.0, 60.0),
                max_pages=int(_number(form, "max_items", 0, 0, MAX_ITEMS)) or 15, **common))
        else:
            options = ToolOptions(
                timeout=_number(form, "timeout", 10.0, 1.0, 60.0), ports=_text(form, "ports"),
                max_items=int(_number(form, "max_items", 0, 0, MAX_ITEMS)), active=True,
                extra={"time_based": "1"} if _truthy(form.get("time_based")) else {}, **common)
            options_key = _options_key(options)
            cached = _reuse(tool_id, target, options_key, form)
            if cached:
                return cached
            job = jobs.start_tool(tool_id, target, options, options_key)
    except QueueFull as exc:
        return _tool_error(request, tool_id, str(exc), status_code=503)
    return RedirectResponse(url=f"/job/{job.id}", status_code=303)


UPLOAD_TOOLS = {"code", "secrets", "deps"}


async def upload_scan(request: Request):
    """Safe UI flow for local-filesystem tools: upload a project .zip, scan the
    extracted copy in an isolated temp dir, then delete it. Never reads the
    server's own filesystem."""
    tool_id = request.path_params["tool_id"]
    spec = get_tool(tool_id)
    if not spec or not spec.local_fs or tool_id not in UPLOAD_TOOLS:
        raise HTTPException(status_code=404, detail="unknown tool")
    try:
        jobs.check_capacity(upload=True)
    except QueueFull as exc:
        return _tool_error(request, tool_id, str(exc), status_code=503)

    form = await request.form()
    upload = form.get("archive")
    if upload is None or not getattr(upload, "filename", ""):
        return _tool_error(request, tool_id, "Choose a .zip of your project to scan.")
    if not upload.filename.lower().endswith(".zip"):
        return _tool_error(request, tool_id, "Please upload a .zip archive.")
    options = ToolOptions(max_items=int(_number(form, "max_items", 0, 0, uploads.MAX_FILES)))

    tmp_root = tempfile.mkdtemp(prefix="webscan-upload-")
    try:
        scan_dir = await run_in_threadpool(_unpack, upload.file, tmp_root)
        job = jobs.start_upload(tool_id, scan_dir, upload.filename, options, cleanup_dir=tmp_root)
    except BaseException as exc:
        shutil.rmtree(tmp_root, ignore_errors=True)
        if isinstance(exc, QueueFull):
            return _tool_error(request, tool_id, str(exc), status_code=503)
        if isinstance(exc, uploads.UploadError):
            return _tool_error(request, tool_id, str(exc))
        raise
    return RedirectResponse(url=f"/job/{job.id}", status_code=303)


def _unpack(source, tmp_root: str) -> str:
    """Copy an uploaded zip to disk and extract it; returns the extracted directory."""
    zip_path = os.path.join(tmp_root, "upload.zip")
    scan_dir = os.path.join(tmp_root, "src")
    size = 0
    with open(zip_path, "wb") as fh:
        while chunk := source.read(1024 * 1024):
            size += len(chunk)
            if size > uploads.MAX_ZIP_BYTES:
                raise uploads.UploadError("Upload exceeds the size limit.")
            fh.write(chunk)
    try:
        uploads.extract_zip(zip_path, scan_dir)
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError, ValueError) as exc:
        # Corrupt, encrypted or oddly named entries. The message may hold a temp path.
        log.warning("upload could not be extracted: %s", exc)
        raise uploads.UploadError("Could not read the archive (corrupt or encrypted?).") from exc
    os.remove(zip_path)
    return scan_dir


async def job_page(request: Request):
    job = _job_or_404(request.path_params["job_id"])
    if job.state in ("queued", "running"):
        return templates.TemplateResponse(request, "progress.html", {"version": __version__, "job": job})
    if job.state in ("failed", "blocked"):
        return templates.TemplateResponse(request, "error.html", {"version": __version__, "job": job})
    return templates.TemplateResponse(request, "result.html", {
        "version": __version__, "job": job, "pdf_available": pdf.available(),
        "is_website": job.kind == "website"})


class _StoredJob:
    """A job-like view over a persisted scan, for the result page after reuse/restart."""
    def __init__(self, row: dict):
        self.id = row["id"]
        self.tool_id = row["tool_id"]
        self.tool_name = row["tool_name"]
        self.target = row["target"]
        self.kind = row["kind"]
        self.state = "finished"
        counts = json.loads(row.get("rating_counts") or "{}")
        self.summary = {"overall_risk": row["overall_risk"], "rating_counts": counts,
                        "findings": row["findings_count"], "duration_seconds": row["duration"]}


async def stored_result(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    return templates.TemplateResponse(request, "result.html", {
        "version": __version__, "job": _StoredJob(row), "pdf_available": pdf.available(),
        "is_website": row["kind"] == "website",
        "cached": request.query_params.get("cached") == "1"})


async def job_status(request: Request):
    return JSONResponse(_job_or_404(request.path_params["job_id"]).as_dict())


def _render_html(job) -> str:
    return html_report.render(job.result) if job.kind == "website" else generic.render(job.result)


async def report_html(request: Request):
    job = _finished_or_404(request.path_params["job_id"])
    return HTMLResponse(_render_html(job), headers={"Content-Security-Policy": REPORT_CSP})


async def report_json(request: Request):
    job = _finished_or_404(request.path_params["job_id"])
    body = jsonout.render(job.result) if job.kind == "website" else generic.render_json(job.result)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{job.id}.json"'})


async def report_csv(request: Request):
    job = _finished_or_404(request.path_params["job_id"])
    body = csvout.render_csv(job.result)
    return Response(body, media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{job.id}.csv"'})


async def report_sarif(request: Request):
    job = _finished_or_404(request.path_params["job_id"])
    if job.kind != "website":
        raise HTTPException(status_code=404, detail="SARIF is available for website scans only")
    return Response(sarif.render(job.result), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{job.id}.sarif.json"'})


async def report_pdf(request: Request):
    job = _finished_or_404(request.path_params["job_id"])
    return await _pdf_response(_render_html(job), job.id)


async def _pdf_response(markup: str, name: str) -> FileResponse:
    """Render in a worker thread and delete the file once it has been sent."""
    directory = tempfile.mkdtemp(prefix="webscan-pdf-")
    try:
        output = await run_in_threadpool(
            pdf.html_to_pdf, markup, Path(directory) / f"webscan-{name}.pdf")
    except BaseException as exc:
        shutil.rmtree(directory, ignore_errors=True)
        if isinstance(exc, pdf.PdfUnavailable):
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        raise
    return FileResponse(output, media_type="application/pdf", filename=output.name,
                        background=BackgroundTask(shutil.rmtree, directory, ignore_errors=True))


async def health(request: Request):
    return JSONResponse({"status": "ok", "version": __version__,
                         "tools": len(all_tools()) + 1, "jobs": len(jobs.recent(1000))})


async def robots(request: Request):
    # A self-hosted scanner should never be search-indexed if accidentally exposed.
    return PlainTextResponse("User-agent: *\nDisallow: /\n")


# ---- HTTP request logger -------------------------------------------------
async def logger_page(request: Request):
    return templates.TemplateResponse(request, "logger.html",
                                      {"version": __version__, "tokens": logger.all()})


async def logger_create(request: Request):
    form = await request.form()
    entry = logger.create(_text(form, "label")[:200])
    return RedirectResponse(url=f"/logger/view/{entry.token}", status_code=303)


async def logger_view(request: Request):
    entry = logger.get(request.path_params["token"])
    if not entry:
        raise HTTPException(status_code=404, detail="unknown token")
    return templates.TemplateResponse(request, "logger_view.html", {"version": __version__, "entry": entry})


async def logger_api(request: Request):
    entry = logger.get(request.path_params["token"])
    if not entry:
        raise HTTPException(status_code=404, detail="unknown token")
    return JSONResponse({"token": entry.token, "label": entry.label,
                         "requests": [r.as_dict() for r in entry.requests]})


async def logger_capture(request: Request):
    token = request.path_params["token"]
    subpath = request.path_params.get("subpath", "")
    if not logger.get(token):
        raise HTTPException(status_code=404, detail="unknown logger token")
    body = b""
    async for chunk in request.stream():
        body += chunk[:MAX_BODY_BYTES + 1 - len(body)]
        if len(body) > MAX_BODY_BYTES:
            break  # anyone holding the URL can post here, so keep a bounded prefix
    text = body[:MAX_BODY_BYTES].decode("utf-8", "replace")
    if len(body) > MAX_BODY_BYTES:
        text += "\n[truncated]"
    logger.record(token, LoggedRequest(
        method=request.method, path="/" + subpath, query=request.url.query,
        headers=dict(request.headers), body=text,
        remote=request.client.host if request.client else "-"))
    return PlainTextResponse("ok")


def _job_or_404(job_id: str):
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="unknown job id")
    return job


def _finished_or_404(job_id: str):
    job = _job_or_404(job_id)
    if job.state != "finished" or not job.result:
        raise HTTPException(status_code=409, detail=f"job is {job.state}")
    return job


def _scan_ttl() -> int:
    try:
        return int(os.environ.get("WEBSCAN_SCAN_TTL", "600"))
    except ValueError:
        return 600


def _options_key(options: ToolOptions) -> str:
    """Fingerprint of a scan's settings (hashed: they can include a session cookie)."""
    return hashlib.sha256(json.dumps(asdict(options), sort_keys=True).encode()).hexdigest()


def _reuse(tool_id: str, target: str, options_key: str, form):
    """Serve a recent identical scan instead of re-running, unless forced."""
    ttl = _scan_ttl()
    if ttl <= 0 or _truthy(form.get("force")):
        return None
    row = database.recent_scan(tool_id, target, ttl, options_key)
    if row:
        return RedirectResponse(url=f"/stored/{row['id']}?cached=1", status_code=303)
    return None


def _tool_page(request: Request, card: dict, error: str = "", status_code: int = 200):
    return templates.TemplateResponse(
        request, "tool.html",
        {"version": __version__, "card": card, "error": error, "render_available": render.available()},
        status_code=status_code)


def _tool_error(request: Request, tool_id: str, message: str, status_code: int = 400):
    if tool_id == "website":
        card = WEBSITE_CARD
    else:
        card = next((c for c in _tool_cards() if c["id"] == tool_id), WEBSITE_CARD)
    return _tool_page(request, card, message, status_code)


def _parse_duration(text: str) -> int:
    text = (text or "").strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text and text[-1] in units and text[:-1].replace(".", "", 1).isdigit():
        return max(60, int(float(text[:-1]) * units[text[-1]]))
    if text.isdigit():
        return max(60, int(text))
    return 86400  # default daily


async def schedules_page(request: Request):
    rows = scheduler_mod.database.list_schedules()
    return templates.TemplateResponse(request, "schedules.html", {
        "version": __version__, "schedules": rows, "cards": [c for c in _tool_cards() if not c["local_fs"]],
        "channels": notify.channels_configured()})


async def schedule_add(request: Request):
    form = await request.form()
    tool_id, target = _text(form, "tool_id"), _text(form, "target")
    spec = get_tool(tool_id)
    if not target or not (tool_id == "website" or spec):
        raise HTTPException(status_code=400, detail="tool and target are required")
    if spec and spec.local_fs:
        raise HTTPException(status_code=400, detail=f"{tool_id} reads the server's own files; "
                            "schedule it from the CLI")
    authorized = _truthy(form.get("authorized"))
    if spec and spec.active and not authorized:
        raise HTTPException(status_code=400, detail=f"{tool_id} is an active tool; confirm you are "
                            "authorised to test the target")
    reason = await _out_of_scope(target)
    if reason:
        raise HTTPException(status_code=400, detail=f"blocked: {reason}")
    scheduler_mod.add_schedule(tool_id, target, _parse_duration(_text(form, "every") or "1d"),
                               {"authorized": authorized})
    return RedirectResponse(url="/schedules", status_code=303)


async def schedule_monitor(request: Request):
    form = await request.form()
    target = _text(form, "target")
    if not target:
        raise HTTPException(status_code=400, detail="a domain is required")
    reason = await _out_of_scope(target)
    if reason:
        raise HTTPException(status_code=400, detail=f"blocked: {reason}")
    scheduler_mod.add_schedule("asm", target, 86400, {"authorized": _truthy(form.get("authorized"))})
    return RedirectResponse(url="/schedules", status_code=303)


async def schedule_delete(request: Request):
    scheduler_mod.database.delete_schedule(request.path_params["schedule_id"])
    return RedirectResponse(url="/schedules", status_code=303)


async def schedule_run(request: Request):
    sched = scheduler_mod.database.get_schedule(request.path_params["schedule_id"])
    if sched:
        # A scan takes minutes: run it off the event loop and let the page show the result.
        _manual_runs.submit(scheduler_mod.run_schedule, sched)
    return RedirectResponse(url="/schedules", status_code=303)


async def history_page(request: Request):
    q = request.query_params.get("q", "").strip()
    scans = history.list_scans(limit=200, target=q or None)
    return templates.TemplateResponse(request, "history.html",
                                      {"version": __version__, "scans": scans, "q": q,
                                       "pdf_available": pdf.available()})


def _stored_or_404(scan_id: str) -> dict:
    row = history.get_scan(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="unknown report id")
    return row


async def stored_html(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    return HTMLResponse(row["html"] or "", headers={"Content-Security-Policy": REPORT_CSP})


async def stored_json(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    name = row["id"]
    return Response(row["json"] or "{}", media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{name}.json"'})


async def stored_csv(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    return Response(csvout.render_csv_data(json.loads(row["json"] or "{}")), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{row["id"]}.csv"'})


async def stored_sarif(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    if not row["sarif"]:
        raise HTTPException(status_code=404, detail="SARIF is available for website scans only")
    name = row["id"]
    return Response(row["sarif"], media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="webscan-{name}.sarif.json"'})


async def stored_pdf(request: Request):
    row = _stored_or_404(request.path_params["scan_id"])
    return await _pdf_response(row["html"] or "", row["id"])


async def stored_badge(request: Request):
    from webscan.report import badge, scoring
    row = _stored_or_404(request.path_params["scan_id"])
    letter, _ = scoring.grade_from_counts(json.loads(row["rating_counts"] or "{}"))
    return Response(badge.grade_badge(letter), media_type="image/svg+xml",
                    headers={"Cache-Control": "no-cache"})


async def stored_compliance(request: Request):
    from webscan.report import compliance
    row = _stored_or_404(request.path_params["scan_id"])
    return HTMLResponse(compliance.render(row), headers={"Content-Security-Policy": REPORT_CSP})


CONSENT_COOKIE = "webscan_consent"


async def consent(request: Request):
    if request.method == "POST":
        nxt = _safe_next(_text(await request.form(), "next"))
        response = RedirectResponse(url=nxt, status_code=303)
        response.set_cookie(CONSENT_COOKIE, "1", max_age=60 * 60 * 24 * 365,
                            httponly=True, samesite="lax", path="/")
        return response
    return templates.TemplateResponse(request, "consent.html",
                                      {"version": __version__,
                                       "next": request.query_params.get("next", "/")})


async def login(request: Request):
    token = auth.configured_token()
    if not token:
        return RedirectResponse(url="/", status_code=303)
    error = ""
    if request.method == "POST":
        form = await request.form()
        if auth.matches(_text(form, "token"), token):
            response = RedirectResponse(url="/", status_code=303)
            auth.set_auth_cookie(response, token, secure=request.url.scheme == "https")
            return response
        error = "Incorrect token."
    return templates.TemplateResponse(request, "login.html",
                                      {"version": __version__, "error": error})


_CAPTURE_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]

routes = [
    Route("/", index),
    Route("/health", health),
    Route("/robots.txt", robots),
    Route("/login", login, methods=["GET", "POST"]),
    Route("/consent", consent, methods=["GET", "POST"]),
    Route("/history", history_page),
    Route("/schedules", schedules_page),
    Route("/schedules", schedule_add, methods=["POST"]),
    Route("/schedules/monitor", schedule_monitor, methods=["POST"]),
    Route("/schedules/{schedule_id}/delete", schedule_delete, methods=["POST"]),
    Route("/schedules/{schedule_id}/run", schedule_run, methods=["POST"]),
    Route("/report/{scan_id}.json", stored_json),
    Route("/report/{scan_id}.csv", stored_csv),
    Route("/report/{scan_id}.sarif", stored_sarif),
    Route("/report/{scan_id}.pdf", stored_pdf),
    Route("/report/{scan_id}/badge.svg", stored_badge),
    Route("/report/{scan_id}/compliance", stored_compliance),
    Route("/report/{scan_id}", stored_html),
    Route("/tool/{tool_id}", tool_form),
    Route("/tool/{tool_id}", start, methods=["POST"]),
    Route("/upload/{tool_id}", upload_scan, methods=["POST"]),
    Route("/job/{job_id}", job_page),
    Route("/stored/{scan_id}", stored_result),
    Route("/api/job/{job_id}", job_status),
    Route("/job/{job_id}/report.html", report_html),
    Route("/job/{job_id}/report.json", report_json),
    Route("/job/{job_id}/report.csv", report_csv),
    Route("/job/{job_id}/report.sarif", report_sarif),
    Route("/job/{job_id}/report.pdf", report_pdf),
    Route("/logger", logger_page),
    Route("/logger", logger_create, methods=["POST"]),
    Route("/logger/view/{token}", logger_view),
    Route("/api/logger/{token}", logger_api),
    Route("/logger/{token}", logger_capture, methods=_CAPTURE_METHODS),
    Route("/logger/{token}/{subpath:path}", logger_capture, methods=_CAPTURE_METHODS),
]

_scheduler = scheduler_mod.Scheduler()
_manual_runs = ThreadPoolExecutor(max_workers=1, thread_name_prefix="webscan-run-now")


@contextlib.asynccontextmanager
async def _lifespan(app):
    if os.environ.get("WEBSCAN_NO_SCHEDULER", "").lower() not in ("1", "true", "yes", "on"):
        _scheduler.start()
    try:
        yield
    finally:
        _scheduler.stop()


app = Starlette(routes=routes,
                middleware=[Middleware(SecurityHeadersMiddleware),
                            Middleware(auth.AuthMiddleware),
                            Middleware(RequestGuardMiddleware),
                            Middleware(ConsentMiddleware),
                            Middleware(BodyLimitMiddleware)],
                lifespan=_lifespan)
