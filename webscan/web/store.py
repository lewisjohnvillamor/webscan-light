"""In-memory registry of jobs started from the web UI (website scan or any tool)."""
from __future__ import annotations

import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from webscan.core import history
from webscan.core.engine import ScanOptions, run_scan
from webscan.core.toolreport import ToolReport
from webscan.tools.base import ToolOptions, get_tool

log = logging.getLogger("webscan")


class QueueFull(Exception):
    """Too much work is already waiting; the caller should retry later."""


@dataclass
class Job:
    id: str
    kind: str                      # "website" | "tool"
    tool_id: str
    tool_name: str
    target: str
    state: str = "queued"          # queued | running | finished | failed | blocked
    stage: str = "Starting"
    done: int = 0
    total: int = 0
    result: Any = None             # ScanResult or ToolReport
    error: str | None = None
    upload: bool = False
    options_key: str | None = None  # identifies the settings, so only like-for-like scans are reused
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def percent(self) -> int:
        if self.state in ("finished", "failed", "blocked"):
            return 100
        if not self.total:
            return 5
        return min(99, int(100 * self.done / self.total))

    @property
    def summary(self) -> dict | None:
        if not self.result:
            return None
        return {
            "overall_risk": self.result.overall_risk.label,
            "rating_counts": self.result.rating_counts,
            "findings": len(self.result.findings),
            "duration_seconds": self.result.duration_seconds,
        }

    def as_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "tool_id": self.tool_id,
            "tool_name": self.tool_name, "target": self.target, "state": self.state,
            "stage": self.stage, "done": self.done, "total": self.total,
            "percent": self.percent, "error": self.error,
            "created_at": self.created_at.isoformat(), "summary": self.summary,
        }


class JobStore:
    def __init__(self, max_jobs: int = 100, max_workers: int = 4, max_pending: int = 25,
                 max_uploads: int = 4) -> None:
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=max_workers)
        self.max_jobs = max_jobs
        self.max_pending = max_pending
        self.max_uploads = max_uploads  # extracted archives held on disk at once

    def check_capacity(self, upload: bool = False) -> None:
        with self._lock:
            self._check_capacity(upload)

    def _check_capacity(self, upload: bool) -> None:
        active = [j for j in self._jobs.values() if j.state in ("queued", "running")]
        if len(active) >= self.max_pending or (
                upload and sum(j.upload for j in active) >= self.max_uploads):
            raise QueueFull("Too many scans are already queued. Try again when some have finished.")

    def _add(self, job: Job) -> None:
        with self._lock:
            self._check_capacity(job.upload)
            self._jobs[job.id] = job
            while len(self._jobs) > self.max_jobs:
                done = [j for j in self._jobs.values() if j.state not in ("queued", "running")]
                if not done:
                    break
                del self._jobs[min(done, key=lambda j: j.created_at).id]

    def start_website(self, options: ScanOptions) -> Job:
        job = Job(id=uuid.uuid4().hex[:12], kind="website", tool_id="website",
                  tool_name="Website Scanner", target=options.target)
        self._add(job)
        self._pool.submit(self._run_website, job, options)
        return job

    def start_tool(self, tool_id: str, target: str, options: ToolOptions,
                   options_key: str | None = None) -> Job:
        spec = get_tool(tool_id)
        if spec and spec.local_fs:
            raise ValueError(f"{tool_id} reads the local filesystem; use start_upload")
        job = Job(id=uuid.uuid4().hex[:12], kind="tool", tool_id=tool_id,
                  tool_name=spec.name if spec else tool_id, target=target, options_key=options_key)
        self._add(job)
        self._pool.submit(self._run_tool, job, spec, target, options)
        return job

    def start_upload(self, tool_id: str, scan_dir: str, display: str,
                     options: ToolOptions, cleanup_dir: str) -> Job:
        """Run a local-fs tool against an extracted upload, then delete the temp dir.

        The tool scans ``scan_dir`` but the job/report show ``display`` (the
        uploaded filename) so the server's temp path never leaks into results.
        """
        spec = get_tool(tool_id)
        job = Job(id=uuid.uuid4().hex[:12], kind="tool", tool_id=tool_id,
                  tool_name=spec.name if spec else tool_id, target=display, upload=True)
        self._add(job)
        self._pool.submit(self._run_tool, job, spec, scan_dir, options, display, cleanup_dir)
        return job

    def _run_website(self, job: Job, options: ScanOptions) -> None:
        job.state = "running"

        def progress(stage: str, done: int, total: int) -> None:
            job.stage, job.done, job.total = stage, done, total

        try:
            job.result = run_scan(options, progress=progress)
            if job.result.status == "Failed":
                job.state = "failed"
                job.error = job.result.errors[0] if job.result.errors else "scan failed"
            else:
                _persist(job)
                job.state, job.stage = "finished", "Finished"
        except Exception as exc:  # noqa: BLE001
            job.state, job.error = "failed", f"{type(exc).__name__}: {exc}"

    def _run_tool(self, job: Job, spec, target: str, options: ToolOptions,
                  display: str | None = None, cleanup_dir: str | None = None) -> None:
        job.state = "running"
        try:
            if not spec:
                raise ValueError(f"unknown tool '{job.tool_id}'")
            report: ToolReport = spec.func(target, options)
            if display is not None:
                # Don't leak the server temp path anywhere in the report.
                report.target = display
                report.params = [(k, display if v == target else v.replace(target, display))
                                 for (k, v) in report.params]
            job.result = report
            if report.status == "Blocked":
                job.state, job.error = "blocked", (report.errors[0] if report.errors else "blocked")
            elif report.status == "Failed":
                job.state, job.error = "failed", (report.errors[0] if report.errors else "failed")
            else:
                _persist(job)
                job.state, job.stage = "finished", "Finished"
        except Exception as exc:  # noqa: BLE001
            job.state, job.error = "failed", f"{type(exc).__name__}: {exc}"
        finally:
            if cleanup_dir:
                import shutil
                shutil.rmtree(cleanup_dir, ignore_errors=True)

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def recent(self, limit: int = 12) -> list[Job]:
        with self._lock:
            jobs = sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True)
        return jobs[:limit]


def _persist(job: Job) -> None:
    """Save a finished job to the database; never let persistence break a scan."""
    try:
        history.record(job.result, job.id, job.options_key)
    except Exception:  # noqa: BLE001
        log.exception("could not save scan %s", job.id)
