"""Request guards for the web UI: cross-site requests, unknown hosts, oversized bodies.

The UI is often run without a token on loopback, where the browser's position on
the network is the only credential. A page on another site must not be able to
submit its forms, nor read it by pointing a hostname at 127.0.0.1.
"""
from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from . import auth, uploads

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_FORM_BYTES = 1024 * 1024
MAX_UPLOAD_REQUEST_BYTES = uploads.MAX_ZIP_BYTES + MAX_FORM_BYTES


def _allowed_hosts() -> set[str]:
    configured = os.environ.get("WEBSCAN_ALLOWED_HOSTS", "")
    return {h.strip().lower() for h in configured.split(",") if h.strip()}


def _host_allowed(header: str) -> bool:
    """Whether a Host header may reach the UI.

    IP literals and localhost cannot be rebound by a remote DNS server. With a
    token set, a rebound page has no cookie, so any name is fine unless the
    operator listed the ones to accept.
    """
    try:
        host = (urlsplit("//" + header).hostname or "").rstrip(".")
    except ValueError:
        return False
    configured = _allowed_hosts()
    if host in configured or host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return not configured and bool(auth.configured_token())


def _same_origin(request: Request) -> bool:
    """Whether a state-changing request came from this UI (or a non-browser client)."""
    site = request.headers.get("sec-fetch-site")
    if site:
        return site in ("same-origin", "none")
    origin = request.headers.get("origin")
    if origin is None:
        return True  # curl, scripts: no ambient browser credentials to abuse
    return urlsplit(origin).netloc.lower() == request.headers.get("host", "").lower()


class RequestGuardMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Logger captures and health checks are called by anyone, from anywhere.
        path = request.scope["path"]
        if not auth.is_public_endpoint(path):
            if not _host_allowed(request.headers.get("host", "")):
                return PlainTextResponse(
                    "Unknown host name. Open the UI by IP address or localhost, or set "
                    "WEBSCAN_TOKEN, or list this name in WEBSCAN_ALLOWED_HOSTS.\n", status_code=400)
            if request.method not in SAFE_METHODS and not _same_origin(request):
                return PlainTextResponse("Cross-site request refused.\n", status_code=403)
        return await call_next(request)


class BodyLimitMiddleware:
    """Refuse oversized request bodies while they arrive, before they are buffered."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope["path"].startswith("/logger/"):
            await self.app(scope, receive, send)  # captures truncate their own body
            return
        limit = MAX_UPLOAD_REQUEST_BYTES if scope["path"].startswith("/upload/") else MAX_FORM_BYTES
        length = dict(scope["headers"]).get(b"content-length", b"")
        if length.isdigit() and int(length) > limit:
            await PlainTextResponse("Request body too large.\n", status_code=413)(scope, receive, send)
            return
        seen = 0

        async def limited():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, limited, send)
