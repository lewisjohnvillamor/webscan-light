"""Security response headers for the self-hosted web UI.

A scanning UI should hold itself to the standards it reports on. This adds
conservative, well-understood hardening headers to every response. It does not
set a Content-Security-Policy on the app pages (the app uses small inline
styles); the *served scan reports* already carry their own strict CSP.
"""
from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # "no-referrer" would make browsers send "Origin: null" with the UI's own forms,
    # which the cross-site check could not tell from a forged request.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        if request.scope["path"].startswith("/report/"):
            # The result page previews the report in a frame of its own.
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        return response
