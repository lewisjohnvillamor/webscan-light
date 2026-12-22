"""Optional token auth for the web UI and API — standard library only.

If WEBSCAN_TOKEN is set, every route except the exempt ones requires it. A
browser authenticates once at /login (the token is verified and a signed,
HttpOnly cookie is set); programmatic callers send the token as a
`Authorization: Bearer <token>` or `X-Webscan-Token` header. If no token is
configured, the app is open: `webscan serve` allows that on loopback only and
otherwise generates a token (see cmd_serve).
"""
from __future__ import annotations

import hashlib
import hmac
import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse

COOKIE = "webscan_auth"
# Paths any client may call: health, robots, and the logger capture URLs (they
# carry their own unguessable token and are meant for external callers).
PUBLIC_PATHS = ("/health", "/robots.txt")


def configured_token() -> str:
    return os.environ.get("WEBSCAN_TOKEN", "").strip()


def _cookie_value(token: str) -> str:
    return hmac.new(token.encode(), b"webscan-auth-v1", hashlib.sha256).hexdigest()


def matches(supplied: str | None, expected: str) -> bool:
    """Constant-time comparison that also accepts non-ASCII input (str would raise)."""
    return bool(supplied) and hmac.compare_digest(supplied.encode(), expected.encode())


def valid_cookie(token: str, value: str | None) -> bool:
    return matches(value, _cookie_value(token))


def valid_bearer(token: str, request: Request) -> bool:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer ") and matches(header[7:].strip(), token):
        return True
    return matches(request.headers.get("x-webscan-token"), token)


def is_public_endpoint(path: str) -> bool:
    # /logger and /logger/view/* are UI pages (guarded); only /logger/<token>[/...]
    # capture endpoints are public.
    if path.startswith("/logger/"):
        return not (path == "/logger/view" or path.startswith("/logger/view/"))
    return path in PUBLIC_PATHS


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        token = configured_token()
        # scope["path"] is what the router matches; request.url is rebuilt from the
        # client's Host header, so it must not decide what skips authentication.
        path = request.scope["path"]
        if not token or path == "/login" or is_public_endpoint(path):
            return await call_next(request)
        if valid_cookie(token, request.cookies.get(COOKIE)) or valid_bearer(token, request):
            return await call_next(request)
        # Unauthenticated: browsers get a redirect to login, API callers a 401.
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            return RedirectResponse(url="/login", status_code=303)
        return JSONResponse({"error": "authentication required"}, status_code=401)


def set_auth_cookie(response, token: str, secure: bool) -> None:
    response.set_cookie(COOKIE, _cookie_value(token), httponly=True, samesite="lax",
                        secure=secure, max_age=60 * 60 * 24 * 30, path="/")
