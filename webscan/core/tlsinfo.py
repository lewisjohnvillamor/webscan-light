"""Certificate inspection using only the standard library."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

X509_V_FLAG_NO_CHECK_TIME = 0x200000  # OpenSSL flag the ssl module does not name


def _parse_cert_date(value: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def inspect(url: str, timeout: float = 10.0) -> dict[str, Any]:
    """Return certificate facts, plus why validation failed when it does."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"enabled": False}

    host = parsed.hostname or ""
    port = parsed.port or 443
    info: dict[str, Any] = {"enabled": True, "host": host, "port": port, "trusted": True}

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                info["protocol"] = tls_sock.version()
                info["cipher"] = tls_sock.cipher()[0] if tls_sock.cipher() else None
                info["cert"] = cert
    except ssl.SSLCertVerificationError as exc:
        info["trusted"] = False
        info["error"] = exc.verify_message or str(exc)
        info["error_code"] = getattr(exc, "verify_code", None)
        try:
            info["cert"] = untrusted_cert(host, port, timeout)
        except (OSError, ValueError):
            pass  # nosec B110: the validation failure is still reported
    except (OSError, ssl.SSLError) as exc:
        info["trusted"] = None  # no certificate was judged: refused, timed out, no shared protocol
        info["error"] = f"{type(exc).__name__}: {exc}"

    cert = info.get("cert") or {}
    if cert:
        info["subject"] = _flatten_name(cert.get("subject", ()))
        info["issuer"] = _flatten_name(cert.get("issuer", ()))
        info["not_after"] = cert.get("notAfter")
        info["not_before"] = cert.get("notBefore")
        expires = _parse_cert_date(cert.get("notAfter", "")) if cert.get("notAfter") else None
        info["expired"] = bool(expires and expires < datetime.now(timezone.utc))
        info["expires_at"] = expires.isoformat() if expires else None
        info["san"] = [value for key, value in cert.get("subjectAltName", ()) if key == "DNS"]
    return info


def untrusted_cert(host: str, port: int, timeout: float) -> dict:
    """Describe a certificate that failed validation; {} if it cannot be decoded."""
    ctx = ssl._create_unverified_context()  # nosec B323: describing an untrusted cert requires no verification
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        return {}
    # getpeercert() only decodes a certificate that validated, so trust exactly this
    # one, ignoring its dates, and connect again.
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.load_verify_locations(cadata=der)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert() or {}
    except (OSError, ValueError):
        return {}


def _flatten_name(name: tuple) -> str:
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)
