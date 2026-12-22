"""Notifications for new findings — webhook and/or email, standard library + requests.

All configuration is via environment variables so nothing sensitive is stored:
  WEBSCAN_WEBHOOK_URL         POST a JSON payload here (Slack/Discord/generic)
  WEBSCAN_SMTP_HOST/PORT      SMTP server (PORT default 587)
  WEBSCAN_SMTP_USER/PASSWORD  SMTP auth (optional)
  WEBSCAN_SMTP_FROM/TO        envelope addresses (TO may be comma-separated)
  WEBSCAN_SMTP_TLS            "1" to STARTTLS (default on when user set)
Every send is best-effort and never raises; failures are logged.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

log = logging.getLogger("webscan")


def _env(name: str, default: str = "") -> str:
    """A variable set to an empty string (as compose files do) counts as unset."""
    return os.environ.get(name, "").strip() or default


def channels_configured() -> list[str]:
    active = []
    if _env("WEBSCAN_WEBHOOK_URL"):
        active.append("webhook")
    if _env("WEBSCAN_SMTP_HOST") and _env("WEBSCAN_SMTP_TO"):
        active.append("email")
    return active


def _send_webhook(subject: str, text: str, payload: dict) -> None:
    url = _env("WEBSCAN_WEBHOOK_URL")
    if not url:
        return
    import requests
    # Slack reads "text", Discord reads "content" (2000 characters at most);
    # the structured payload rides alongside.
    body = {"text": f"*{subject}*\n{text}", "content": f"**{subject}**\n{text}"[:2000], "webscan": payload}
    # The URL is a secret, and request errors quote it: log only what went wrong.
    try:
        response = requests.post(url, json=body, timeout=15)
        if not response.ok:
            log.warning("webhook alert was rejected: HTTP %s", response.status_code)
    except (requests.RequestException, ValueError) as exc:
        log.warning("webhook alert failed: %s", type(exc).__name__)


def _send_email(subject: str, text: str) -> None:
    host = _env("WEBSCAN_SMTP_HOST")
    to = _env("WEBSCAN_SMTP_TO")
    if not host or not to:
        return
    user = _env("WEBSCAN_SMTP_USER")
    password = os.environ.get("WEBSCAN_SMTP_PASSWORD", "")
    use_tls = _env("WEBSCAN_SMTP_TLS", "1" if user else "0").lower() in ("1", "true", "yes", "on")
    try:
        port = int(_env("WEBSCAN_SMTP_PORT", "587"))
        message = EmailMessage()
        message["Subject"] = " ".join(subject.split())  # headers may not contain line breaks
        message["From"] = _env("WEBSCAN_SMTP_FROM", user or "webscan@localhost")
        message["To"] = to
        message.set_content(text)
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            if use_tls:
                smtp.starttls(context=ssl.create_default_context())
            if user:
                smtp.login(user, password)
            smtp.send_message(message)
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        log.warning("email alert failed: %s: %s", type(exc).__name__, exc)


def notify(subject: str, text: str, payload: dict | None = None) -> None:
    from webscan.core import scope

    payload = payload or {}
    with scope.trusted():
        _send_webhook(subject, text, payload)
        _send_email(subject, text)
