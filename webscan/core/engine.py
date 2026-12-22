"""Scan orchestration."""
from __future__ import annotations

import concurrent.futures
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urldefrag

from webscan.intel.feeds import Intel

from . import tlsinfo
from .context import ScanContext
from .http import HttpClient, default_port, normalize_target, same_origin
from .models import ScanResult, ScanStats
from .registry import all_checks, load_checks
from .spider import crawl, same_site

log = logging.getLogger("webscan")

ProgressHook = Callable[[str, int, int], None]


@dataclass
class ScanOptions:
    target: str
    max_pages: int = 15
    max_depth: int = 2
    timeout: float = 15.0
    workers: int = 8
    verify_tls: bool = True
    offline: bool = False
    min_cvss: float = 0.0
    delay: float = 0.0
    render: bool = False
    respect_robots: bool = False
    authorized: bool = False     # consent to send write methods (PUT/DELETE/CONNECT)
    cookie: str = ""
    login_url: str = ""
    login_data: str = ""
    logged_in: str = ""
    user_agent: str | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)
    only: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)


def run_scan(options: ScanOptions, progress: ProgressHook | None = None) -> ScanResult:
    load_checks()
    target = normalize_target(options.target)
    result = ScanResult(target=target, ports=[default_port(target).split("/")[0]])

    client_kwargs = {
        "timeout": options.timeout,
        "verify_tls": options.verify_tls,
        "extra_headers": options.extra_headers,
        "delay": options.delay,
    }
    if options.user_agent:
        client_kwargs["user_agent"] = options.user_agent
    client = HttpClient(**client_kwargs)
    client.bind_credentials(target)

    applied = _apply_auth(client, options, target, result)
    landing = _landing_url(client, options, target)
    landing_port = default_port(landing).split("/")[0]
    if landing_port not in result.ports:
        result.ports.append(landing_port)
    if applied and options.logged_in:
        _check_logged_in(client, options, landing, result)

    def report(stage: str, done: int, total: int) -> None:
        if progress:
            progress(stage, done, total)

    report("Crawling", 0, 0)
    crawl_result = crawl(client, landing, max_pages=max(1, options.max_pages), max_depth=options.max_depth,
                         render=options.render, respect_robots=options.respect_robots)
    if not crawl_result.pages:
        probe = client.get(target)
        result.status = "Failed"
        result.finish_time = datetime.now(timezone.utc)
        result.errors.append(
            f"Could not fetch {target}: {probe.error or f'HTTP {probe.status_code}'}"
        )
        return result

    report("Inspecting TLS", 0, 0)
    tls = tlsinfo.inspect(landing, timeout=options.timeout)

    intel = Intel(offline=options.offline)
    context = ScanContext(
        target=landing,
        client=client,
        crawl=crawl_result,
        tls=tls,
        shared={"intel": intel, "min_cvss": options.min_cvss, "authorized": options.authorized},
    )

    checks = all_checks()
    if options.only:
        checks = [spec for spec in checks if spec.test_id in options.only]
    if options.skip:
        checks = [spec for spec in checks if spec.test_id not in options.skip]

    result.tests_performed = [spec.description for spec in checks]
    total = len(checks)
    completed = 0
    report("Running checks", 0, total)

    # The CVE lookup is rate-limited and must not be run concurrently with itself,
    # so it runs first on its own; the rest are independent and run in parallel.
    ordered = sorted(checks, key=lambda spec: spec.order)
    findings_by_id: dict[str, list] = {}

    serial = [spec for spec in ordered if spec.test_id in ("technologies", "version_vulns")]
    parallel = [spec for spec in ordered if spec not in serial]

    for spec in serial:
        findings_by_id[spec.test_id] = _run_check(spec, context, result)
        completed += 1
        report(spec.test_id, completed, total)

    with concurrent.futures.ThreadPoolExecutor(max_workers=options.workers) as pool:
        futures = {pool.submit(_run_check, spec, context, result): spec for spec in parallel}
        for future in concurrent.futures.as_completed(futures):
            spec = futures[future]
            findings_by_id[spec.test_id] = future.result()
            completed += 1
            report(spec.test_id, completed, total)

    for spec in ordered:
        result.findings.extend(findings_by_id.get(spec.test_id, []))

    result.errors.extend(intel.errors)
    result.stats = ScanStats(
        unique_injection_points=len(crawl_result.injection_points),
        urls_spidered=len(crawl_result.pages),
        http_requests=client.request_count,
        average_response_ms=client.average_response_ms,
    )
    result.finish_time = datetime.now(timezone.utc)
    result.status = "Finished"
    return result


def _apply_auth(client: HttpClient, options: ScanOptions, target: str, result: ScanResult) -> bool:
    """Apply cookie / header / form-login authentication before crawling.

    Cookies and extra headers are attached to the shared session so every
    request is authenticated. A form login POSTs the given credentials and lets
    the session capture the resulting cookies. Returns whether auth was applied.
    """
    from urllib.parse import parse_qsl

    applied = False
    if options.cookie:
        client.set_cookie_string(options.cookie, target)
        applied = True
    if options.extra_headers.get("Cookie") or options.extra_headers.get("Authorization"):
        applied = True
    if options.login_url and options.login_data:
        data = dict(parse_qsl(options.login_data, keep_blank_values=True))
        resp = client.request("POST", options.login_url, data=data, allow_redirects=True)
        if resp.ok:
            applied = True
        else:
            result.errors.append(f"Login POST to {options.login_url} failed: {resp.error}")
    result.authentication = applied
    return applied


def _check_logged_in(client: HttpClient, options: ScanOptions, url: str, result: ScanResult) -> None:
    probe = client.get(url, cache=False)
    if probe.ok and options.logged_in not in probe.text:
        result.errors.append(
            "Authentication may have failed: the logged-in indicator "
            f"'{options.logged_in}' was not found on the target after login.")


def _landing_url(client: HttpClient, options: ScanOptions, target: str) -> str:
    """Where ``target`` redirects to, if that is still the same site (http->https, apex->www).

    Checks judge this URL, so an HTTP address that redirects to HTTPS is not
    reported as unencrypted. Credentials follow to the landing host, never from
    HTTPS down to HTTP and never to another site.
    """
    first = client.get(target, cache=True)
    if not first.ok or not same_site(target, first.url):
        return target
    final = urldefrag(first.url)[0]
    downgraded = target.startswith("https://") and not final.startswith("https://")
    if same_origin(target, final) or downgraded or not (options.cookie or options.extra_headers):
        return final

    client.bind_credentials(final)
    if options.cookie:
        client.set_cookie_string(options.cookie, final)
    # The redirect dropped the credentials, so ``final`` may be a login page:
    # enter the landing origin again where the redirect did, now authenticated.
    entry = next((url for url in first.history if same_origin(url, final)), final)
    again = client.get(entry, cache=True)
    return urldefrag(again.url)[0] if again.ok and same_origin(again.url, final) else final


def _run_check(spec, context: ScanContext, result: ScanResult) -> list:
    """Run one check; a failing check is recorded but never aborts the scan."""
    try:
        return list(spec.func(context) or [])
    except Exception as exc:  # noqa: BLE001 - isolate third-party/site weirdness
        log.warning("check %s failed: %s", spec.test_id, exc, exc_info=True)
        result.errors.append(f"Check '{spec.test_id}' failed: {type(exc).__name__}: {exc}")
        return []
