"""Virtual host finder: which hostnames a single IP serves via the Host header."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import secrets

from webscan.core.http import HttpClient
from webscan.core.models import Confidence, Finding, Severity, Table
from webscan.core.toolreport import Section, ToolReport

from .base import ToolOptions, tool
from .dnsutil import resolve
from .subdomains import _crtsh, _root_domain
from .wordlists import SUBDOMAINS, load_words


def _fetch(client: HttpClient, ip: str, host: str, scheme: str) -> tuple[int, int] | None:
    netloc = f"[{ip}]" if ":" in ip else ip
    resp = client.get(f"{scheme}://{netloc}/", headers={"Host": host}, allow_redirects=False)
    return (resp.status_code, len(resp.content)) if resp.ok else None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@tool(id="vhosts", name="Virtual Host Finder", category="Recon", glyph="🎭", order=42,
      target_hint="domain or IP", active=True,
      description="Find name-based virtual hosts served by the target IP via Host-header probing.")
def run(target: str, options: ToolOptions) -> ToolReport:
    domain = _root_domain(target)
    report = ToolReport(tool="vhosts", tool_name="Virtual Host Finder", target=domain)

    ips = resolve(domain, "A", options.timeout) or resolve(domain, "AAAA", options.timeout)
    if not ips:
        report.errors.append(f"Could not resolve {domain} to an IP.")
        return report.finish("Failed")
    ip = ips[0]
    report.params = [("Domain", domain), ("IP", ip)]

    candidates: set[str] = {domain}
    words = load_words(SUBDOMAINS, options.wordlist)
    if _is_ip(domain):
        # Nothing to append guesses to: only full hostnames from a wordlist can be tried.
        candidates |= {word for word in words if "." in word}
        if len(candidates) == 1:
            report.errors.append("An IP address alone gives no names to try. Pass the domain, or a "
                                 "--wordlist of full hostnames.")
            return report.finish("Failed")
    else:
        if not options.offline:
            candidates |= _crtsh(domain, options.timeout)
        candidates |= {f"{word}.{domain}" for word in words}

    # verify off: the probe goes to an IP, so no certificate can match the tested Host.
    client = HttpClient(timeout=options.timeout, user_agent="webscan-light", verify_tls=False)
    unknown_host = f"webscan-{secrets.token_hex(6)}." + ("invalid" if _is_ip(domain) else domain)
    for scheme in ("https", "http"):
        base_sig = _fetch(client, ip, unknown_host, scheme)
        if base_sig:
            break
    else:
        report.errors.append(f"No baseline response from {ip}; virtual hosts cannot be told apart without one.")
        return report.finish("Failed")

    rows: list[list[str]] = []

    def probe(host: str):
        result = _fetch(client, ip, host, scheme)
        if not result:
            return None
        code, size = result
        # A response that differs from the catch-all baseline indicates a distinct vhost.
        if (code, size) != base_sig and code not in (400, 421):
            distinct = abs(size - base_sig[1]) > 48 or code != base_sig[0]
            if distinct:
                return [host, str(code), str(size)]
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(15, options.workers)) as pool:
        for result in pool.map(probe, sorted(candidates)):
            if result:
                rows.append(result)

    rows.sort(key=lambda r: r[0])
    report.sections.append(Section(
        title=f"Virtual hosts on {ip} ({len(rows)})",
        intro="Only the default host appears to be served." if not rows else
              "These hostnames return a distinct response from this IP.",
        table=Table(columns=["Host header", "Status", "Response size"], rows=rows),
    ))
    report.stats = [("IP", ip), ("Names tested", str(len(candidates))), ("Distinct vhosts", str(len(rows)))]
    if len(rows) > 1:
        report.findings.append(Finding(
            test_id="vhosts", title=f"{len(rows)} virtual hosts share IP {ip}",
            severity=Severity.INFO, confidence=Confidence.CONFIRMED,
            table=Table(columns=["Host header", "Status"], rows=[[r[0], r[1]] for r in rows[:30]]),
            risk_description="Co-hosted sites share an IP and often a web server. A weakness in "
                             "one virtual host can expose the others.",
            recommendation="Ensure each virtual host is patched and isolated; do not assume an "
                           "internal-only vhost is unreachable just because it is not in DNS.",
        ))
    return report.finish()
