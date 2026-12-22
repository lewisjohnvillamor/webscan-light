"""Subdomain finder: certificate transparency (crt.sh) + DNS brute force."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import secrets

from webscan.core.http import HttpClient
from webscan.core.models import Confidence, Finding, Severity, Table
from webscan.core.toolreport import Section, ToolReport

from .base import ToolOptions, target_host, tool
from .dnsutil import resolve
from .wordlists import SUBDOMAINS, load_words

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
CRTSH_MAX_BYTES = 25_000_000  # one JSON row per certificate ever issued

# Common suffixes below which people register names. Not the full public suffix list.
TWO_LEVEL_SUFFIXES = {
    f"{second}.{country}" for country, seconds in {
        "uk": "co org me ltd plc net ac gov nhs sch", "au": "com net org edu gov id asn",
        "nz": "co net org ac govt geek school", "jp": "co ne or ac go ad ed gr lg",
        "br": "com net org gov edu", "za": "co org net ac gov web", "mx": "com net org gob edu",
        "in": "co net org gen firm ind ac gov", "kr": "co ne or go ac re pe", "tr": "com net org gov edu",
        "cn": "com net org gov edu ac", "tw": "com net org gov edu idv", "hk": "com net org gov edu idv",
        "sg": "com net org gov edu per", "my": "com net org gov edu", "ph": "com net org gov edu",
        "id": "co web or ac go sch", "th": "co in or ac go", "vn": "com net org gov edu",
        "il": "co org net ac gov", "ar": "com net org gob edu", "co": "com net org gov edu",
        "pe": "com net org gob edu", "ua": "com net org gov edu", "pl": "com net org gov edu",
        "eg": "com net org gov edu", "ng": "com net org gov edu", "ke": "co or ne go ac",
        "pk": "com net org gov edu", "bd": "com net org gov edu", "sa": "com net org gov edu",
        "es": "com org nom", "pt": "com org edu gov",
    }.items() for second in seconds.split()
} | {"github.io", "gitlab.io", "herokuapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
     "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "blogspot.com", "myshopify.com"}


def _root_domain(target: str) -> str:
    return target_host(target).lower()


def registrable_domain(host: str) -> str:
    """The domain someone registered: www.shop.example.co.uk -> example.co.uk."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        labels = host.split(".")
    return ".".join(labels[-3 if ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES else -2:])


def wildcard_answers(domain: str, timeout: float) -> set[str]:
    """What names that cannot exist resolve to; non-empty when the zone has a wildcard."""
    answers: set[str] = set()
    for _ in range(3):  # a few, because round-robin records return different addresses
        name = f"webscan-{secrets.token_hex(6)}.{domain}"
        answers.update(resolve(name, "A", timeout), resolve(name, "CNAME", timeout))
    return answers


def _crtsh(domain: str, timeout: float) -> set[str]:
    found: set[str] = set()
    client = HttpClient(timeout=max(timeout, 20), user_agent="webscan-light", max_bytes=CRTSH_MAX_BYTES)
    response = client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
    if not response.ok or response.status_code != 200:
        return found
    try:
        entries = json.loads(response.text)
    except ValueError:
        return found
    for entry in entries if isinstance(entries, list) else []:
        for name in str(entry.get("name_value", "") if isinstance(entry, dict) else "").splitlines():
            name = name.strip().lstrip("*.").lower()
            if (name == domain or name.endswith(f".{domain}")) and DOMAIN_RE.match(name):
                found.add(name)
    return found


@tool(id="subdomains", name="Subdomain Finder", category="Recon", glyph="🌐", order=40,
      target_hint="root domain (e.g. example.com)",
      description="Discover subdomains via certificate transparency logs and DNS brute force.")
def run(target: str, options: ToolOptions) -> ToolReport:
    domain = _root_domain(target)
    report = ToolReport(tool="subdomains", tool_name="Subdomain Finder", target=domain)
    report.params = [("Root domain", domain)]

    candidates: set[str] = set()
    sources: dict[str, str] = {}

    if not options.offline:
        for name in _crtsh(domain, options.timeout):
            candidates.add(name)
            sources[name] = "crt.sh"

    words = load_words(SUBDOMAINS, options.wordlist)
    for word in words:
        candidates.add(f"{word}.{domain}")

    wildcard = wildcard_answers(domain, options.timeout)
    resolved_rows: list[list[str]] = []
    live = 0

    def check(name: str) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
        return name, resolve(name, "A", options.timeout), resolve(name, "CNAME", options.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(20, options.workers)) as pool:
        for name, a, cname in pool.map(check, sorted(candidates)):
            # Under a wildcard every guess resolves, which says nothing about the name.
            if name not in sources and wildcard and set(a) | set(cname) <= wildcard:
                continue
            if a or cname:
                live += 1
                resolved_rows.append([
                    name,
                    ", ".join(a[:3]) or "-",
                    (cname[0] if cname else "-"),
                    sources.get(name, "brute force" if name.split(".", 1)[0] in words else "crt.sh"),
                ])

    resolved_rows.sort(key=lambda r: r[0])
    report.sections.append(Section(
        title=f"Live subdomains ({live})",
        intro=("Only names that resolve are listed." if live else "No subdomains resolved.") + (
            f" {domain} has a wildcard DNS record, so guessed names that only match it are left out."
            if wildcard else ""),
        table=Table(columns=["Subdomain", "A record(s)", "CNAME", "Source"], rows=resolved_rows),
    ))
    report.stats = [("Candidates tested", str(len(candidates))), ("Live", str(live))]

    if live:
        report.findings.append(Finding(
            test_id="subdomains_found", title=f"{live} subdomains discovered",
            severity=Severity.INFO, confidence=Confidence.CONFIRMED,
            table=Table(columns=["Subdomain", "A record(s)"], rows=[[r[0], r[1]] for r in resolved_rows[:30]]),
            risk_description="Each subdomain widens the attack surface. Forgotten or staging "
                             "hosts often run outdated software or expose internal tooling.",
            recommendation="Review the list for hosts that should not be public, decommission "
                           "unused DNS records, and bring every live host into your scanning scope.",
        ))
    return report.finish()
