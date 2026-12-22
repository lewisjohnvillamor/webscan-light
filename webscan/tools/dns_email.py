"""DNS & email security posture: SPF, DKIM, DMARC, CAA, DNSSEC, MTA-STS, AXFR."""
from __future__ import annotations

import concurrent.futures
import socket
import struct

from webscan.core.models import Classification, Confidence, Finding, Severity, Table
from webscan.core.toolreport import Section, ToolReport

from .base import ToolOptions, tool
from .dnsutil import lookup, resolve
from .subdomains import _root_domain, registrable_domain

COMMON_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail",
    "smtp", "s1", "s2", "mandrill", "mailjet", "zoho", "protonmail", "protonmail2",
    "protonmail3", "fm1", "fm2", "fm3", "amazonses", "mailgun", "sendgrid",
]

AUTH_CLASS = Classification(cwe=["CWE-16"], owasp_2021=["A5 - Security Misconfiguration"],
                            owasp_2017=["A6 - Security Misconfiguration"],
                            owasp_2025=["A02 - Security Misconfiguration"])


def _spf_policy(record: str) -> str:
    """The qualifier of the first "all" term ("+", "-", "~" or "?"), or "" without one."""
    for term in record.lower().split()[1:]:
        if term.lstrip("+-~?") == "all":
            return term[0] if term[0] in "+-~?" else "+"
    return ""


def _tags(record: str) -> dict[str, str]:
    """Parse a "v=DMARC1; p=reject" style tag list, which allows spaces around "="."""
    pairs = (part.partition("=") for part in record.split(";"))
    return {name.strip().lower(): value.strip() for name, sep, value in pairs if sep}


def _read_message(sock: socket.socket) -> bytes:
    """One length-prefixed DNS message, or b"" when the peer stops early."""
    def exactly(size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data

    prefix = exactly(2)
    return exactly(struct.unpack(">H", prefix)[0]) if prefix else b""


def _try_axfr(domain: str, ns_ip: str, timeout: float) -> bool:
    """Best-effort AXFR: a zone transfer that returns records is misconfigured."""
    # Minimal DNS query: header + question for <domain> AXFR (qtype 252) over TCP.
    tid = b"\x13\x37"
    header = tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack(">HH", 252, 1)  # AXFR, IN
    message = header + question
    packet = struct.pack(">H", len(message)) + message
    records = 0
    try:
        with socket.create_connection((ns_ip, 53), timeout=timeout) as sock:
            sock.sendall(packet)
            sock.settimeout(timeout)
            # Some servers send one record per message, so the first may hold only the SOA.
            for _ in range(3):
                data = _read_message(sock)
                if len(data) < 12 or data[3] & 0x0F:  # non-zero RCODE: refused
                    return False
                records += struct.unpack(">H", data[6:8])[0]
                if records >= 2:  # more than the SOA => zone data returned
                    return True
    except (OSError, struct.error):
        pass
    return False


@tool(id="dnsemail", name="DNS & Email Security", category="Recon", glyph="📧", order=15,
      target_hint="domain (e.g. example.com)",
      description="Check SPF, DKIM, DMARC, CAA, DNSSEC, MTA-STS and zone-transfer exposure.")
def run(target: str, options: ToolOptions) -> ToolReport:
    domain = _root_domain(target).removeprefix("www.")
    organisation = registrable_domain(domain)
    report = ToolReport(tool="dnsemail", tool_name="DNS & Email Security", target=domain)
    report.params = [("Domain", domain)]
    t = options.timeout
    rows: list[list[str]] = []
    failed: list[str] = []

    def not_performed(check: str) -> None:
        rows.append([check, "Not performed", "DNS lookup failed"])
        failed.append(check)

    def inherited(rtype: str) -> tuple[str, ...] | None:
        """Records of the domain, else of the organisational domain it falls under."""
        records = lookup(domain, rtype, t)
        return lookup(organisation, rtype, t) if records == () and organisation != domain else records

    # ---- SPF ----
    txt = lookup(domain, "TXT", t)
    spf = next((r for r in txt or () if r.lower().split()[:1] == ["v=spf1"]), None)
    if txt is None:
        not_performed("SPF")
    elif not spf:
        rows.append(["SPF", "Missing", "No v=spf1 TXT record"])
        report.findings.append(Finding(
            test_id="spf_missing", title="SPF record missing", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            risk_description="Without SPF, anyone can send email claiming to be from your "
                             "domain; receivers cannot verify sending servers.",
            recommendation="Publish an SPF record listing your legitimate senders, ending in "
                           "'-all' (hard fail).", classification=AUTH_CLASS))
    else:
        policy = _spf_policy(spf)
        rows.append(["SPF", "Present", spf[:120]])
        if policy == "+":
            report.findings.append(Finding(
                test_id="spf_permissive", title="SPF record allows any sender (+all)",
                severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
                table=Table(["Record"], [[spf]]),
                risk_description="'+all' authorises every server on the internet to send as "
                                 "your domain — worse than having no SPF.",
                recommendation="Replace '+all' with '-all' and enumerate valid senders.",
                classification=AUTH_CLASS))
        elif policy in ("~", "?"):
            report.findings.append(Finding(
                test_id="spf_soft", title="SPF uses a soft/neutral policy (~all or ?all)",
                severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                table=Table(["Record"], [[spf]]),
                risk_description="A soft-fail policy lets spoofed mail through with only a "
                                 "'suspicious' mark, which most receivers still deliver.",
                recommendation="Move to '-all' once you have confirmed all legitimate senders.",
                classification=AUTH_CLASS))

    # ---- DMARC ----
    dmarc = None
    policy = "none"
    for name in dict.fromkeys((domain, organisation)):
        txt = lookup(f"_dmarc.{name}", "TXT", t)
        dmarc = next((r for r in txt or () if _tags(r).get("v", "").lower() == "dmarc1"), None)
        if dmarc:
            tags = _tags(dmarc)
            # A subdomain without its own record gets the organisation's sp= policy, else its p=.
            policy = ((tags.get("sp") if name != domain else "") or tags.get("p") or "none").lower()
        if dmarc or txt is None:
            break
    if txt is None:
        not_performed("DMARC")
    elif not dmarc:
        rows.append(["DMARC", "Missing", "No _dmarc TXT record"])
        report.findings.append(Finding(
            test_id="dmarc_missing", title="DMARC record missing", severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            risk_description="Without DMARC, SPF/DKIM failures are not enforced and you receive "
                             "no reports of who is spoofing your domain.",
            recommendation="Publish a _dmarc record. Start at 'p=none' with rua reporting, then "
                           "move to 'quarantine' and 'reject'.", classification=AUTH_CLASS))
    else:
        rows.append(["DMARC", f"Present (p={policy})", dmarc[:120]])
        if policy == "none":
            report.findings.append(Finding(
                test_id="dmarc_none", title="DMARC policy is 'none' (monitor only)",
                severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                table=Table(["Record"], [[dmarc]]),
                risk_description="'p=none' takes no action on spoofed mail; it only reports.",
                recommendation="Progress to 'p=quarantine' then 'p=reject' after reviewing "
                               "reports.", classification=AUTH_CLASS))

    # ---- DKIM (probe common selectors) ----
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda sel: lookup(f"{sel}._domainkey.{domain}", "TXT", t), COMMON_DKIM_SELECTORS))
    # An empty p= is a revoked key, not a published one.
    found_selectors = [sel for sel, recs in zip(COMMON_DKIM_SELECTORS, answers, strict=True)
                       if any(_tags(r).get("p") and _tags(r).get("v", "DKIM1").upper() == "DKIM1"
                              for r in recs or ())]
    if found_selectors:
        rows.append(["DKIM", "Present", "selectors: " + ", ".join(found_selectors)])
    elif None in answers:
        not_performed("DKIM")
    else:
        rows.append(["DKIM", "Not found", "No common selector published a DKIM key"])
        report.findings.append(Finding(
            test_id="dkim_missing", title="No DKIM key found on common selectors",
            severity=Severity.LOW, confidence=Confidence.UNCONFIRMED,
            risk_description="DKIM signs outbound mail so receivers can verify it was not "
                             "altered. None of the common selectors resolved (you may use a "
                             "custom selector).",
            recommendation="Publish a DKIM key and sign outbound mail; confirm your selector.",
            classification=AUTH_CLASS))

    # ---- CAA ----
    caa = inherited("CAA")
    if caa is None:
        not_performed("CAA")
    elif caa:
        rows.append(["CAA", "Present", "; ".join(caa)[:120]])
    else:
        rows.append(["CAA", "Missing", "No CAA record"])
        report.findings.append(Finding(
            test_id="caa_missing", title="CAA record missing", severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            risk_description="Without CAA, any Certificate Authority may issue certificates for "
                             "your domain, widening the mis-issuance risk.",
            recommendation="Publish a CAA record naming only the CAs you use.",
            classification=AUTH_CLASS))

    # ---- DNSSEC ----
    dnskey = inherited("DNSKEY")
    if dnskey is None:
        not_performed("DNSSEC")
    elif dnskey:
        rows.append(["DNSSEC", "Enabled", "DNSKEY present"])
    else:
        rows.append(["DNSSEC", "Not enabled", "No DNSKEY record"])
        report.findings.append(Finding(
            test_id="dnssec_missing", title="DNSSEC not enabled", severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            risk_description="Without DNSSEC, DNS responses for your domain are not "
                             "cryptographically signed and can be spoofed via cache poisoning.",
            recommendation="Enable DNSSEC at your DNS provider and add the DS record at your "
                           "registrar.", classification=AUTH_CLASS))

    # ---- MTA-STS ----
    txt = lookup(f"_mta-sts.{domain}", "TXT", t)
    mta = next((r for r in txt or () if _tags(r).get("v", "").lower() == "stsv1"), None)
    if txt is None:
        not_performed("MTA-STS")
    else:
        rows.append(["MTA-STS", "Present" if mta else "Not configured",
                     mta[:100] if mta else "No _mta-sts TXT record"])

    # ---- Zone transfer (AXFR) ----
    zone = domain
    ns_records = lookup(domain, "NS", t)
    if ns_records == () and organisation != domain:
        zone, ns_records = organisation, lookup(organisation, "NS", t)
    nameservers = ns_records or ()
    axfr_open = []
    for ns in nameservers[:4]:
        for ns_ip in resolve(ns.rstrip("."), "A", t)[:1]:
            if _try_axfr(zone, ns_ip, min(t, 6)):
                axfr_open.append(f"{ns.rstrip('.')} ({ns_ip})")
    if axfr_open:
        report.findings.append(Finding(
            test_id="axfr_open", title="DNS zone transfer (AXFR) allowed", severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED, port="53/tcp",
            table=Table(["Nameserver"], [[n] for n in axfr_open]),
            risk_description="An open AXFR lets anyone download your entire DNS zone, exposing "
                             "every hostname and internal record you publish.",
            recommendation="Restrict zone transfers to your secondary nameservers only.",
            classification=Classification(cwe=["CWE-200"])))
        rows.append(["Zone transfer", "OPEN", ", ".join(axfr_open)])
    elif ns_records is None:
        not_performed("Zone transfer")
    elif not nameservers:
        rows.append(["Zone transfer", "Not performed", "No nameservers found"])
    else:
        rows.append(["Zone transfer", "Restricted", "No nameserver allowed AXFR"])

    if failed:
        report.errors.append(f"DNS lookups failed, so these checks were not performed: {', '.join(failed)}.")
    report.sections.append(Section(title="DNS & email records",
                                   table=Table(["Check", "Status", "Detail"], rows)))
    report.stats = [("Nameservers", str(len(nameservers))), ("Checks", str(len(rows)))]
    # "Partial" is not used as a baseline for new-finding alerts.
    return report.finish("Failed" if len(failed) == len(rows) else "Partial" if failed else "Finished")
