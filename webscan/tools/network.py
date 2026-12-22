"""Network scanner: host discovery across a CIDR/range, then a port sweep."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import itertools
import socket

from webscan.core.models import Confidence, Finding, Table
from webscan.core.toolreport import Section, ToolReport

from .base import ToolOptions, target_host, tool
from .ports import RISKY_EXPOSED, SERVICE_NAMES, parse_ports, ports_error

DISCOVERY_PORTS = [80, 443, 22, 3389, 445, 8080, 21, 25, 3306]
MAX_EXTRA_DISCOVERY = 64


def _hosts(target: str, limit: int) -> list[str]:
    target = target.strip()
    try:
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            return [str(h) for h in itertools.islice(net.hosts(), limit)]
        if "-" in target and target.count(".") == 3:
            base, _, end = target.rpartition(".")
            lo, _, hi = end.partition("-")
            low, high = int(lo), int(hi)
            if not 0 <= low <= high <= 255:
                return []
            return [f"{base}.{i}" for i in range(low, min(high, low + limit - 1) + 1)]
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        try:
            return [socket.gethostbyname(target_host(target))]
        except (OSError, UnicodeError):
            return []


def _alive(host: str, ports: list[int], timeout: float) -> bool:
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=min(timeout, 2.0)):
                return True
        except OSError:
            continue
    return False


@tool(id="network", name="Network Scanner", category="Recon", glyph="🖧", order=35,
      target_hint="IP, hostname, CIDR (10.0.0.0/24) or range (10.0.0.1-50)", active=True,
      description="Discover live hosts across a network range and sweep their common ports.")
def run(target: str, options: ToolOptions) -> ToolReport:
    report = ToolReport(tool="network", tool_name="Network Scanner", target=target)
    error = ports_error(options.ports)
    if error:
        report.errors.append(error)
        return report.finish("Failed")
    limit = options.max_items or 256
    hosts = _hosts(target, limit + 1)
    if len(hosts) > limit:
        hosts = hosts[:limit]
        report.errors.append(f"The target is larger than the {limit}-host limit: only {hosts[0]} to {hosts[-1]} "
                             "were scanned. Raise the item limit or scan the rest separately.")
    if not hosts:
        report.errors.append(f"Could not interpret '{target}' as an IP, host, CIDR or range.")
        return report.finish("Failed")
    report.params = [("Target", target), ("Hosts in scope", str(len(hosts)))]

    ports = parse_ports(options.ports) if options.ports else DISCOVERY_PORTS
    timeout = min(options.timeout, 3.0)

    # A host may have only the requested ports open. A long list would make probing
    # every dead address too slow, so then discovery sticks to the common ports.
    discovery = list(dict.fromkeys(DISCOVERY_PORTS + (ports if len(ports) <= MAX_EXTRA_DISCOVERY else [])))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(30, options.workers)) as pool:
        answered = list(pool.map(lambda h: _alive(h, discovery, timeout), hosts))
    alive = [host for host, up in zip(hosts, answered, strict=True) if up]

    rows: list[list[str]] = []

    def sweep(host: str):
        host_rows = []
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    host_rows.append([host, str(port), SERVICE_NAMES.get(port, "unknown")])
            except OSError:
                continue
        return host_rows

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(20, options.workers)) as pool:
        for host_rows in pool.map(sweep, hosts if len(hosts) == 1 else alive):
            rows.extend(host_rows)
            for _, port_str, _service in host_rows:
                port = int(port_str)
                if port in RISKY_EXPOSED:
                    name, severity = RISKY_EXPOSED[port]
                    report.findings.append(Finding(
                        test_id=f"net_{host_rows[0][0]}_{port}",
                        title=f"{name} exposed on {host_rows[0][0]}:{port}",
                        severity=severity, confidence=Confidence.CONFIRMED, port=f"{port}/tcp",
                        table=Table(columns=["Host", "Port", "Service"], rows=[[host_rows[0][0], port_str, name]]),
                        risk_description=f"{name} is reachable on the network. Exposed datastores "
                                         "and admin services are a common pivot to full compromise.",
                        recommendation="Firewall the port to trusted sources and require authentication.",
                    ))

    if rows and not alive:
        alive = hosts  # a single host is swept even when discovery missed it
    report.sections.append(Section(
        title=f"Live hosts ({len(alive)})",
        intro="No live hosts responded on the discovery ports." if not alive else "",
        table=Table(columns=["Host", "Port", "Service"], rows=rows),
    ))
    report.stats = [("Hosts scanned", str(len(hosts))), ("Live hosts", str(len(alive))),
                    ("Open ports", str(len(rows)))]
    return report.finish()
