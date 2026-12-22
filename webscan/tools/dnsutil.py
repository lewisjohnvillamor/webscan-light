"""DNS lookups over DoH (no extra dependency) with a plain-socket fallback."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from functools import lru_cache

from webscan.core.http import HttpClient

DOH_ENDPOINTS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")
CACHE_SECONDS = 300
CACHE_ENTRIES = 4096
_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28,
          "DNSKEY": 48, "CAA": 257}

_cache: dict[tuple[str, str], tuple[float, tuple[str, ...]]] = {}
_cache_lock = threading.Lock()
_slots = threading.BoundedSemaphore(16)  # the connections one HttpClient keeps open per host


@lru_cache(maxsize=8)
def _client(timeout: float) -> HttpClient:
    return HttpClient(timeout=timeout, user_agent="webscan-light", max_bytes=500_000)


def _doh(endpoint: str, name: str, rtype: str, timeout: float) -> dict | None:
    """One DoH query. None unless the resolver gave a definite answer (found, or no such record)."""
    with _slots:
        resp = _client(timeout).get(endpoint, params={"name": name, "type": rtype},
                                    headers={"Accept": "application/dns-json"})
    if not resp.ok or resp.status_code != 200:
        return None
    try:
        data = json.loads(resp.text)
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("Status") in (0, 3) else None  # 3 = NXDOMAIN


def _value(rtype: str, data: str) -> str:
    if rtype != "TXT":
        return data.strip('"')
    # A TXT record is a list of strings of up to 255 bytes that readers join together.
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return re.sub(r"\\(.)", r"\1", "".join(parts)) if parts else data


def lookup(name: str, rtype: str = "A", timeout: float = 8.0) -> tuple[str, ...] | None:
    """Values of ``name``'s ``rtype`` records: () when there are none, None when the lookup failed."""
    name = name.rstrip(".").lower()
    try:
        version = ipaddress.ip_address(name).version
        return (name,) if rtype == {4: "A", 6: "AAAA"}[version] else ()
    except ValueError:
        pass
    if any(not label or len(label) > 63 for label in name.split(".")):
        return ()

    key = (name, rtype)
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.monotonic() < hit[0]:
            return hit[1]
    values = _query(name, rtype, timeout)
    if values is not None:
        with _cache_lock:
            if len(_cache) >= CACHE_ENTRIES:
                _cache.clear()
            _cache[key] = (time.monotonic() + CACHE_SECONDS, values)
    return values


def _query(name: str, rtype: str, timeout: float) -> tuple[str, ...] | None:
    for endpoint in DOH_ENDPOINTS:
        data = _doh(endpoint, name, rtype, timeout)
        if data is not None:
            # The answer to an A query also lists the CNAMEs followed on the way.
            return tuple(_value(rtype, str(a["data"])) for a in data.get("Answer") or []
                         if isinstance(a, dict) and "data" in a and a.get("type") == _TYPES[rtype])
    if rtype == "A":
        try:
            return tuple(sorted({info[4][0] for info in socket.getaddrinfo(name, None, socket.AF_INET)}))
        except (OSError, UnicodeError):
            return None
    return None


def resolve(name: str, rtype: str = "A", timeout: float = 8.0) -> tuple[str, ...]:
    """Like ``lookup``, for callers that treat a failed lookup as no records."""
    return lookup(name, rtype, timeout) or ()


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def resolves(name: str, timeout: float = 8.0) -> bool:
    return bool(resolve(name, "A", timeout) or resolve(name, "AAAA", timeout)
                or resolve(name, "CNAME", timeout))
