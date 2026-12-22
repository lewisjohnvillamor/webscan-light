"""OSV.dev client — free, keyless vulnerability data for open-source packages."""
from __future__ import annotations

import json
import math

import requests

from webscan.core.models import Severity

from . import cache

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"


class OSV:
    def __init__(self, offline: bool = False, timeout: float = 20.0) -> None:
        self.offline = offline
        self.timeout = timeout
        self.session = requests.Session()
        self.errors: list[str] = []

    def query(self, deps: list[dict]) -> dict[tuple, list[str]]:
        """Map (ecosystem,name,version) -> [vuln ids]. Cached per package."""
        result: dict[tuple, list[str]] = {}
        pending: list[dict] = []
        for dep in deps:
            key = (dep["ecosystem"], dep["name"], dep["version"])
            cached = cache.get("osv", "|".join(key), max_age=cache.max_age(self.offline))
            if cached is not None:
                result[key] = cached
            else:
                pending.append(dep)
        if pending and not self.offline:
            for start in range(0, len(pending), 100):
                batch = pending[start:start + 100]
                queries = [{"package": {"ecosystem": d["ecosystem"], "name": d["name"]},
                            "version": d["version"]} for d in batch]
                try:
                    resp = self.session.post(BATCH_URL, json={"queries": queries},
                                             timeout=self.timeout)
                    resp.raise_for_status()
                    results = resp.json().get("results", [])
                except (requests.RequestException, json.JSONDecodeError) as exc:
                    self.errors.append(f"OSV query failed: {type(exc).__name__}")
                    break
                for dep, res in zip(batch, results, strict=False):
                    key = (dep["ecosystem"], dep["name"], dep["version"])
                    ids = [v["id"] for v in (res.get("vulns") or [])]
                    result[key] = ids
                    cache.put("osv", "|".join(key), ids)
        return result

    def details(self, vuln_id: str) -> dict:
        cached = cache.get("osv_details", vuln_id, max_age=cache.max_age(self.offline, cache.DAY * 7))
        if cached is not None:
            return cached
        if self.offline:
            return {}
        try:
            resp = self.session.get(VULN_URL + vuln_id, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
        except (requests.RequestException, json.JSONDecodeError):
            return {}
        summary = {
            "id": vuln_id,
            "summary": data.get("summary") or (data.get("details") or "")[:140],
            "severity": _severity(data),
            "aliases": data.get("aliases", []),
            "fixed": _fixed_version(data),
        }
        cache.put("osv_details", vuln_id, summary)
        return summary


def _severity(data: dict) -> str:
    spec = (data.get("database_specific") or {}).get("severity")
    if spec:
        return str(spec).upper()
    for entry in data.get("affected", []):
        s = (entry.get("database_specific") or {}).get("severity")
        if s:
            return str(s).upper()
    for entry in data.get("severity", []):
        score = _cvss3_base_score(str(entry.get("score", "")))
        if score:
            return Severity.from_cvss(score).name
    return "UNKNOWN"


_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _cvss3_base_score(vector: str) -> float | None:
    """Base score of a CVSS v3.x vector (OSV publishes vectors, not scores)."""
    if not vector.startswith("CVSS:3"):
        return None
    metrics = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    try:
        changed = metrics["S"] == "C"
        impact_weights = _CVSS3_WEIGHTS["C"]
        iss = 1 - math.prod(1 - impact_weights[metrics[name]] for name in ("C", "I", "A"))
        exploitability = (8.22 * _CVSS3_PRIVILEGES[metrics["S"]][metrics["PR"]]
                          * math.prod(_CVSS3_WEIGHTS[name][metrics[name]] for name in ("AV", "AC", "UI")))
    except KeyError:
        return None
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = min((1.08 if changed else 1.0) * (impact + exploitability), 10.0)
    # The specification's Roundup(): one decimal, immune to float noise.
    scaled = round(total * 100_000)
    return scaled / 100_000 if scaled % 10_000 == 0 else (scaled // 10_000 + 1) / 10


def _fixed_version(data: dict) -> str:
    """Every release that fixes the first affected package, e.g. "3.2.13, 4.0.4".

    Projects fix several branches at once and we don't know which one is
    installed. GIT ranges hold commit hashes, which nobody can upgrade to.
    """
    affected = data.get("affected", [])
    package = affected[0].get("package") if affected else None
    fixed = [
        event["fixed"]
        for entry in affected if entry.get("package") == package
        for rng in entry.get("ranges", []) if rng.get("type") != "GIT"
        for event in rng.get("events", []) if "fixed" in event
    ]
    return ", ".join(dict.fromkeys(fixed))
