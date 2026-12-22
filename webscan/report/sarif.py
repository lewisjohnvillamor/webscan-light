"""SARIF 2.1.0 output, for GitHub code scanning and other CI consumers."""
from __future__ import annotations

import json
from pathlib import Path

from webscan import __version__
from webscan.core.models import Finding, ScanResult, Severity
from webscan.core.registry import get_check, load_checks

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "warning",
    Severity.INFO: "note",
}


def render(result: ScanResult) -> str:
    load_checks()
    by_rule: dict[str, list[Finding]] = {}
    for finding in result.sorted_findings:
        by_rule.setdefault(finding.test_id, []).append(finding)
    rules = [_rule(rule_id, findings) for rule_id, findings in by_rule.items()]

    results = []
    for finding in result.sorted_findings:
        message = f"{finding.title} ({finding.severity.label})"
        if finding.risk_description and not _same_help(by_rule[finding.test_id]):
            message += f"\n\n{finding.risk_description}"
        results.append({
            "ruleId": finding.test_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": result.target},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {"confidence": finding.confidence.value, "port": finding.port},
        })

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "webscan-light",
                "version": __version__,
                "informationUri": "https://github.com/lewisjohnvillamor/webscan-light",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def _same_help(findings: list[Finding]) -> bool:
    return len({_help_markdown(f) for f in findings}) == 1


def _rule(rule_id: str, findings: list[Finding]) -> dict:
    """One rule for every finding of a check (e.g. one per vulnerable product).

    It is named after the check rather than any one finding, and carries help
    text only when that text holds for all of them.
    """
    spec = get_check(rule_id)
    name = spec.description if spec else findings[0].title
    shared = findings[0] if _same_help(findings) else None
    tags = [tag for f in findings for tag in f.classification.cwe + f.classification.owasp_2021]
    score = max(f.classification.cvss_v3 or _proxy_score(f.severity) for f in findings)
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": (shared.risk_description if shared else "") or name},
        "help": {
            "text": (shared.recommendation if shared else "") or name,
            "markdown": (_help_markdown(shared) if shared else "") or name,
        },
        "properties": {
            "tags": list(dict.fromkeys(tags)),  # SARIF requires unique tags
            "security-severity": str(score),
        },
    }


def _proxy_score(severity: Severity) -> float:
    return {Severity.CRITICAL: 9.5, Severity.HIGH: 7.5, Severity.MEDIUM: 5.0,
            Severity.LOW: 3.0, Severity.INFO: 0.0}[severity]


def _help_markdown(finding) -> str:
    parts = []
    if finding.risk_description:
        parts.append(f"**Risk**\n\n{finding.risk_description}")
    if finding.recommendation:
        parts.append(f"**Recommendation**\n\n{finding.recommendation}")
    if finding.references:
        parts.append("**References**\n\n" + "\n".join(f"- {r}" for r in finding.references))
    return "\n\n".join(parts)


def write(result: ScanResult, path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(result), encoding="utf-8")
    return output
