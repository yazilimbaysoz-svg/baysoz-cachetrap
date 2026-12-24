from __future__ import annotations

from typing import Any

from . import __version__
from .model import Decision, Severity

_SEVERITY_TO_SARIF = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_RULE_META: dict[str, tuple[str, str]] = {
    "CT001": (
        "Web cache deception surface",
        "Sensitive endpoint is reachable via a cacheable-looking path and returns a cacheable "
        "response.",
    ),
    "CT002": (
        "Path confusion on sensitive endpoint",
        "Sensitive endpoint uses path confusion markers without explicit no-store.",
    ),
    "CT003": (
        "Authenticated response is cacheable",
        "Authenticated responses must not be publicly cacheable.",
    ),
    "CT004": (
        "Set-Cookie on cacheable response",
        "Cacheable responses must not set cookies.",
    ),
    "CT005": (
        "Sensitive response missing anti-cache directives",
        "Sensitive responses should explicitly disable caching.",
    ),
    "CT006": (
        "Sensitive path response is cacheable",
        "Sensitive dynamic endpoints must not be cacheable.",
    ),
    "CT007": (
        "Cacheable authenticated response missing Vary: Cookie",
        "Cacheable authenticated responses must vary on Cookie.",
    ),
    "CT008": (
        "Cacheable authorized response missing Vary: Authorization",
        "Cacheable authorized responses must vary on Authorization.",
    ),
    "CT009": (
        "Potential cache poisoning via unkeyed forwarded header",
        "Unkeyed forwarded headers on cacheable responses create poisoning surfaces.",
    ),
    "CT010": (
        "Wildcard CORS on cacheable sensitive response",
        "Wildcard CORS increases cache deception/poisoning impact.",
    ),
    "CT011": (
        "Cacheable error/redirect response with unkeyed inputs",
        "Cacheable redirects/errors with unkeyed inputs can be poisoned.",
    ),
    "CT012": (
        "Sensitive response uses Expires without Cache-Control",
        "Prefer explicit Cache-Control on sensitive responses.",
    ),
    "CT013": (
        "Cacheable response with unkeyed query parameter present",
        "Unkeyed query parameters can poison cached responses.",
    ),
}


def to_sarif(decisions: list[Decision]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for d in decisions:
        for f in d.findings:
            meta = _RULE_META.get(f.rule_id, (f.title, f.message))
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id,
                    "shortDescription": {"text": meta[0]},
                    "fullDescription": {"text": meta[1]},
                    "defaultConfiguration": {
                        "level": _SEVERITY_TO_SARIF.get(f.severity, "warning")
                    },
                    "properties": {"security-severity": _security_severity(f.severity)},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SEVERITY_TO_SARIF.get(f.severity, "warning"),
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {"artifactLocation": {"uri": "http-exchange"}},
                            "logicalLocations": [{"kind": "url", "name": d.target}],
                        }
                    ],
                    "properties": {
                        "target": d.target,
                        "severity": f.severity.value,
                        "evidence": f.evidence,
                    },
                }
            )

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-cachetrap",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-cachetrap",
                        "organization": "Baysöz Labs",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }


def _security_severity(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "9.1",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "2.5",
        Severity.INFO: "0.0",
    }[sev]
