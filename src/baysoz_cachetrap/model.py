from __future__ import annotations

# Baysöz Labs <baysozlabs@proton.me>

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(str, Enum):
    PASS = "pass"  # noqa: S105 - enum value, not a password
    FAIL = "fail"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    target: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "target": self.target,
            "evidence": self.evidence,
        }


@dataclass
class Policy:
    # Paths/extensions considered cacheable by CDN/origin cache rules.
    cacheable_extensions: list[str] = field(
        default_factory=lambda: [
            ".css",
            ".js",
            ".jpg",
            ".jpeg",
            ".png",
            ".gif",
            ".svg",
            ".ico",
            ".woff",
            ".woff2",
            ".ttf",
            ".map",
            ".webp",
            ".avif",
        ]
    )
    cacheable_path_prefixes: list[str] = field(default_factory=lambda: ["/static/", "/assets/"])
    # Path prefixes that are sensitive/dynamic and must never be cache-deception cacheable.
    sensitive_path_prefixes: list[str] = field(
        default_factory=lambda: [
            "/account",
            "/profile",
            "/settings",
            "/api",
            "/admin",
            "/dashboard",
            "/user",
            "/billing",
            "/auth",
            "/login",
            "/logout",
            "/oauth",
            "/session",
        ]
    )
    # Cookie names indicating an authenticated session.
    session_cookie_names: list[str] = field(
        default_factory=lambda: [
            "session",
            "sessionid",
            "jsessionid",
            "phpsessid",
            "aspsessionid",
            "auth",
            "token",
            "sid",
            "connect.sid",
            "__host-session",
            "__secure-session",
        ]
    )
    # Headers that MUST be part of cache key (if they influence response).
    required_keyed_headers: list[str] = field(
        default_factory=lambda: ["Authorization", "Cookie", "Accept-Encoding"]
    )
    # Headers known to be unkeyed by default in many CDNs; dangerous if response varies.
    risky_unkeyed_headers: list[str] = field(
        default_factory=lambda: [
            "X-Forwarded-Host",
            "X-Forwarded-Scheme",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Forwarded-Proto",
        ]
    )
    # Query params that are unkeyed (cache key excludes them) - poisoning surface.
    unkeyed_query_params: list[str] = field(default_factory=list)
    # Treat these status codes as cacheable when headers allow.
    cacheable_status_codes: list[int] = field(
        default_factory=lambda: [200, 203, 204, 206, 301, 404]
    )
    # If true, any Set-Cookie on a cacheable response is a finding.
    disallow_set_cookie_on_cacheable: bool = True
    # If true, responses to requests carrying session cookies must not be public-cacheable.
    disallow_authenticated_public_cache: bool = True
    # Max allowed max-age for public responses on sensitive paths (0 means no-store required).
    sensitive_max_age_limit: int = 0

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Policy":
        known = {
            "cacheable_extensions",
            "cacheable_path_prefixes",
            "sensitive_path_prefixes",
            "session_cookie_names",
            "required_keyed_headers",
            "risky_unkeyed_headers",
            "unkeyed_query_params",
            "cacheable_status_codes",
            "disallow_set_cookie_on_cacheable",
            "disallow_authenticated_public_cache",
            "sensitive_max_age_limit",
        }
        unknown = sorted(set(data.keys()) - known)
        if unknown:
            raise ValueError(f"unknown policy keys: {', '.join(unknown)}")
        p = Policy()
        for k, v in data.items():
            setattr(p, k, v)
        p.cacheable_extensions = [str(x).lower() for x in p.cacheable_extensions]
        p.cacheable_path_prefixes = [str(x) for x in p.cacheable_path_prefixes]
        p.sensitive_path_prefixes = [str(x) for x in p.sensitive_path_prefixes]
        p.session_cookie_names = [str(x).lower() for x in p.session_cookie_names]
        p.required_keyed_headers = [str(x) for x in p.required_keyed_headers]
        p.risky_unkeyed_headers = [str(x) for x in p.risky_unkeyed_headers]
        p.unkeyed_query_params = [str(x) for x in p.unkeyed_query_params]
        p.cacheable_status_codes = [int(x) for x in p.cacheable_status_codes]
        p.sensitive_max_age_limit = int(p.sensitive_max_age_limit)
        p.disallow_set_cookie_on_cacheable = bool(p.disallow_set_cookie_on_cacheable)
        p.disallow_authenticated_public_cache = bool(p.disallow_authenticated_public_cache)
        return p

    def to_dict(self) -> dict[str, Any]:
        return {
            "cacheable_extensions": self.cacheable_extensions,
            "cacheable_path_prefixes": self.cacheable_path_prefixes,
            "sensitive_path_prefixes": self.sensitive_path_prefixes,
            "session_cookie_names": self.session_cookie_names,
            "required_keyed_headers": self.required_keyed_headers,
            "risky_unkeyed_headers": self.risky_unkeyed_headers,
            "unkeyed_query_params": self.unkeyed_query_params,
            "cacheable_status_codes": self.cacheable_status_codes,
            "disallow_set_cookie_on_cacheable": self.disallow_set_cookie_on_cacheable,
            "disallow_authenticated_public_cache": self.disallow_authenticated_public_cache,
            "sensitive_max_age_limit": self.sensitive_max_age_limit,
        }


@dataclass
class Exchange:
    """A captured HTTP request/response pair for offline analysis."""

    name: str
    url: str
    method: str = "GET"
    request_headers: dict[str, str] = field(default_factory=dict)
    status_code: int = 200
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body_hint: str = ""  # optional small marker, never full body required

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Exchange":
        known = {
            "name",
            "url",
            "method",
            "request_headers",
            "status_code",
            "response_headers",
            "response_body_hint",
        }
        unknown = sorted(set(data.keys()) - known)
        if unknown:
            raise ValueError(f"unknown exchange keys: {', '.join(unknown)}")
        if "url" not in data:
            raise ValueError("exchange missing required key: url")
        rh = data.get("request_headers", {}) or {}
        sh = data.get("response_headers", {}) or {}
        if not isinstance(rh, dict) or not isinstance(sh, dict):
            raise ValueError("request_headers/response_headers must be objects")
        return Exchange(
            name=str(data.get("name", data["url"])),
            url=str(data["url"]),
            method=str(data.get("method", "GET")).upper(),
            request_headers={str(k): str(v) for k, v in rh.items()},
            status_code=int(data.get("status_code", 200)),
            response_headers={str(k): str(v) for k, v in sh.items()},
            response_body_hint=str(data.get("response_body_hint", "")),
        )


@dataclass
class Decision:
    target: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
        }
