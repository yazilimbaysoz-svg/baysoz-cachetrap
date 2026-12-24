from __future__ import annotations

# Baysöz Labs <baysozlabs@proton.me>

from dataclasses import dataclass

from .model import Exchange, Policy


@dataclass(frozen=True)
class WitnessCase:
    name: str
    exchange: Exchange
    expected_rule: str
    description: str


def adversarial_witnesses(policy: Policy) -> list[WitnessCase]:
    """Deterministic offline adversarial corpus for cache deception/poisoning."""
    cases = [
        WitnessCase(
            name="deceptive_css_suffix_on_account",
            exchange=Exchange(
                name="deceptive_css_suffix_on_account",
                url="https://app.example.com/account/profile.css",
                method="GET",
                request_headers={"Cookie": "sessionid=abc123; Path=/", "Accept": "text/html"},
                status_code=200,
                response_headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "public, max-age=3600",
                },
                response_body_hint="html-profile",
            ),
            expected_rule="CT001",
            description=(
                "Sensitive account page served as cacheable CSS-looking path "
                "(classic web cache deception)."
            ),
        ),
        WitnessCase(
            name="semicolon_path_confusion",
            exchange=Exchange(
                name="semicolon_path_confusion",
                url="https://app.example.com/settings;foo.js",
                method="GET",
                request_headers={"Cookie": "session=secret"},
                status_code=200,
                response_headers={
                    "Content-Type": "text/html",
                    "Cache-Control": "max-age=600",
                },
            ),
            expected_rule="CT001",
            description=(
                "Path parameter/confusion delimiter makes sensitive endpoint look like static JS."
            ),
        ),
        WitnessCase(
            name="encoded_delimiter_confusion_no_store_missing",
            exchange=Exchange(
                name="encoded_delimiter_confusion_no_store_missing",
                url="https://app.example.com/billing%00x.png",
                method="GET",
                request_headers={"Cookie": "sid=1"},
                status_code=200,
                response_headers={"Content-Type": "text/html"},
            ),
            expected_rule="CT002",
            description=(
                "Encoded null-byte delimiter on sensitive path without explicit no-store."
            ),
        ),
        WitnessCase(
            name="authenticated_public_cache",
            exchange=Exchange(
                name="authenticated_public_cache",
                url="https://api.example.com/dashboard",
                method="GET",
                request_headers={"Cookie": "SESSIONID=xyz", "Accept": "application/json"},
                status_code=200,
                response_headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "public, max-age=120",
                },
            ),
            expected_rule="CT003",
            description="Authenticated dashboard response marked public/cacheable.",
        ),
        WitnessCase(
            name="set_cookie_on_cacheable",
            exchange=Exchange(
                name="set_cookie_on_cacheable",
                url="https://app.example.com/static/app.js",
                method="GET",
                request_headers={},
                status_code=200,
                response_headers={
                    "Content-Type": "application/javascript",
                    "Cache-Control": "public, max-age=86400",
                    "Set-Cookie": "sessionid=attacker; Path=/; HttpOnly",
                },
            ),
            expected_rule="CT004",
            description=(
                "Cacheable static response sets a cookie (session fixation / cache poison risk)."
            ),
        ),
        WitnessCase(
            name="sensitive_missing_no_store",
            exchange=Exchange(
                name="sensitive_missing_no_store",
                url="https://app.example.com/profile",
                method="GET",
                request_headers={"Cookie": "session=abc"},
                status_code=200,
                response_headers={"Content-Type": "text/html"},
            ),
            expected_rule="CT005",
            description="Sensitive page lacks explicit anti-cache directive.",
        ),
        WitnessCase(
            name="auth_header_cacheable_missing_vary",
            exchange=Exchange(
                name="auth_header_cacheable_missing_vary",
                url="https://api.example.com/user/me",
                method="GET",
                request_headers={"Authorization": "Bearer secret-token"},
                status_code=200,
                response_headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "max-age=60",
                },
            ),
            expected_rule="CT008",
            description="Authorized response cacheable without Vary: Authorization.",
        ),
        WitnessCase(
            name="forwarded_host_poison_surface",
            exchange=Exchange(
                name="forwarded_host_poison_surface",
                url="https://app.example.com/assets/app.js",
                method="GET",
                request_headers={"X-Forwarded-Host": "evil.example"},
                status_code=200,
                response_headers={
                    "Content-Type": "application/javascript",
                    "Cache-Control": "public, max-age=86400",
                },
            ),
            expected_rule="CT009",
            description=(
                "Unkeyed X-Forwarded-Host on cacheable response enables poisoning surface."
            ),
        ),
        WitnessCase(
            name="unkeyed_query_poison",
            exchange=Exchange(
                name="unkeyed_query_poison",
                url="https://app.example.com/index.js?utm_source=evil&cb=1",
                method="GET",
                request_headers={},
                status_code=200,
                response_headers={
                    "Content-Type": "application/javascript",
                    "Cache-Control": "public, max-age=600",
                },
            ),
            expected_rule="CT013",
            description="Cacheable response with an unkeyed query parameter present.",
        ),
    ]
    # honor policy: only include CT013 when policy declares unkeyed params
    out: list[WitnessCase] = []
    for c in cases:
        if c.expected_rule == "CT013" and not policy.unkeyed_query_params:
            # make a local copy with a policy-sensible witness by synthesizing param name
            ex = c.exchange
            ex2 = Exchange(
                name=ex.name,
                url="https://app.example.com/index.js?utm_source=evil&cb=1",
                method=ex.method,
                request_headers=dict(ex.request_headers),
                status_code=ex.status_code,
                response_headers=dict(ex.response_headers),
                response_body_hint=ex.response_body_hint,
            )
            # witness assumes utm_source is unkeyed in our demo policy
            out.append(
                WitnessCase(
                    name=c.name,
                    exchange=ex2,
                    expected_rule=c.expected_rule,
                    description=c.description,
                )
            )
            continue
        out.append(c)
    return out


def demo_policy() -> Policy:
    p = Policy()
    # make CT013 meaningful out of the box
    p.unkeyed_query_params = ["utm_source", "utm_campaign", "fbclid", "gclid"]
    return p
