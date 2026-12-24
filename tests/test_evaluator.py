from baysoz_cachetrap.evaluator import evaluate_exchange
from baysoz_cachetrap.model import Exchange, Policy, Verdict


def test_sensitive_cache_deception_detected():
    policy = Policy()
    ex = Exchange(
        name="cd",
        url="https://app.example.com/account/profile.css",
        request_headers={"Cookie": "sessionid=abc"},
        status_code=200,
        response_headers={"Content-Type": "text/html", "Cache-Control": "public, max-age=600"},
    )
    d = evaluate_exchange(ex, policy)
    assert d.verdict == Verdict.FAIL
    assert any(f.rule_id == "CT001" for f in d.findings)


def test_safe_sensitive_no_store_passes():
    policy = Policy()
    ex = Exchange(
        name="safe",
        url="https://app.example.com/account/profile",
        request_headers={"Cookie": "sessionid=abc"},
        status_code=200,
        response_headers={"Content-Type": "text/html", "Cache-Control": "no-store"},
    )
    d = evaluate_exchange(ex, policy)
    # no-store means not cacheable; CT005 should not trigger
    assert d.verdict == Verdict.PASS


def test_authenticated_public_cache_detected():
    policy = Policy()
    ex = Exchange(
        name="auth",
        url="https://app.example.com/dashboard",
        request_headers={"Cookie": "session=abc"},
        status_code=200,
        response_headers={
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=30",
        },
    )
    d = evaluate_exchange(ex, policy)
    ids = {f.rule_id for f in d.findings}
    assert "CT003" in ids
    assert "CT006" in ids


def test_set_cookie_on_cacheable_detected():
    policy = Policy()
    ex = Exchange(
        name="cookie",
        url="https://app.example.com/static/app.js",
        status_code=200,
        response_headers={
            "Cache-Control": "public, max-age=86400",
            "Set-Cookie": "a=b; Path=/",
        },
    )
    d = evaluate_exchange(ex, policy)
    assert any(f.rule_id == "CT004" for f in d.findings)


def test_unkeyed_forwarded_host_detected():
    policy = Policy()
    ex = Exchange(
        name="xfh",
        url="https://app.example.com/assets/app.js",
        request_headers={"X-Forwarded-Host": "evil.example"},
        status_code=200,
        response_headers={
            "Cache-Control": "public, max-age=86400",
            "Content-Type": "text/javascript",
        },
    )
    d = evaluate_exchange(ex, policy)
    assert any(f.rule_id == "CT009" for f in d.findings)


def test_unkeyed_query_param_detected():
    policy = Policy(unkeyed_query_params=["utm_source"])
    ex = Exchange(
        name="q",
        url="https://app.example.com/index.js?utm_source=x",
        status_code=200,
        response_headers={"Cache-Control": "public, max-age=600"},
    )
    d = evaluate_exchange(ex, policy)
    assert any(f.rule_id == "CT013" for f in d.findings)


def test_missing_vary_authorization():
    policy = Policy()
    ex = Exchange(
        name="authz",
        url="https://api.example.com/user/me",
        request_headers={"Authorization": "Bearer t"},
        status_code=200,
        response_headers={"Cache-Control": "max-age=60"},
    )
    d = evaluate_exchange(ex, policy)
    assert any(f.rule_id == "CT008" for f in d.findings)


def test_benign_static_asset_passes():
    policy = Policy()
    ex = Exchange(
        name="static",
        url="https://cdn.example.com/static/app.abc123.js",
        status_code=200,
        response_headers={
            "Cache-Control": "public, max-age=31536000, immutable",
            "Content-Type": "application/javascript",
        },
    )
    d = evaluate_exchange(ex, policy)
    assert d.verdict == Verdict.PASS
