# baysoz-cachetrap

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-cachetrap/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-cachetrap/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline web cache deception and cache-poisoning conformance oracle with deterministic adversarial witnesses and SARIF CI gates.

Built by **Baysöz Labs** (`baysozlabs@proton.me`).

## Why

Web cache deception (WCD) and cache poisoning are boundary bugs: the application serves a sensitive or input-influenced response, while a CDN/shared cache treats it as cacheable. Scanners can probe live targets, but AppSec teams also need a deterministic, offline gate for captured exchanges, red-team evidence, and CI regression tests.

`baysoz-cachetrap` evaluates HTTP request/response exchange JSON against an explicit policy and reports risky cache semantics:

- sensitive path served with a cacheable static-looking suffix (`/account/profile.css`)
- path confusion markers (`;`, encoded delimiters) on sensitive endpoints
- authenticated responses marked public/cacheable
- `Set-Cookie` on cacheable responses
- missing `Vary` for `Cookie`/`Authorization`
- unkeyed forwarded headers (`X-Forwarded-Host`, etc.) on cacheable responses
- unkeyed query parameters on cacheable responses
- missing anti-cache directives on sensitive endpoints

No network access. No LLM. No external services.

## Install

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-cachetrap.git
cd baysoz-cachetrap
uv venv
uv pip install -e .
```

## Usage

Generate a starter policy:

```bash
baysoz-cachetrap policy-template > policy.json
```

Scan captured exchanges:

```bash
baysoz-cachetrap scan --input exchanges.json --policy policy.json --format text
```

Emit SARIF for CI:

```bash
baysoz-cachetrap scan --input exchanges.json --format sarif > cachetrap.sarif
```

Run the built-in adversarial witness corpus:

```bash
baysoz-cachetrap witness --format text
```

## Input format

`exchanges.json` can be a JSON array or `{"exchanges":[...]}`.

```json
[
  {
    "name": "account-css-confusion",
    "url": "https://app.example.com/account/profile.css",
    "method": "GET",
    "request_headers": {"Cookie": "sessionid=secret"},
    "status_code": 200,
    "response_headers": {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=600"
    }
  }
]
```

## Real CLI output

```text
$ baysoz-cachetrap --version
baysoz-cachetrap 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

$ baysoz-cachetrap --help
usage: baysoz-cachetrap [-h] [--version] {scan,witness,policy-template} ...

Offline web cache deception and cache-poisoning conformance oracle with
adversarial witnesses and SARIF CI gates. By Baysöz Labs
<baysozlabs@proton.me>.

positional arguments:
  {scan,witness,policy-template}
    scan                Scan captured HTTP exchanges JSON for cache risks.
    witness             Run deterministic adversarial witness corpus.
    policy-template     Print a starter policy JSON.

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

$ baysoz-cachetrap scan --input exchanges.json --format text
[FAIL] account-css-confusion
  - CT001 critical Web cache deception surface: Sensitive path is reachable via a cacheable-looking extension and response appears cacheable. An attacker can trick a victim into visiting the crafted URL so a shared cache stores the victim's personalized response.
  - CT003 critical Authenticated response is cacheable by shared caches: Request carries a session cookie but response is cacheable (public/max-age/s-maxage). Shared caches may store and serve user-specific content to other users.
  - CT006 high Sensitive path response is cacheable: A sensitive path returned a cacheable response. Sensitive/dynamic endpoints should return Cache-Control: no-store (or private) to prevent cache deception and data leakage.
  - CT007 medium Cacheable authenticated response missing Vary: Cookie: Response appears cacheable for an authenticated request but does not Vary on Cookie. Caches may serve one user's response to another.
summary: total=1 pass=0 fail=1 findings=4

$ baysoz-cachetrap witness --format text
[FAIL] deceptive_css_suffix_on_account: https://app.example.com/account/profile.css
  expected: CT001  Sensitive account page served as cacheable CSS-looking path (classic web cache deception).
  - CT001 critical Web cache deception surface
  - CT003 critical Authenticated response is cacheable by shared caches
  - CT006 high Sensitive path response is cacheable
  - CT007 medium Cacheable authenticated response missing Vary: Cookie
[FAIL] semicolon_path_confusion: https://app.example.com/settings;foo.js
  expected: CT001  Path parameter/confusion delimiter makes sensitive endpoint look like static JS.
  - CT001 critical Web cache deception surface
  - CT003 critical Authenticated response is cacheable by shared caches
  - CT006 high Sensitive path response is cacheable
  - CT007 medium Cacheable authenticated response missing Vary: Cookie
[FAIL] encoded_delimiter_confusion_no_store_missing: https://app.example.com/billing%00x.png
  expected: CT002  Encoded null-byte delimiter on sensitive path without explicit no-store.
  - CT002 high Path confusion on sensitive endpoint without explicit no-store
  - CT005 medium Sensitive response missing anti-cache directives
[FAIL] authenticated_public_cache: https://api.example.com/dashboard
  expected: CT003  Authenticated dashboard response marked public/cacheable.
  - CT003 critical Authenticated response is cacheable by shared caches
  - CT006 high Sensitive path response is cacheable
  - CT007 medium Cacheable authenticated response missing Vary: Cookie
[FAIL] set_cookie_on_cacheable: https://app.example.com/static/app.js
  expected: CT004  Cacheable static response sets a cookie (session fixation / cache poison risk).
  - CT004 high Set-Cookie on cacheable response
[FAIL] sensitive_missing_no_store: https://app.example.com/profile
  expected: CT005  Sensitive page lacks explicit anti-cache directive.
  - CT005 medium Sensitive response missing anti-cache directives
[FAIL] auth_header_cacheable_missing_vary: https://api.example.com/user/me
  expected: CT008  Authorized response cacheable without Vary: Authorization.
  - CT006 high Sensitive path response is cacheable
  - CT008 medium Cacheable authorized response missing Vary: Authorization
[FAIL] forwarded_host_poison_surface: https://app.example.com/assets/app.js
  expected: CT009  Unkeyed X-Forwarded-Host on cacheable response enables poisoning surface.
  - CT009 high Potential cache poisoning via unkeyed forwarded header
[FAIL] unkeyed_query_poison: https://app.example.com/index.js?utm_source=evil&cb=1
  expected: CT013  Cacheable response with an unkeyed query parameter present.
  - CT013 high Cacheable response with unkeyed query parameter present
summary: total=9 pass=0 fail=9 findings=19
```

## Rules (v0.1.0)

| ID | Severity | Detects |
|---|---|---|
| CT001 | critical | Sensitive path with cache-deception suffix/confusion and cacheable response |
| CT002 | high | Sensitive path confusion marker without explicit no-store/private |
| CT003 | critical/high | Authenticated response cacheable by shared caches |
| CT004 | high | `Set-Cookie` on cacheable response |
| CT005 | medium | Sensitive response missing anti-cache directives |
| CT006 | high | Sensitive path response is cacheable |
| CT007 | medium | Cacheable authenticated response missing `Vary: Cookie` |
| CT008 | medium | Cacheable authorized response missing `Vary: Authorization` |
| CT009 | high | Unkeyed forwarding header on cacheable response (poisoning surface) |
| CT010 | medium | Wildcard CORS on cacheable sensitive response |
| CT011 | medium | Cacheable redirect/error with unkeyed forwarding inputs |
| CT012 | medium | Sensitive response uses `Expires` without `Cache-Control` |
| CT013 | high | Cacheable response with configured unkeyed query parameter |

## Exit codes

- `0`: no failing findings
- `2`: findings detected (CI gate)
- `1`: invalid input / usage error

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md).

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Security

See [`SECURITY.md`](SECURITY.md). Report vulnerabilities to `baysozlabs@proton.me`.

## License

MIT © 2026 Baysöz Labs (`baysozlabs@proton.me`).
