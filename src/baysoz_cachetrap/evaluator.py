from __future__ import annotations

# Baysöz Labs <baysozlabs@proton.me>

from urllib.parse import urlsplit

from .model import Decision, Exchange, Finding, Policy, Severity, Verdict


CACHEABLE_DIRECTIVES = {"public"}
PRIVATE_DIRECTIVES = {"private", "no-store", "no-cache"}


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _get(headers: dict[str, str], name: str) -> str | None:
    # case-insensitive lookup
    lname = name.lower()
    for k, v in headers.items():
        if k.lower() == lname:
            return v
    return None


def _parse_cache_control(value: str | None) -> dict[str, str | bool]:
    out: dict[str, str | bool] = {}
    if not value:
        return out
    for part in value.split(","):
        token = part.strip()
        if not token:
            continue
        if "=" in token:
            k, v = token.split("=", 1)
            out[k.strip().lower()] = v.strip().strip('"')
        else:
            out[token.lower()] = True
    return out


def _has_session_cookie(request_headers: dict[str, str], session_names: list[str]) -> bool:
    cookie = _get(request_headers, "Cookie")
    if not cookie:
        return False
    names = {n.lower() for n in session_names}
    # parse simple cookie pairs
    for chunk in cookie.split(";"):
        if "=" in chunk:
            name = chunk.split("=", 1)[0].strip().lower()
        else:
            name = chunk.strip().lower()
        if not name:
            continue
        if name in names:
            return True
        # allow prefix match for common host-prefixed cookies
        for s in names:
            if name.endswith(s) or name == s:
                return True
    return False


def _path_from_url(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return url


def _is_sensitive_path(path: str, prefixes: list[str]) -> bool:
    p = path.lower()
    for prefix in prefixes:
        pref = prefix.lower()
        if (
            p == pref
            or p.startswith(pref + "/")
            or p.startswith(pref + ".")
            or p.startswith(pref + ";")
        ):
            return True
        # also catch /account.css style confusion where prefix is exact base
        if p.startswith(pref) and len(p) > len(pref) and p[len(pref)] in {".", ";", "%", "/", "?"}:
            return True
    return False


def _has_cacheable_extension(path: str, extensions: list[str]) -> str | None:
    lower = path.lower()
    # handle path confusion delimiters before extension: /account;foo.css or /account%2f..%2f
    # we look for extension token anywhere after last '/' segment as well.
    for ext in extensions:
        e = ext.lower()
        if lower.endswith(e):
            return ext
        # delimiter-based confusion: /profile/abc.css or /profile;.css
        if e in lower and _is_sensitive_path(lower.split(e)[0], [lower.split(e)[0]]):
            pass
        # common deception patterns
        for delim in [";", "%00", "%0a", "%23", "..;", "/..", "////"]:
            if (delim + e.lstrip(".")) in lower or (delim + e) in lower:
                return ext
        # /account/anything.css where base is sensitive
        if lower.rsplit("/", 1)[-1].endswith(e) and lower.count("/") >= 1:
            # flag as extension if it appears as a deceptive suffix on a non-static-looking path
            base = lower[: -len(e)]
            if base.endswith((".", ";", "%2f", "..%2f")) or ";" in base or "%00" in base:
                return ext
    # fallback: detect any known extension present as suffix of last segment
    last = lower.rsplit("/", 1)[-1]
    for ext in extensions:
        if last.endswith(ext.lower()):
            return ext
    return None


def _has_path_confusion_marker(path: str, extensions: list[str]) -> tuple[bool, str]:
    lower = path.lower()
    # encoded slash / delimiter tricks used in WCD
    markers = [
        ";",
        "%3b",
        "%00",
        "%0a",
        "%0d",
        "%23",
        "%2e",
        "..;",
        "%2f..",
        "..%2f",
        "%5c",
        "\\",
    ]
    for ext in extensions:
        e = ext.lower()
        if not lower.endswith(e) and e not in lower:
            continue
        for m in markers:
            if m in lower:
                return True, m
    # /sensitive/..%2fstatic.css style or /sensitive/foo.css
    for ext in extensions:
        e = ext.lower()
        if lower.endswith(e):
            # if path has a sensitive prefix before an extra segment ending with static ext
            # e.g. /account/settings.css
            parts = lower.rsplit("/", 1)
            if len(parts) == 2:
                base, last = parts
                if last.endswith(e) and base:
                    # check if base itself is sensitive (not static)
                    # caller will decide; mark as potential confusion
                    return True, f"suffix:{e}"
    return False, ""


def _looks_cacheable(
    cc: dict[str, str | bool], headers: dict[str, str], status: int, policy: Policy
) -> bool:
    if status not in policy.cacheable_status_codes:
        # 304 etc not in default list but cache-related; treat conservatively
        if status not in {200, 203, 204, 206, 301, 302, 307, 308, 404}:
            return False
    if "no-store" in cc or "private" in cc:
        return False
    if "public" in cc:
        return True
    if "max-age" in cc or "s-maxage" in cc:
        # public cacheability depends on shared cache rules; treat as cacheable risk if not private
        if "no-cache" in cc:
            return False
        return True
    # Legacy Expires without explicit private/no-store.
    expires = _get(headers, "Expires")
    pragma = (_get(headers, "Pragma") or "").lower()
    if expires and "no-cache" not in pragma:
        return True
    return False


def _response_varies_on(headers: dict[str, str], name: str) -> bool:
    vary = _get(headers, "Vary")
    if not vary:
        return False
    parts = [p.strip().lower() for p in vary.split(",")]
    if "*" in parts:
        return True
    return name.lower() in parts


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    target: str,
    **evidence: object,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        message=message,
        target=target,
        evidence=dict(evidence),
    )


def evaluate_exchange(ex: Exchange, policy: Policy) -> Decision:
    findings: list[Finding] = []
    target = ex.name or ex.url
    url = ex.url
    path = _path_from_url(url)
    req = ex.request_headers
    resp = ex.response_headers
    cc = _parse_cache_control(_get(resp, "Cache-Control"))
    status = ex.status_code
    cacheable = _looks_cacheable(cc, resp, status, policy)
    sensitive = _is_sensitive_path(path, policy.sensitive_path_prefixes)
    ext = _has_cacheable_extension(path, policy.cacheable_extensions)
    has_session = _has_session_cookie(req, policy.session_cookie_names)
    confusion, marker = _has_path_confusion_marker(path, policy.cacheable_extensions)

    def add(rule: str, sev: Severity, title: str, msg: str, **ev: object) -> None:
        findings.append(_finding(rule, sev, title, msg, target, url=url, path=path, **ev))

    # CT001: sensitive path with cache deception marker/extension and cacheable response
    if sensitive and ext and cacheable:
        add(
            "CT001",
            Severity.CRITICAL,
            "Web cache deception surface",
            "Sensitive path is reachable via a cacheable-looking extension and response appears "
            "cacheable. An attacker can trick a victim into visiting the crafted URL so a "
            "shared cache stores the victim's personalized response.",
            extension=ext,
            marker=marker or "extension-suffix",
            status_code=status,
            cache_control=_get(resp, "Cache-Control"),
        )
    elif sensitive and confusion and not ("no-store" in cc or "private" in cc):
        add(
            "CT002",
            Severity.HIGH,
            "Path confusion on sensitive endpoint without explicit no-store",
            "Sensitive URL contains a path confusion marker/extension but response does not "
            "explicitly deny storage. This is a common web-cache-deception precondition.",
            marker=marker,
            extension=ext,
            status_code=status,
            cache_control=_get(resp, "Cache-Control"),
        )

    # CT003: authenticated response is publicly cacheable
    if has_session and cacheable and policy.disallow_authenticated_public_cache:
        sev = Severity.CRITICAL if sensitive else Severity.HIGH
        add(
            "CT003",
            sev,
            "Authenticated response is cacheable by shared caches",
            "Request carries a session cookie but response is cacheable "
            "(public/max-age/s-maxage). Shared caches may store and serve "
            "user-specific content to other users.",
            status_code=status,
            cache_control=_get(resp, "Cache-Control"),
            has_session_cookie=True,
        )

    # CT004: Set-Cookie on cacheable response
    if policy.disallow_set_cookie_on_cacheable and cacheable and _get(resp, "Set-Cookie"):
        add(
            "CT004",
            Severity.HIGH,
            "Set-Cookie on cacheable response",
            "Cacheable responses must not set cookies; caches may store or replay session-setting "
            "responses causing session fixation or leakage.",
            status_code=status,
            cache_control=_get(resp, "Cache-Control"),
            set_cookie=_get(resp, "Set-Cookie"),
        )

    # CT005: sensitive endpoint missing explicit no-store/private
    if sensitive and not cacheable:
        # still flag missing explicit protections on sensitive dynamic endpoints
        if not ("no-store" in cc or "private" in cc or "no-cache" in cc):
            add(
                "CT005",
                Severity.MEDIUM,
                "Sensitive response missing anti-cache directives",
                "Sensitive endpoint response lacks explicit Cache-Control no-store/private. "
                "Intermediaries or browser caches may retain sensitive data depending on defaults.",
                status_code=status,
                cache_control=_get(resp, "Cache-Control"),
            )

    # CT006: public cache on sensitive path
    if sensitive and cacheable:
        add(
            "CT006",
            Severity.HIGH,
            "Sensitive path response is cacheable",
            "A sensitive path returned a cacheable response. Sensitive/dynamic endpoints "
            "should return Cache-Control: no-store (or private) to prevent cache "
            "deception and data leakage.",
            status_code=status,
            cache_control=_get(resp, "Cache-Control"),
        )

    # CT007: missing Vary for Authorization/Cookie when response may depend on them
    if cacheable and has_session and not _response_varies_on(resp, "Cookie"):
        # if cacheable and authenticated, missing Vary: Cookie is risky (also covered by CT003)
        # keep as explicit signal for non-public caches / misconfigs
        add(
            "CT007",
            Severity.MEDIUM,
            "Cacheable authenticated response missing Vary: Cookie",
            "Response appears cacheable for an authenticated request but does not Vary on Cookie. "
            "Caches may serve one user's response to another.",
            vary=_get(resp, "Vary"),
        )
    if cacheable and _get(req, "Authorization") and not _response_varies_on(resp, "Authorization"):
        add(
            "CT008",
            Severity.MEDIUM,
            "Cacheable authorized response missing Vary: Authorization",
            "Response appears cacheable for a request with Authorization but does not Vary on "
            "Authorization. This can leak or mix authenticated content.",
            vary=_get(resp, "Vary"),
        )

    # CT009: risky unkeyed header present in request and response cacheable without Vary
    for hdr in policy.risky_unkeyed_headers:
        if _get(req, hdr) and cacheable and not _response_varies_on(resp, hdr):
            add(
                "CT009",
                Severity.HIGH,
                "Potential cache poisoning via unkeyed forwarded header",
                f"Request contains {hdr} and response is cacheable without Vary on {hdr}. "
                "If the origin reflects or uses this header, an attacker may poison the cache.",
                header=hdr,
                header_value=_get(req, hdr),
                vary=_get(resp, "Vary"),
                status_code=status,
            )

    # CT010: CORS wildcard on cacheable response (cache poisoning / data exposure risk)
    acao = _get(resp, "Access-Control-Allow-Origin")
    if acao == "*" and cacheable and sensitive:
        add(
            "CT010",
            Severity.MEDIUM,
            "Wildcard CORS on cacheable sensitive response",
            "Sensitive cacheable response uses Access-Control-Allow-Origin: *. "
            "This increases impact of cache deception/poisoning by making cached content "
            "readable cross-origin.",
            access_control_allow_origin=acao,
        )

    # CT011: s-maxage/public on 3xx/404 can be risky when unkeyed headers present
    if cacheable and status in {301, 302, 307, 308, 404}:
        risky_present = [h for h in policy.risky_unkeyed_headers if _get(req, h)]
        if risky_present:
            add(
                "CT011",
                Severity.MEDIUM,
                "Cacheable error/redirect response with unkeyed inputs",
                "Error or redirect response is cacheable while unkeyed forwarding headers "
                "are present. This can enable cache poisoning of redirects/error bodies.",
                status_code=status,
                risky_headers=risky_present,
                cache_control=_get(resp, "Cache-Control"),
            )

    # CT012: Expires without Cache-Control on sensitive path
    if sensitive and _get(resp, "Expires") and not _get(resp, "Cache-Control"):
        add(
            "CT012",
            Severity.MEDIUM,
            "Sensitive response uses Expires without Cache-Control",
            "Sensitive response relies on Expires without explicit Cache-Control. "
            "Behavior varies across caches and user agents; prefer Cache-Control: no-store.",
            expires=_get(resp, "Expires"),
        )

    # CT013: query-param poisoning surface marker (unkeyed param declared by policy)
    if policy.unkeyed_query_params:
        try:
            qs = urlsplit(url).query
        except ValueError:
            qs = ""
        present = []
        for part in qs.split("&"):
            if not part:
                continue
            name = part.split("=", 1)[0]
            if name in policy.unkeyed_query_params:
                present.append(name)
        if present and cacheable:
            add(
                "CT013",
                Severity.HIGH,
                "Cacheable response with unkeyed query parameter present",
                "Request includes query parameters configured as unkeyed while the response "
                "is cacheable. Unkeyed inputs can be used for cache poisoning if they "
                "influence the response.",
                unkeyed_params=sorted(set(present)),
                vary=_get(resp, "Vary"),
            )

    # dedupe findings by (rule, target, message, evidence key stable)
    seen: set[tuple[str, str, str]] = set()
    uniq: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.target, f.message)
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)

    verdict = Verdict.FAIL if uniq else Verdict.PASS
    return Decision(target=target, verdict=verdict, findings=uniq)
