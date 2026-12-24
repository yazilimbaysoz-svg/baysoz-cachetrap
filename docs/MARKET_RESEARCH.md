# Market Research — baysoz-cachetrap

**Author:** Baysöz Labs (<baysozlabs@proton.me>)  
**Date:** 2026-12-24  
**Domain:** `appsec-redteam` / web cache deception & cache-poisoning conformance

## Problem

Web Cache Deception (WCD) and cache-poisoning bugs remain high-impact and recurring because they sit at a boundary between application routing and CDN/cache behavior. A sensitive endpoint like `/account` becomes exploitable when:

- a path confusion trick makes a cache treat it as a static asset (`/account.css`, `/account;.js`, encoded delimiters),
- the response is cacheable (`public`, `max-age`, `s-maxage`, or legacy cache headers),
- and the response contains user-specific data or session-bound behavior.

These issues are configuration- and semantics-driven. They survive WAFs, pass schema validation, and often evade DAST because the exploit requires a cache topology + response policy mismatch.

## Existing Landscape (observed)

### Offensive scanners (active / noisy)
- **Web-Cache-Vulnerability-Scanner (Hackmanit, Go, ~1.2k stars)**: active scanner for cache poisoning. Strong for live probing, but it is an attack tool; it does not provide a deterministic offline policy oracle for CI gates on captured exchanges.
- **Burp extensions (Web-Cache-Scanner / WCD scanner, Java)**: interactive/manual workflow, not a reproducible CI artifact.
- **Small WCD scripts (Python/JS, 0-2 stars)**: mostly URL-mutation probes with little policy model, no SARIF, no deterministic witness corpus, no conformance schema.

### Baysöz Labs existing portfolio
The existing Baysöz Labs repos cover SSRF URL policy (`baysoz-ssrfbound`), redirect allowlists (`baysoz-redirbound`), CORS/origin trust (`baysoz-originbound`), Host/Forwarded trust (`baysoz-hostcanon`), authz matrices (`baysoz-authzgate`), etc. None provide an offline cache-deception/cache-poisoning response-policy oracle over HTTP exchanges.

## Gap

Red teams and AppSec teams need a **deterministic, offline, CI-gatable** oracle that can answer:

1. "Would this captured response be dangerously cacheable?"
2. "Does this exchange show a web-cache-deception precondition (sensitive path + cacheable extension/confusion + cacheable response)?"
3. "Are unkeyed inputs present on a cacheable response (poisoning surface)?"
4. "Can we lock this down as a regression gate with SARIF evidence?"

This is different from active scanning: it fits PR gates, incident postmortem regression tests, proxy-capture review, and red-team evidence packs.

## Product Decision

Build `baysoz-cachetrap`: an offline Python 3.13 CLI/library that evaluates HTTP request/response exchange JSON against an explicit cache-safety policy.

### Why this is needed now (2026-2027)
- CDN/header complexity keeps increasing (edge caches, stale-while-revalidate, layered proxies).
- WCD remains a common bug bounty and pentest finding class (path normalization discrepancies).
- Security programs need policy-as-code gates that run without network access and without leaking traffic to third-party services.
- AI-assisted codegen increases the rate of "forgot Cache-Control: no-store" regressions on sensitive endpoints.

### Non-goals
- No live HTTP probing/scanning.
- No crawler.
- No LLM.
- No heavy services.

## Target Users

- Red teams producing deterministic exploitability evidence.
- AppSec engineers adding regression gates for cache/CDN findings.
- Platform teams validating CDN/origin cache contracts in CI.

## Differentiation

- Offline and deterministic (safe for CI).
- Explicit policy JSON with stable rule IDs.
- Adversarial witness corpus (`witness` command) proving detection behavior.
- SARIF 2.1.0 output for code scanning / CI annotation.
- Zero runtime dependencies.
