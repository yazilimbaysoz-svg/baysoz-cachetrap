# Security Policy

**Maintainer:** Baysöz Labs (<baysozlabs@proton.me>)

## Scope

`baysoz-cachetrap` is an offline, deterministic oracle. It does not perform network scanning, does not send HTTP requests, and does not execute target payloads. It analyzes captured HTTP exchange JSON and policy files provided by the user.

## Reporting a Vulnerability

Report security issues privately to **baysozlabs@proton.me**.

Please include:
- affected version
- reproduction input (exchange JSON / policy JSON)
- expected vs actual behavior
- impact assessment

We aim to acknowledge reports within 5 business days.

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Security Model Notes

- Inputs are treated as untrusted data.
- Parsing errors are reported as CLI errors (exit code 1), not as silent passes.
- The tool is designed for CI gating (`exit 2` on findings).
- No telemetry, no network calls, no external services.
