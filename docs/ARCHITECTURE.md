# Architecture — baysoz-cachetrap

**Product:** baysoz-cachetrap  
**Maintainer:** Baysöz Labs (<baysozlabs@proton.me>)

## Overview

`baysoz-cachetrap` is an offline oracle that evaluates captured HTTP exchanges against a cache-safety policy. It is intentionally pure/deterministic: same input + same policy => same findings.

```
exchanges.json + policy.json
          |
          v
      cli.py  (argparse, I/O, formats)
          |
          v
    evaluator.py  (rules / decision engine)
       |      \
       |       -> canonical/path + header parsing helpers
       v
    model.py  (Policy, Exchange, Finding, Decision, enums)
          |
          +--> sarif.py  (SARIF 2.1.0)
          +--> witness.py (deterministic adversarial corpus)
```

## Modules

- `model.py`: typed dataclasses and enums. Policy validation rejects unknown keys to prevent silent misconfiguration.
- `evaluator.py`: pure evaluation logic. Produces `Decision` with `Finding`s. Rules are deterministic and evidence-carrying.
- `witness.py`: built-in adversarial exchange corpus mapped to expected rule IDs. Used for red-team demos and self-proof.
- `sarif.py`: maps findings to SARIF 2.1.0 with stable rule metadata.
- `cli.py`: `scan`, `witness`, `policy-template` commands; text/json/sarif output; CI exit codes.

## Data Model

### Exchange (input)
Minimal captured HTTP pair:
- `name`, `url`, `method`
- `request_headers` (dict)
- `status_code`
- `response_headers` (dict)
- optional `response_body_hint` (not required; never stored beyond evidence selection)

### Policy (input)
Controls what is considered cacheable/sensitive/risky:
- cacheable extensions/prefixes
- sensitive path prefixes
- session cookie names
- required keyed headers / risky unkeyed headers
- unkeyed query params (known cache-key exclusions)
- safety toggles (set-cookie on cacheable, authenticated public cache, etc.)

## Rule Families

- **CT001-CT002**: Web cache deception / path confusion on sensitive paths.
- **CT003-CT006**: Cacheability of sensitive/authenticated responses, missing anti-cache directives.
- **CT007-CT008**: Missing `Vary` for Cookie/Authorization on cacheable responses.
- **CT009-CT013**: Cache-poisoning surfaces (unkeyed forwarded headers, wildcard CORS on cacheable sensitive response, cacheable redirect/error with unkeyed inputs, Expires-only sensitive response, unkeyed query params).

## Exit Codes

- `0`: no failing findings
- `2`: one or more failing findings (CI gate)
- `1`: usage/input/parsing error

## Security / Trust Boundaries

- No network I/O.
- No shelling out.
- JSON inputs parsed with stdlib `json`; schema validated by explicit key allowlists.
- No secrets stored; tool only reports evidence present in supplied exchanges.

## Extensibility

Future rules can be added by:
1. extending `Policy` (with backward-safe defaults),
2. adding a rule in `evaluator.py`,
3. adding rule metadata in `sarif.py`,
4. adding a witness case in `witness.py`,
5. adding tests.
