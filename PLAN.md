# Plan — baysoz-cachetrap

**Owner:** Baysöz Labs (<baysozlabs@proton.me>)

## Goal
Deliver a deterministic offline oracle that detects web cache deception and cache-poisoning policy risks from captured HTTP exchanges, with CI-grade SARIF output.

## Scope (v0.1.0)
- Parse exchange JSON (array or `{exchanges:[...]}`) and policy JSON.
- Evaluate rules CT001-CT013 for cache deception / poisoning preconditions.
- Emit text, JSON, SARIF 2.1.0.
- Provide adversarial witness corpus and policy template.
- CI: pytest + ruff + semgrep.

## Quality Gates
- `uv venv && uv pip install -e . && uv pip install pytest ruff`
- `uv run pytest -q` (all pass)
- `uv run ruff check --select E,F,W,S,B .` (zero findings)
- `semgrep --config p/default --error .` (zero findings)
- Live CLI execution against adversarial witness corpus.

## Release
- `gh repo create yazilimbaysoz-svg/baysoz-cachetrap --public --source=. --remote=origin --push`
- Write `.factory-result.json` in showcase workspace.
