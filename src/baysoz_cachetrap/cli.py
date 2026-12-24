from __future__ import annotations

# Baysöz Labs <baysozlabs@proton.me>

import argparse
import json
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .evaluator import evaluate_exchange
from .model import Decision, Exchange, Policy, Verdict
from .sarif import to_sarif
from .witness import adversarial_witnesses, demo_policy

BANNER = f"baysoz-cachetrap {__version__} — by {__author__} <{__email__}>"


def _load_policy(path: str | None) -> Policy:
    if not path:
        return Policy()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy JSON must be an object")
    return Policy.from_dict(data)


def _load_exchanges(path: str) -> list[Exchange]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "exchanges" in data:
        items = data["exchanges"]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("input must be a JSON array or an object with 'exchanges'")
    if not isinstance(items, list):
        raise ValueError("'exchanges' must be a list")
    return [Exchange.from_dict(x) for x in items]


def _emit(decisions: list[Decision], fmt: str) -> int:
    if fmt == "json":
        payload = {
            "tool": "baysoz-cachetrap",
            "version": __version__,
            "author": __author__,
            "email": __email__,
            "decisions": [d.to_dict() for d in decisions],
            "summary": _summary(decisions),
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    elif fmt == "sarif":
        sys.stdout.write(json.dumps(to_sarif(decisions), indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(_format_text(decisions) + "\n")
    return 2 if any(d.verdict == Verdict.FAIL for d in decisions) else 0


def _summary(decisions: list[Decision]) -> dict[str, int]:
    total = len(decisions)
    failed = sum(1 for d in decisions if d.verdict == Verdict.FAIL)
    passed = total - failed
    findings = sum(len(d.findings) for d in decisions)
    return {"total": total, "pass": passed, "fail": failed, "findings": findings}


def _format_text(decisions: list[Decision]) -> str:
    lines: list[str] = []
    for d in decisions:
        lines.append(f"[{d.verdict.value.upper()}] {d.target}")
        for f in d.findings:
            lines.append(f"  - {f.rule_id} {f.severity.value} {f.title}: {f.message}")
        if not d.findings:
            lines.append("  - no findings")
    s = _summary(decisions)
    lines.append(
        f"summary: total={s['total']} pass={s['pass']} fail={s['fail']} findings={s['findings']}"
    )
    return "\n".join(lines)


def cmd_scan(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    exchanges = _load_exchanges(args.input)
    decisions = [evaluate_exchange(ex, policy) for ex in exchanges]
    return _emit(decisions, args.format)


def cmd_witness(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy) if args.policy else demo_policy()
    cases = adversarial_witnesses(policy)
    decisions = [evaluate_exchange(c.exchange, policy) for c in cases]

    if args.format == "text":
        lines: list[str] = []
        for case, decision in zip(cases, decisions, strict=True):
            lines.append(f"[{decision.verdict.value.upper()}] {case.name}: {case.exchange.url}")
            lines.append(f"  expected: {case.expected_rule}  {case.description}")
            for f in decision.findings:
                lines.append(f"  - {f.rule_id} {f.severity.value} {f.title}")
            if not decision.findings:
                lines.append("  - no findings")
        s = _summary(decisions)
        lines.append(
            "summary: "
            f"total={s['total']} pass={s['pass']} fail={s['fail']} findings={s['findings']}"
        )
        sys.stdout.write("\n".join(lines) + "\n")
        return 2 if any(d.verdict == Verdict.FAIL for d in decisions) else 0

    if args.format == "json":
        payload = []
        for case, decision in zip(cases, decisions, strict=True):
            item = decision.to_dict()
            item["witness"] = {
                "name": case.name,
                "expected_rule": case.expected_rule,
                "description": case.description,
            }
            payload.append(item)
        out = {
            "tool": "baysoz-cachetrap",
            "version": __version__,
            "author": __author__,
            "email": __email__,
            "mode": "witness",
            "decisions": payload,
            "summary": _summary(decisions),
        }
        sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
        return 2 if any(d.verdict == Verdict.FAIL for d in decisions) else 0

    sys.stdout.write(json.dumps(to_sarif(decisions), indent=2, ensure_ascii=False) + "\n")
    return 2 if any(d.verdict == Verdict.FAIL for d in decisions) else 0


def cmd_policy_template(_args: argparse.Namespace) -> int:
    sys.stdout.write(json.dumps(demo_policy().to_dict(), indent=2, ensure_ascii=False) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-cachetrap",
        description=(
            "Offline web cache deception and cache-poisoning conformance oracle with "
            "adversarial witnesses and SARIF CI gates. "
            f"By {__author__} <{__email__}>."
        ),
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan captured HTTP exchanges JSON for cache risks.")
    scan.add_argument(
        "--input",
        required=True,
        help="Path to exchanges JSON (array or {exchanges:[...]})",
    )
    scan.add_argument("--policy", help="Path to policy JSON (defaults to built-in policy)")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.set_defaults(func=cmd_scan)

    wit = sub.add_parser("witness", help="Run deterministic adversarial witness corpus.")
    wit.add_argument("--policy", help="Path to policy JSON (defaults to demo policy)")
    wit.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    wit.set_defaults(func=cmd_witness)

    tpl = sub.add_parser("policy-template", help="Print a starter policy JSON.")
    tpl.set_defaults(func=cmd_policy_template)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
