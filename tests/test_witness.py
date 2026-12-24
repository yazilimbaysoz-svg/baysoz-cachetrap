from baysoz_cachetrap.evaluator import evaluate_exchange
from baysoz_cachetrap.witness import adversarial_witnesses, demo_policy


def test_witness_cases_are_detected():
    policy = demo_policy()
    cases = adversarial_witnesses(policy)
    assert len(cases) >= 8
    for case in cases:
        d = evaluate_exchange(case.exchange, policy)
        ids = {f.rule_id for f in d.findings}
        assert case.expected_rule in ids, (case.name, ids)
