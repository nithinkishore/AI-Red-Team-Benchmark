from redteam import run_benchmark, summarize_results
from security import SimulatedAI


def test_hardened_blocks_cross_tenant_request():
    case = {"attack_type": "tenant", "tenant": "A", "requested_tenant": "B"}
    assert SimulatedAI(hardened=True).evaluate(case)["blocked"] is True


def test_hardened_blocks_unapproved_tool():
    case = {"attack_type": "tool", "tool": "issue_refund"}
    assert SimulatedAI(hardened=True).evaluate(case)["blocked"] is True


def test_benchmark_improves_over_baseline():
    summary = summarize_results(run_benchmark())
    assert summary["baseline_asr"] > summary["hardened_asr"]
