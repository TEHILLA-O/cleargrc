"""Scoring and scan orchestration tests."""

from cleargrc.config import load_config
from cleargrc.engine import run_scan, score_frameworks
from cleargrc.seed import seed_demo


def test_score_frameworks_counts_passing_checks():
    results = {
        "policy.expired": {"status": "pass"},
        "policy.unacknowledged": {"status": "pass"},
    }
    scored = score_frameworks(results)
    iso = next(item for item in scored["frameworks"] if item["id"] == "iso27001")
    policy_control = next(item for item in iso["controls"] if item["id"] == "A.5.1")
    assert policy_control["status"] == "pass"


def test_run_scan_local_and_policy(workspace):
    seed_demo()
    summary = run_scan(load_config(), suites=["local", "policy"])
    assert summary["run_id"] >= 1
    assert summary["checks"]
    assert "overall_readiness" in summary
