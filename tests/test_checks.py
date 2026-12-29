"""Built-in check suites with mocked GitHub and HTTP."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cleargrc.checks.base import CheckContext
from cleargrc.checks.github import (
    BranchProtectionCheck,
    DependabotCheck,
    RequiredReviewsCheck,
    SecretScanningCheck,
)
from cleargrc.checks.http import CspCheck, FrameOptionsCheck, HstsCheck, HttpsEnforcedCheck, TlsExpiryCheck
from cleargrc.checks.local import BackupEncryptionCheck, EnvSecretLeakCheck, LockfileCheck, SecurityPolicyCheck
from cleargrc.checks.policy import (
    ExpiredPolicyCheck,
    OverdueRiskReviewCheck,
    UnacknowledgedPolicyCheck,
    VendorDpaCheck,
    VendorReviewCheck,
)
from cleargrc.models import CheckStatus, PolicyIn, RiskIn, VendorIn
from cleargrc.storage.db import get_session
from cleargrc.storage.repository import Repository
from tests.fakes import FakeGitHub, FakeHttp, FakeResponse


def _context(config, **kwargs) -> CheckContext:
    return CheckContext(config=config, repo_path=Path(config.repo_path), now=datetime.now(UTC), **kwargs)


def test_github_checks_pass_with_mock(config):
    client = FakeGitHub(
        {
            "/repos/acme/app/branches/main/protection": FakeResponse(
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "enforce_admins": {"enabled": True},
                },
            ),
            "/repos/acme/app": FakeResponse(
                200,
                {
                    "private": True,
                    "security_and_analysis": {
                        "secret_scanning": {"status": "enabled"},
                        "secret_scanning_push_protection": {"status": "enabled"},
                    },
                },
            ),
            "/repos/acme/app/vulnerability-alerts": FakeResponse(204),
        }
    )
    ctx = _context(config, github_client=client)
    assert BranchProtectionCheck().run(ctx).status == CheckStatus.PASS
    assert RequiredReviewsCheck().run(ctx).status == CheckStatus.PASS
    assert SecretScanningCheck().run(ctx).status == CheckStatus.PASS
    assert DependabotCheck().run(ctx).status == CheckStatus.PASS


def test_github_branch_protection_fail(config):
    client = FakeGitHub({"/repos/acme/app/branches/main/protection": FakeResponse(404)})
    result = BranchProtectionCheck().run(_context(config, github_client=client))
    assert result.status == CheckStatus.FAIL
    assert result.evidence_sha256


def test_http_header_checks_with_mock(config):
    http = FakeHttp(
        {
            "http://app.example.test/": FakeResponse(
                301, headers={"location": "https://app.example.test/"}, is_redirect=True
            ),
            "https://app.example.test/": FakeResponse(
                200,
                headers={
                    "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                },
            ),
        }
    )
    ctx = _context(config, http_client=http)
    assert HttpsEnforcedCheck().run(ctx).status == CheckStatus.PASS
    assert HstsCheck().run(ctx).status == CheckStatus.PASS
    assert CspCheck().run(ctx).status == CheckStatus.PASS
    assert FrameOptionsCheck().run(ctx).status == CheckStatus.PASS


def test_http_missing_headers_fail(config):
    http = FakeHttp({"https://app.example.test/": FakeResponse(200, headers={})})
    result = HstsCheck().run(_context(config, http_client=http))
    assert result.status == CheckStatus.FAIL


def test_tls_expiry_warn_and_pass(config):
    ctx = _context(config, http_client=FakeHttp({}))
    future = (datetime.now(UTC) + timedelta(days=90)).isoformat()
    ctx.extras["tls_fetcher"] = lambda hostname: {"not_after": future, "subject": hostname}
    assert TlsExpiryCheck().run(ctx).status == CheckStatus.PASS

    soon = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    ctx.extras["tls_fetcher"] = lambda hostname: {"not_after": soon}
    assert TlsExpiryCheck().run(ctx).status == CheckStatus.WARN


def test_local_checks(config, workspace: Path):
    ctx = _context(config)
    assert SecurityPolicyCheck().run(ctx).status == CheckStatus.PASS
    assert LockfileCheck().run(ctx).status == CheckStatus.PASS
    assert BackupEncryptionCheck().run(ctx).status == CheckStatus.PASS
    assert EnvSecretLeakCheck().run(ctx).status == CheckStatus.PASS

    leak = Path(config.repo_path) / ".env"
    leak.write_text("SECRET_KEY=super-secret-value\n", encoding="utf-8")
    assert EnvSecretLeakCheck().run(ctx).status == CheckStatus.FAIL


def test_policy_vendor_and_risk_checks(config):
    now = datetime.now(UTC)
    with get_session() as session:
        repo = Repository(session)
        policy = repo.create_policy(
            PolicyIn(
                title="InfoSec",
                approval_status="approved",
                next_review_at=now + timedelta(days=30),
                required_acks=["all-staff"],
            )
        )
        repo.acknowledge_policy(policy.id, "all-staff")
        repo.create_risk(RiskIn(title="Outage", next_review_at=now + timedelta(days=10)))
        repo.create_vendor(VendorIn(name="Host", dpa_status="signed", next_review_at=now + timedelta(days=100)))
        ctx = _context(config, repository=repo)
        assert ExpiredPolicyCheck().run(ctx).status == CheckStatus.PASS
        assert UnacknowledgedPolicyCheck().run(ctx).status == CheckStatus.PASS
        assert OverdueRiskReviewCheck().run(ctx).status == CheckStatus.PASS
        assert VendorDpaCheck().run(ctx).status == CheckStatus.PASS
        assert VendorReviewCheck().run(ctx).status == CheckStatus.PASS

        repo.create_vendor(VendorIn(name="Payroll", dpa_status="missing", next_review_at=now - timedelta(days=1)))
        repo.create_policy(PolicyIn(title="Old", approval_status="approved", next_review_at=now - timedelta(days=2)))
        assert VendorDpaCheck().run(ctx).status == CheckStatus.FAIL
        assert VendorReviewCheck().run(ctx).status == CheckStatus.FAIL
        assert ExpiredPolicyCheck().run(ctx).status == CheckStatus.FAIL
        assert UnacknowledgedPolicyCheck().run(ctx).status == CheckStatus.FAIL
