"""Demo data for local evaluation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cleargrc.config import AppConfig, BackupConfig, GitHubConfig, HttpConfig, write_config
from cleargrc.models import PolicyIn, RiskIn, VendorIn
from cleargrc.storage.db import get_session, init_db
from cleargrc.storage.repository import Repository


def seed_demo(config_path: Path | None = None) -> dict[str, int]:
    init_db()
    now = datetime.now(UTC)
    config = AppConfig(
        organization="Northwind Analytics Ltd",
        repo_path=".",
        github=GitHubConfig(owner="example", repo="cleargrc-demo", org="example", default_branch="main"),
        http=HttpConfig(targets=["https://example.com"], timeout_seconds=10.0),
        backup=BackupConfig(
            enabled=True,
            schedule="0 2 * * *",
            destination="s3://cleargrc-demo-backups/nightly",
            encryption_at_rest=True,
            encryption_algorithm="AES-256-GCM",
        ),
        required_policy_acks=["all-staff"],
    )
    write_config(config, config_path)

    with get_session() as session:
        repo = Repository(session)
        if repo.list_risks() or repo.list_vendors() or repo.list_policies():
            return {
                "risks": len(repo.list_risks()),
                "vendors": len(repo.list_vendors()),
                "policies": len(repo.list_policies()),
            }

        risks = [
            RiskIn(
                title="Unpatched internet-facing services",
                description="Public services may miss critical security updates.",
                category="technical",
                owner="Head of Engineering",
                inherent_likelihood=4,
                inherent_impact=5,
                residual_likelihood=2,
                residual_impact=4,
                treatment="mitigate",
                status="open",
                next_review_at=now + timedelta(days=45),
            ),
            RiskIn(
                title="Supplier processes personal data without a DPA",
                description="A processor may handle UK personal data without contractual safeguards.",
                category="privacy",
                owner="DPO",
                inherent_likelihood=3,
                inherent_impact=5,
                residual_likelihood=3,
                residual_impact=4,
                treatment="mitigate",
                status="open",
                next_review_at=now - timedelta(days=10),
            ),
            RiskIn(
                title="Incomplete joiners-movers-leavers process",
                description="Access may remain after role changes.",
                category="access",
                owner="IT Manager",
                inherent_likelihood=3,
                inherent_impact=4,
                residual_likelihood=2,
                residual_impact=3,
                treatment="mitigate",
                status="open",
                next_review_at=now + timedelta(days=80),
            ),
            RiskIn(
                title="Backup restore not recently tested",
                description="Recovery objectives may not be met during an incident.",
                category="resilience",
                owner="Operations",
                inherent_likelihood=2,
                inherent_impact=5,
                residual_likelihood=2,
                residual_impact=3,
                treatment="mitigate",
                status="open",
                next_review_at=now + timedelta(days=20),
            ),
        ]
        for item in risks:
            repo.create_risk(item)

        vendors = [
            VendorIn(
                name="Cloud Hosting Partner",
                tier="critical",
                dpa_status="signed",
                subprocessors=["cdn-edge", "object-storage"],
                last_review_at=now - timedelta(days=90),
                next_review_at=now + timedelta(days=275),
                contact="security@cloudhost.example",
                notes="Hosts production workloads in UK regions.",
            ),
            VendorIn(
                name="Payroll Bureau",
                tier="high",
                dpa_status="missing",
                subprocessors=["print-fulfilment"],
                last_review_at=now - timedelta(days=400),
                next_review_at=now - timedelta(days=35),
                contact="accounts@payroll.example",
                notes="Processes employee personal data.",
            ),
            VendorIn(
                name="Support Desk SaaS",
                tier="medium",
                dpa_status="signed",
                subprocessors=["email-delivery"],
                last_review_at=now - timedelta(days=200),
                next_review_at=now + timedelta(days=160),
                contact="privacy@supportdesk.example",
            ),
        ]
        for item in vendors:
            repo.create_vendor(item)

        policies = [
            PolicyIn(
                title="Information Security Policy",
                version="3.1",
                owner="CISO",
                review_cycle_days=365,
                last_reviewed_at=now - timedelta(days=80),
                next_review_at=now + timedelta(days=285),
                approval_status="approved",
                body="Defines the organisation's information security objectives and responsibilities.",
                required_acks=["all-staff"],
            ),
            PolicyIn(
                title="Acceptable Use Policy",
                version="2.0",
                owner="IT Manager",
                review_cycle_days=365,
                last_reviewed_at=now - timedelta(days=400),
                next_review_at=now - timedelta(days=35),
                approval_status="approved",
                body="Sets rules for acceptable use of systems, email, and devices.",
                required_acks=["all-staff"],
            ),
            PolicyIn(
                title="Data Protection Policy",
                version="1.4",
                owner="DPO",
                review_cycle_days=365,
                last_reviewed_at=now - timedelta(days=40),
                next_review_at=now + timedelta(days=325),
                approval_status="approved",
                body="Describes how UK GDPR obligations are met.",
                required_acks=["all-staff"],
            ),
            PolicyIn(
                title="Incident Response Plan",
                version="0.9",
                owner="Head of Engineering",
                review_cycle_days=180,
                last_reviewed_at=now - timedelta(days=20),
                next_review_at=now + timedelta(days=160),
                approval_status="draft",
                body="Draft runbook for detecting, containing, and reporting incidents.",
                required_acks=["all-staff"],
            ),
        ]
        created = [repo.create_policy(item) for item in policies]
        repo.acknowledge_policy(created[0].id, "all-staff")
        repo.acknowledge_policy(created[2].id, "all-staff")

        return {"risks": len(risks), "vendors": len(vendors), "policies": len(policies)}
