"""Policy lifecycle, risk review, and vendor assurance checks."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.models import CheckResult, CheckStatus


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _repo(context: CheckContext):
    if context.repository is None:
        raise RuntimeError("Policy checks require a repository/session")
    return context.repository


class ExpiredPolicyCheck(BaseCheck):
    id = "policy.expired"
    title = "Policies within review date"
    description = "Flags policies whose next review date has passed or that are still drafts."
    suite = "policy"

    def run(self, context: CheckContext) -> CheckResult:
        policies = _repo(context).list_policies()
        expired = []
        drafts = []
        for policy in policies:
            nxt = _aware(policy.next_review_at)
            if policy.approval_status != "approved":
                drafts.append({"id": policy.id, "title": policy.title, "status": policy.approval_status})
            if nxt is None or nxt < context.now:
                expired.append(
                    {
                        "id": policy.id,
                        "title": policy.title,
                        "next_review_at": nxt.isoformat() if nxt else None,
                    }
                )
        evidence = {"policy_count": len(policies), "expired": expired, "unapproved": drafts}
        if not policies:
            return self.result(
                CheckStatus.FAIL,
                "No policies are recorded.",
                evidence=evidence,
                remediation="Create approved policies with owners and review dates.",
                timestamp=context.now,
            )
        if expired or drafts:
            return self.result(
                CheckStatus.FAIL,
                "One or more policies are expired or not approved.",
                evidence=evidence,
                remediation="Review, approve, and republish overdue policies.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "All recorded policies are approved and within their review date.",
            evidence=evidence,
            timestamp=context.now,
        )


class UnacknowledgedPolicyCheck(BaseCheck):
    id = "policy.unacknowledged"
    title = "Required policy acknowledgements"
    description = "Flags approved policies that are missing required acknowledgements."
    suite = "policy"

    def run(self, context: CheckContext) -> CheckResult:
        repo = _repo(context)
        missing = []
        for policy in repo.list_policies():
            if policy.approval_status != "approved":
                continue
            required = json.loads(policy.required_acks_json or "[]") or context.config.required_policy_acks
            present = {ack.person for ack in policy.acknowledgements}
            outstanding = [name for name in required if name not in present]
            if outstanding:
                missing.append({"id": policy.id, "title": policy.title, "missing": outstanding})
        evidence = {"missing": missing}
        if missing:
            return self.result(
                CheckStatus.FAIL,
                "Approved policies are missing required acknowledgements.",
                evidence=evidence,
                remediation="Collect acknowledgements from the required audience and record them.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Required policy acknowledgements are present.",
            evidence=evidence,
            timestamp=context.now,
        )


class OverdueRiskReviewCheck(BaseCheck):
    id = "policy.overdue_risk_reviews"
    title = "Risk reviews up to date"
    description = "Flags open risks whose next review date is missing or overdue."
    suite = "policy"

    def run(self, context: CheckContext) -> CheckResult:
        overdue = []
        risks = _repo(context).list_risks()
        for risk in risks:
            if risk.status in {"closed", "accepted"}:
                continue
            nxt = _aware(risk.next_review_at)
            if nxt is None or nxt < context.now:
                overdue.append(
                    {
                        "id": risk.id,
                        "title": risk.title,
                        "next_review_at": nxt.isoformat() if nxt else None,
                    }
                )
        evidence = {"risk_count": len(risks), "overdue": overdue}
        if not risks:
            return self.result(
                CheckStatus.WARN,
                "The risk register is empty.",
                evidence=evidence,
                remediation="Record information security risks with owners and review dates.",
                timestamp=context.now,
            )
        if overdue:
            return self.result(
                CheckStatus.FAIL,
                "One or more risk reviews are overdue.",
                evidence=evidence,
                remediation="Review overdue risks and set the next review date.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Open risks have current review dates.",
            evidence=evidence,
            timestamp=context.now,
        )


class VendorDpaCheck(BaseCheck):
    id = "policy.vendor_dpa"
    title = "Vendor DPAs in place"
    description = "Flags third parties that process data without a signed DPA."
    suite = "policy"

    def run(self, context: CheckContext) -> CheckResult:
        missing = []
        vendors = _repo(context).list_vendors()
        for vendor in vendors:
            if vendor.dpa_status not in {"signed", "in_place"}:
                missing.append({"id": vendor.id, "name": vendor.name, "dpa_status": vendor.dpa_status})
        evidence = {"vendor_count": len(vendors), "missing_dpa": missing}
        if not vendors:
            return self.result(
                CheckStatus.WARN,
                "No vendors are recorded.",
                evidence=evidence,
                remediation="Inventory third parties and record DPA status.",
                timestamp=context.now,
            )
        if missing:
            return self.result(
                CheckStatus.FAIL,
                "One or more vendors are missing a DPA.",
                evidence=evidence,
                remediation="Execute a data processing agreement before sharing personal data.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Recorded vendors have a DPA in place.",
            evidence=evidence,
            timestamp=context.now,
        )


class VendorReviewCheck(BaseCheck):
    id = "policy.vendor_annual_review"
    title = "Vendor security reviews current"
    description = "Flags vendors whose annual security review is missing or overdue."
    suite = "policy"

    def run(self, context: CheckContext) -> CheckResult:
        overdue = []
        vendors = _repo(context).list_vendors()
        for vendor in vendors:
            nxt = _aware(vendor.next_review_at)
            if nxt is None or nxt < context.now:
                overdue.append(
                    {
                        "id": vendor.id,
                        "name": vendor.name,
                        "next_review_at": nxt.isoformat() if nxt else None,
                    }
                )
        evidence = {"vendor_count": len(vendors), "overdue": overdue}
        if not vendors:
            return self.result(
                CheckStatus.WARN,
                "No vendors are recorded.",
                evidence=evidence,
                remediation="Inventory third parties and schedule annual security reviews.",
                timestamp=context.now,
            )
        if overdue:
            return self.result(
                CheckStatus.FAIL,
                "One or more vendor security reviews are overdue.",
                evidence=evidence,
                remediation="Complete the vendor review and set the next review date.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Vendor security reviews are current.",
            evidence=evidence,
            timestamp=context.now,
        )


POLICY_CHECKS = [
    ExpiredPolicyCheck(),
    UnacknowledgedPolicyCheck(),
    OverdueRiskReviewCheck(),
    VendorDpaCheck(),
    VendorReviewCheck(),
]
