"""Repository layer over the SQLite evidence store."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from cleargrc.grc.scoring import inherent_score, residual_score, risk_band
from cleargrc.hashing import hash_payload
from cleargrc.models import CheckResult, PolicyIn, RiskIn, VendorIn
from cleargrc.storage.orm import (
    CheckResultRow,
    CheckRun,
    ControlStatusHistory,
    EvidenceSnapshot,
    Policy,
    PolicyAcknowledgement,
    Risk,
    Vendor,
)


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


class Repository:
    def __init__(self, session: Session):
        self.session = session

    def start_run(self) -> CheckRun:
        run = CheckRun(started_at=_now(), status="running", summary_json="{}")
        self.session.add(run)
        self.session.flush()
        return run

    def finish_run(self, run: CheckRun, summary: dict[str, Any]) -> CheckRun:
        run.finished_at = _now()
        run.status = "completed"
        run.summary_json = json.dumps(summary, default=str)
        self.session.flush()
        return run

    def save_result(self, run: CheckRun, result: CheckResult) -> CheckResultRow:
        digest = result.evidence_sha256 or hash_payload(result.evidence)
        row = CheckResultRow(
            run_id=run.id,
            check_id=result.check_id,
            suite=result.suite,
            status=result.status.value,
            title=result.title,
            message=result.message,
            evidence_json=json.dumps(result.evidence, default=str),
            evidence_sha256=digest,
            remediation=result.remediation,
            timestamp=result.timestamp,
        )
        self.session.add(row)
        self.session.flush()
        snapshot = EvidenceSnapshot(
            result_id=row.id,
            check_id=result.check_id,
            sha256=digest,
            payload_json=row.evidence_json,
            created_at=result.timestamp,
        )
        self.session.add(snapshot)
        self.session.flush()
        return row

    def record_control_status(self, run_id: int, framework_id: str, control_id: str, status: str) -> None:
        self.session.add(
            ControlStatusHistory(
                run_id=run_id,
                framework_id=framework_id,
                control_id=control_id,
                status=status,
                recorded_at=_now(),
            )
        )

    def latest_run(self) -> CheckRun | None:
        stmt = select(CheckRun).order_by(CheckRun.id.desc()).limit(1)
        return self.session.scalars(stmt).first()

    def latest_results(self) -> list[CheckResultRow]:
        run = self.latest_run()
        if run is None:
            return []
        stmt = select(CheckResultRow).where(CheckResultRow.run_id == run.id).order_by(CheckResultRow.check_id)
        return list(self.session.scalars(stmt))

    def latest_result_map(self) -> dict[str, CheckResultRow]:
        return {row.check_id: row for row in self.latest_results()}

    def list_evidence(self, limit: int = 200) -> list[EvidenceSnapshot]:
        stmt = select(EvidenceSnapshot).order_by(EvidenceSnapshot.id.desc()).limit(limit)
        return list(self.session.scalars(stmt))

    def verify_snapshot(self, snapshot: EvidenceSnapshot) -> bool:
        payload = json.loads(snapshot.payload_json)
        return hash_payload(payload) == snapshot.sha256

    def list_control_history(self, framework_id: str | None = None, limit: int = 500) -> list[ControlStatusHistory]:
        stmt = select(ControlStatusHistory).order_by(ControlStatusHistory.id.desc()).limit(limit)
        if framework_id:
            stmt = stmt.where(ControlStatusHistory.framework_id == framework_id)
        return list(self.session.scalars(stmt))

    # Risks
    def list_risks(self) -> list[Risk]:
        return list(self.session.scalars(select(Risk).order_by(Risk.id)))

    def get_risk(self, risk_id: int) -> Risk | None:
        return self.session.get(Risk, risk_id)

    def create_risk(self, data: RiskIn) -> Risk:
        now = _now()
        risk = Risk(**data.model_dump(), created_at=now, updated_at=now)
        self.session.add(risk)
        self.session.flush()
        return risk

    def update_risk(self, risk_id: int, data: RiskIn) -> Risk | None:
        risk = self.get_risk(risk_id)
        if risk is None:
            return None
        for key, value in data.model_dump().items():
            setattr(risk, key, value)
        risk.updated_at = _now()
        self.session.flush()
        return risk

    def delete_risk(self, risk_id: int) -> bool:
        risk = self.get_risk(risk_id)
        if risk is None:
            return False
        self.session.delete(risk)
        self.session.flush()
        return True

    def risk_to_dict(self, risk: Risk) -> dict[str, Any]:
        inherent = inherent_score(risk.inherent_likelihood, risk.inherent_impact)
        residual = residual_score(risk.residual_likelihood, risk.residual_impact)
        return {
            "id": risk.id,
            "title": risk.title,
            "description": risk.description,
            "category": risk.category,
            "owner": risk.owner,
            "inherent_likelihood": risk.inherent_likelihood,
            "inherent_impact": risk.inherent_impact,
            "inherent_score": inherent,
            "inherent_band": risk_band(inherent),
            "residual_likelihood": risk.residual_likelihood,
            "residual_impact": risk.residual_impact,
            "residual_score": residual,
            "residual_band": risk_band(residual),
            "treatment": risk.treatment,
            "status": risk.status,
            "next_review_at": _iso(risk.next_review_at),
            "created_at": _iso(risk.created_at),
            "updated_at": _iso(risk.updated_at),
        }

    # Vendors
    def list_vendors(self) -> list[Vendor]:
        return list(self.session.scalars(select(Vendor).order_by(Vendor.id)))

    def get_vendor(self, vendor_id: int) -> Vendor | None:
        return self.session.get(Vendor, vendor_id)

    def create_vendor(self, data: VendorIn) -> Vendor:
        now = _now()
        vendor = Vendor(
            name=data.name,
            tier=data.tier,
            dpa_status=data.dpa_status,
            subprocessors_json=json.dumps(data.subprocessors),
            next_review_at=data.next_review_at,
            last_review_at=data.last_review_at,
            contact=data.contact,
            notes=data.notes,
            created_at=now,
            updated_at=now,
        )
        self.session.add(vendor)
        self.session.flush()
        return vendor

    def update_vendor(self, vendor_id: int, data: VendorIn) -> Vendor | None:
        vendor = self.get_vendor(vendor_id)
        if vendor is None:
            return None
        vendor.name = data.name
        vendor.tier = data.tier
        vendor.dpa_status = data.dpa_status
        vendor.subprocessors_json = json.dumps(data.subprocessors)
        vendor.next_review_at = data.next_review_at
        vendor.last_review_at = data.last_review_at
        vendor.contact = data.contact
        vendor.notes = data.notes
        vendor.updated_at = _now()
        self.session.flush()
        return vendor

    def delete_vendor(self, vendor_id: int) -> bool:
        vendor = self.get_vendor(vendor_id)
        if vendor is None:
            return False
        self.session.delete(vendor)
        self.session.flush()
        return True

    def vendor_to_dict(self, vendor: Vendor) -> dict[str, Any]:
        return {
            "id": vendor.id,
            "name": vendor.name,
            "tier": vendor.tier,
            "dpa_status": vendor.dpa_status,
            "subprocessors": json.loads(vendor.subprocessors_json or "[]"),
            "next_review_at": _iso(vendor.next_review_at),
            "last_review_at": _iso(vendor.last_review_at),
            "contact": vendor.contact,
            "notes": vendor.notes,
            "created_at": _iso(vendor.created_at),
            "updated_at": _iso(vendor.updated_at),
        }

    # Policies
    def list_policies(self) -> list[Policy]:
        stmt = (
            select(Policy)
            .options(selectinload(Policy.acknowledgements))
            .execution_options(populate_existing=True)
            .order_by(Policy.id)
        )
        return list(self.session.scalars(stmt).unique())

    def get_policy(self, policy_id: int) -> Policy | None:
        stmt = (
            select(Policy)
            .options(selectinload(Policy.acknowledgements))
            .execution_options(populate_existing=True)
            .where(Policy.id == policy_id)
        )
        return self.session.scalars(stmt).unique().first()

    def create_policy(self, data: PolicyIn) -> Policy:
        now = _now()
        policy = Policy(
            title=data.title,
            version=data.version,
            owner=data.owner,
            review_cycle_days=data.review_cycle_days,
            last_reviewed_at=data.last_reviewed_at,
            next_review_at=data.next_review_at,
            approval_status=data.approval_status,
            body=data.body,
            required_acks_json=json.dumps(data.required_acks),
            created_at=now,
            updated_at=now,
        )
        self.session.add(policy)
        self.session.flush()
        return policy

    def update_policy(self, policy_id: int, data: PolicyIn) -> Policy | None:
        policy = self.get_policy(policy_id)
        if policy is None:
            return None
        policy.title = data.title
        policy.version = data.version
        policy.owner = data.owner
        policy.review_cycle_days = data.review_cycle_days
        policy.last_reviewed_at = data.last_reviewed_at
        policy.next_review_at = data.next_review_at
        policy.approval_status = data.approval_status
        policy.body = data.body
        policy.required_acks_json = json.dumps(data.required_acks)
        policy.updated_at = _now()
        self.session.flush()
        return policy

    def delete_policy(self, policy_id: int) -> bool:
        policy = self.get_policy(policy_id)
        if policy is None:
            return False
        for ack in list(policy.acknowledgements):
            self.session.delete(ack)
        self.session.delete(policy)
        self.session.flush()
        return True

    def acknowledge_policy(self, policy_id: int, person: str) -> PolicyAcknowledgement | None:
        policy = self.get_policy(policy_id)
        if policy is None:
            return None
        ack = PolicyAcknowledgement(policy_id=policy_id, person=person, acknowledged_at=_now())
        self.session.add(ack)
        policy.acknowledgements.append(ack)
        self.session.flush()
        self.session.expire(policy, ["acknowledgements"])
        return ack

    def policy_to_dict(self, policy: Policy) -> dict[str, Any]:
        acks = [
            {"person": item.person, "acknowledged_at": _iso(item.acknowledged_at)} for item in policy.acknowledgements
        ]
        return {
            "id": policy.id,
            "title": policy.title,
            "version": policy.version,
            "owner": policy.owner,
            "review_cycle_days": policy.review_cycle_days,
            "last_reviewed_at": _iso(policy.last_reviewed_at),
            "next_review_at": _iso(policy.next_review_at),
            "approval_status": policy.approval_status,
            "body": policy.body,
            "required_acks": json.loads(policy.required_acks_json or "[]"),
            "acknowledgements": acks,
            "created_at": _iso(policy.created_at),
            "updated_at": _iso(policy.updated_at),
        }

    def result_to_dict(self, row: CheckResultRow) -> dict[str, Any]:
        return {
            "id": row.id,
            "run_id": row.run_id,
            "check_id": row.check_id,
            "suite": row.suite,
            "status": row.status,
            "title": row.title,
            "message": row.message,
            "evidence": json.loads(row.evidence_json or "{}"),
            "evidence_sha256": row.evidence_sha256,
            "remediation": row.remediation,
            "timestamp": _iso(row.timestamp),
        }
