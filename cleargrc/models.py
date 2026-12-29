"""Shared domain models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    ERROR = "error"


class CheckResult(BaseModel):
    check_id: str
    status: CheckStatus
    title: str
    message: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str = ""
    timestamp: datetime
    evidence_sha256: str = ""
    suite: str = ""


class Control(BaseModel):
    id: str
    title: str
    category: str
    description: str = ""
    checks: list[str] = Field(default_factory=list)


class Framework(BaseModel):
    id: str
    name: str
    version: str
    description: str = ""
    controls: list[Control] = Field(default_factory=list)


class ControlMapping(BaseModel):
    id: str
    title: str
    controls: dict[str, list[str]] = Field(default_factory=dict)


class RiskIn(BaseModel):
    title: str
    description: str = ""
    category: str = "operational"
    owner: str = ""
    inherent_likelihood: int = Field(ge=1, le=5, default=3)
    inherent_impact: int = Field(ge=1, le=5, default=3)
    residual_likelihood: int = Field(ge=1, le=5, default=2)
    residual_impact: int = Field(ge=1, le=5, default=2)
    treatment: str = "mitigate"
    status: str = "open"
    next_review_at: datetime | None = None


class VendorIn(BaseModel):
    name: str
    tier: str = "medium"
    dpa_status: str = "missing"
    subprocessors: list[str] = Field(default_factory=list)
    next_review_at: datetime | None = None
    last_review_at: datetime | None = None
    contact: str = ""
    notes: str = ""


class PolicyIn(BaseModel):
    title: str
    version: str = "1.0"
    owner: str = ""
    review_cycle_days: int = 365
    last_reviewed_at: datetime | None = None
    next_review_at: datetime | None = None
    approval_status: str = "draft"
    body: str = ""
    required_acks: list[str] = Field(default_factory=list)
