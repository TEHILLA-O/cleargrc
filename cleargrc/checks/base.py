"""Plugin interface for automated compliance checks."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cleargrc.config import AppConfig
from cleargrc.hashing import hash_payload
from cleargrc.models import CheckResult, CheckStatus


@dataclass
class CheckContext:
    config: AppConfig
    repo_path: Path
    repository: Any = None
    github_client: Any = None
    http_client: Any = None
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    extras: dict[str, Any] = field(default_factory=dict)


class BaseCheck(ABC):
    id: str
    title: str
    description: str
    suite: str

    @abstractmethod
    def run(self, context: CheckContext) -> CheckResult:
        raise NotImplementedError

    def result(
        self,
        status: CheckStatus,
        message: str,
        *,
        evidence: dict[str, Any] | None = None,
        remediation: str = "",
        timestamp: datetime | None = None,
    ) -> CheckResult:
        payload = evidence or {}
        stamped = timestamp or datetime.now(UTC)
        return CheckResult(
            check_id=self.id,
            status=status,
            title=self.title,
            message=message,
            evidence=payload,
            remediation=remediation,
            timestamp=stamped,
            evidence_sha256=hash_payload(payload),
            suite=self.suite,
        )
