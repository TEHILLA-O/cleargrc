"""Built-in check registry and runner."""

from __future__ import annotations

from datetime import UTC, datetime

from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.checks.github import GITHUB_CHECKS
from cleargrc.checks.http import HTTP_CHECKS
from cleargrc.checks.local import LOCAL_CHECKS
from cleargrc.checks.policy import POLICY_CHECKS
from cleargrc.models import CheckResult, CheckStatus

_REGISTRY: dict[str, BaseCheck] = {}


def _register(checks: list[BaseCheck]) -> None:
    for check in checks:
        _REGISTRY[check.id] = check


_register(GITHUB_CHECKS)
_register(HTTP_CHECKS)
_register(LOCAL_CHECKS)
_register(POLICY_CHECKS)


def register_check(check: BaseCheck) -> None:
    _REGISTRY[check.id] = check


def list_checks() -> list[BaseCheck]:
    return list(_REGISTRY.values())


def get_check(check_id: str) -> BaseCheck:
    try:
        return _REGISTRY[check_id]
    except KeyError as exc:
        raise KeyError(f"Unknown check '{check_id}'") from exc


def run_checks(context: CheckContext, suites: list[str] | None = None) -> list[CheckResult]:
    selected = list_checks()
    if suites:
        wanted = set(suites)
        selected = [check for check in selected if check.suite in wanted]
    results: list[CheckResult] = []
    for check in selected:
        try:
            result = check.run(context)
        except Exception as exc:  # noqa: BLE001 - a single check must not abort the scan
            result = check.result(
                CheckStatus.ERROR,
                f"Check raised {type(exc).__name__}: {exc}",
                evidence={"exception": type(exc).__name__},
                remediation="Inspect the check implementation and target configuration.",
                timestamp=context.now or datetime.now(UTC),
            )
        results.append(result)
    return results
