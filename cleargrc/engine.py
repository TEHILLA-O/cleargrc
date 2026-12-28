"""Scan orchestration: run checks, persist evidence, score controls."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cleargrc.checks.base import CheckContext
from cleargrc.checks.registry import run_checks
from cleargrc.config import AppConfig, load_config
from cleargrc.frameworks.loader import get_framework, list_frameworks, mapped_controls
from cleargrc.models import CheckStatus
from cleargrc.storage.db import get_session
from cleargrc.storage.repository import Repository

STATUS_RANK = {
    "fail": 4,
    "error": 3,
    "warn": 2,
    "manual": 1,
    "pass": 0,
    "not_assessed": 1,
}


def _control_status(check_ids: list[str], results: dict[str, Any]) -> str:
    if not check_ids:
        return "manual"
    statuses = []
    for check_id in check_ids:
        row = results.get(check_id)
        if row is None:
            statuses.append("not_assessed")
        else:
            statuses.append(row.status if hasattr(row, "status") else row["status"])
    if any(status == "fail" for status in statuses):
        return "fail"
    if any(status == "error" for status in statuses):
        return "error"
    if any(status == "warn" for status in statuses):
        return "warn"
    if any(status == "not_assessed" for status in statuses):
        return "not_assessed"
    return "pass"


def score_frameworks(results: dict[str, Any]) -> dict[str, Any]:
    frameworks = []
    total_auto = 0
    total_pass = 0
    for framework in list_frameworks():
        controls = []
        auto = 0
        passed = 0
        counts: Counter[str] = Counter()
        for control in framework.controls:
            status = _control_status(control.checks, results)
            counts[status] += 1
            if control.checks:
                auto += 1
                if status == "pass":
                    passed += 1
            controls.append(
                {
                    "id": control.id,
                    "title": control.title,
                    "category": control.category,
                    "status": status,
                    "checks": control.checks,
                    "mapped": [
                        {"framework": fw, "control": cid} for fw, cid in mapped_controls(framework.id, control.id)
                    ],
                }
            )
        readiness = round((passed / auto) * 100, 1) if auto else 0.0
        total_auto += auto
        total_pass += passed
        frameworks.append(
            {
                "id": framework.id,
                "name": framework.name,
                "version": framework.version,
                "readiness": readiness,
                "automated_controls": auto,
                "passing_controls": passed,
                "counts": dict(counts),
                "controls": controls,
            }
        )
    overall = round((total_pass / total_auto) * 100, 1) if total_auto else 0.0
    return {"overall_readiness": overall, "frameworks": frameworks}


def run_scan(
    config: AppConfig | None = None,
    *,
    suites: list[str] | None = None,
    github_client: Any = None,
    http_client: Any = None,
) -> dict[str, Any]:
    cfg = config or load_config()
    repo_path = Path(cfg.repo_path).expanduser().resolve()
    with get_session() as session:
        repo = Repository(session)
        run = repo.start_run()
        context = CheckContext(
            config=cfg,
            repo_path=repo_path,
            repository=repo,
            github_client=github_client,
            http_client=http_client,
            now=datetime.now(UTC),
        )
        results = run_checks(context, suites=suites)
        stored = []
        for result in results:
            row = repo.save_result(run, result)
            stored.append(repo.result_to_dict(row))
        result_map = {item["check_id"]: item for item in stored}
        scored = score_frameworks(result_map)
        for framework in scored["frameworks"]:
            for control in framework["controls"]:
                repo.record_control_status(run.id, framework["id"], control["id"], control["status"])
        summary = {
            "run_id": run.id,
            "overall_readiness": scored["overall_readiness"],
            "counts": dict(Counter(item["status"] for item in stored)),
            "checks": stored,
            "frameworks": [{k: v for k, v in fw.items() if k != "controls"} for fw in scored["frameworks"]],
        }
        repo.finish_run(run, summary)
        summary["framework_detail"] = scored["frameworks"]
        return summary


def current_status() -> dict[str, Any]:
    with get_session() as session:
        repo = Repository(session)
        run = repo.latest_run()
        results = [repo.result_to_dict(row) for row in repo.latest_results()]
        result_map = {item["check_id"]: item for item in results}
        scored = score_frameworks(result_map)
        risks = [repo.risk_to_dict(item) for item in repo.list_risks()]
        vendors = [repo.vendor_to_dict(item) for item in repo.list_vendors()]
        policies = [repo.policy_to_dict(item) for item in repo.list_policies()]
        failing = [item for item in results if item["status"] in {"fail", "error", "warn"}]
        heatmap = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for risk in risks:
            heatmap[risk["residual_band"]] = heatmap.get(risk["residual_band"], 0) + 1
        vendor_alerts = [
            vendor
            for vendor in vendors
            if vendor["dpa_status"] not in {"signed", "in_place"} or _is_overdue(vendor.get("next_review_at"))
        ]
        return {
            "run_id": run.id if run else None,
            "scanned_at": run.finished_at.isoformat() if run and run.finished_at else None,
            "overall_readiness": scored["overall_readiness"],
            "frameworks": scored["frameworks"],
            "checks": results,
            "failing_checks": failing,
            "risks": risks,
            "risk_heatmap": heatmap,
            "vendors": vendors,
            "vendor_alerts": vendor_alerts,
            "policies": policies,
        }


def _is_overdue(value: str | None) -> bool:
    if not value:
        return True
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed < datetime.now(UTC)


def framework_status(framework_id: str) -> dict[str, Any]:
    status = current_status()
    framework = get_framework(framework_id)
    for item in status["frameworks"]:
        if item["id"] == framework.id:
            return item
    raise KeyError(framework_id)


# Keep CheckStatus imported for public re-export convenience in tests.
_ = CheckStatus
