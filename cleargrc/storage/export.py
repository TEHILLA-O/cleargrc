"""Audit-ready evidence bundle export."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cleargrc.engine import current_status
from cleargrc.frameworks.loader import get_framework, list_frameworks
from cleargrc.hashing import hash_file, sha256_hex
from cleargrc.storage.db import get_session
from cleargrc.storage.repository import Repository


def _csv_bytes(rows: list[dict[str, Any]], fieldnames: list[str]) -> bytes:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _csv_value(row.get(key)) for key in fieldnames})
    return buffer.getvalue().encode("utf-8")


def _csv_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)
    return str(value)


def build_report(framework_id: str | None = None) -> dict[str, Any]:
    status = current_status()
    frameworks = status["frameworks"]
    if framework_id:
        get_framework(framework_id)
        frameworks = [item for item in frameworks if item["id"] == framework_id]
    with get_session() as session:
        repo = Repository(session)
        evidence = []
        for snapshot in repo.list_evidence():
            evidence.append(
                {
                    "id": snapshot.id,
                    "check_id": snapshot.check_id,
                    "sha256": snapshot.sha256,
                    "verified": repo.verify_snapshot(snapshot),
                    "created_at": snapshot.created_at.isoformat(),
                    "payload": json.loads(snapshot.payload_json),
                }
            )
        history = [
            {
                "framework_id": row.framework_id,
                "control_id": row.control_id,
                "status": row.status,
                "run_id": row.run_id,
                "recorded_at": row.recorded_at.isoformat(),
            }
            for row in repo.list_control_history(framework_id)
        ]
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "product": "ClearGRC",
        "framework": framework_id or "all",
        "overall_readiness": status["overall_readiness"],
        "frameworks": frameworks,
        "checks": status["checks"],
        "risks": status["risks"],
        "vendors": status["vendors"],
        "policies": status["policies"],
        "evidence": evidence,
        "control_history": history,
        "available_frameworks": [item.id for item in list_frameworks()],
    }


def export_bundle(out_path: Path, framework_id: str | None = None) -> Path:
    report = build_report(framework_id)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    files: dict[str, bytes] = {}
    files["report.json"] = json.dumps(report, indent=2, default=str).encode("utf-8")
    files["checks.csv"] = _csv_bytes(
        report["checks"],
        [
            "check_id",
            "suite",
            "status",
            "title",
            "message",
            "evidence_sha256",
            "remediation",
            "timestamp",
        ],
    )
    control_rows = []
    for framework in report["frameworks"]:
        for control in framework["controls"]:
            control_rows.append(
                {
                    "framework": framework["id"],
                    "control_id": control["id"],
                    "title": control["title"],
                    "status": control["status"],
                    "checks": ",".join(control["checks"]),
                }
            )
    files["controls.csv"] = _csv_bytes(control_rows, ["framework", "control_id", "title", "status", "checks"])
    files["risks.csv"] = _csv_bytes(
        report["risks"],
        [
            "id",
            "title",
            "owner",
            "inherent_score",
            "residual_score",
            "residual_band",
            "status",
            "next_review_at",
        ],
    )
    files["vendors.csv"] = _csv_bytes(
        report["vendors"],
        ["id", "name", "tier", "dpa_status", "next_review_at", "last_review_at"],
    )
    files["policies.csv"] = _csv_bytes(
        report["policies"],
        ["id", "title", "version", "owner", "approval_status", "next_review_at"],
    )
    for item in report["evidence"]:
        name = f"evidence/{item['check_id']}-{item['id']}.json"
        files[name] = json.dumps(item, indent=2, default=str).encode("utf-8")

    manifest = {
        "product": "ClearGRC",
        "generated_at": report["generated_at"],
        "framework": report["framework"],
        "algorithm": "SHA-256",
        "files": {name: sha256_hex(content) for name, content in files.items()},
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")
    manifest["files"]["manifest.json"] = sha256_hex(files["manifest.json"])
    # Re-write manifest including its own hash after content is final except self-hash.
    files["manifest.json"] = json.dumps(
        {
            "product": "ClearGRC",
            "generated_at": report["generated_at"],
            "framework": report["framework"],
            "algorithm": "SHA-256",
            "files": {name: sha256_hex(content) for name, content in files.items() if name != "manifest.json"},
        },
        indent=2,
    ).encode("utf-8")

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return out_path


def verify_bundle(path: Path) -> dict[str, Any]:
    mismatches: list[str] = []
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        for name, expected in manifest["files"].items():
            actual = sha256_hex(archive.read(name))
            if actual != expected:
                mismatches.append(name)
    return {"ok": not mismatches, "mismatches": mismatches, "file_count": len(manifest["files"])}


# hash_file is available for callers verifying extracted artefacts.
_ = hash_file
