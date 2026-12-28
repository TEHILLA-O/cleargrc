"""Evidence hashing, persistence, and audit bundle export."""

from __future__ import annotations

import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from cleargrc.hashing import hash_payload
from cleargrc.models import CheckResult, CheckStatus
from cleargrc.storage.db import get_session
from cleargrc.storage.export import export_bundle, verify_bundle
from cleargrc.storage.repository import Repository


def test_sha256_evidence_hash_is_canonical():
    left = hash_payload({"b": 2, "a": 1})
    right = hash_payload({"a": 1, "b": 2})
    assert left == right
    assert len(left) == 64


def test_evidence_snapshot_round_trip(workspace: Path):
    payload = {"header": "strict-transport-security", "ok": True}
    digest = hash_payload(payload)
    result = CheckResult(
        check_id="http.hsts",
        status=CheckStatus.PASS,
        title="HSTS",
        message="ok",
        evidence=payload,
        remediation="",
        timestamp=datetime.now(UTC),
        evidence_sha256=digest,
        suite="http",
    )
    with get_session() as session:
        repo = Repository(session)
        run = repo.start_run()
        row = repo.save_result(run, result)
        snapshots = repo.list_evidence()
        assert row.evidence_sha256 == digest
        assert snapshots[0].sha256 == digest
        assert repo.verify_snapshot(snapshots[0]) is True
        snapshots[0].payload_json = json.dumps({"tampered": True})
        assert repo.verify_snapshot(snapshots[0]) is False


def test_export_bundle_contains_manifest(workspace: Path):
    out = workspace / "bundle.zip"
    export_bundle(out, "iso27001")
    assert out.exists()
    with zipfile.ZipFile(out) as archive:
        names = set(archive.namelist())
        assert "manifest.json" in names
        assert "report.json" in names
        assert "checks.csv" in names
        assert "controls.csv" in names
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["algorithm"] == "SHA-256"
        assert manifest["framework"] == "iso27001"
    verified = verify_bundle(out)
    assert verified["ok"] is True
