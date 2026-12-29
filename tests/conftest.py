"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cleargrc.api.app import create_app
from cleargrc.config import AppConfig, BackupConfig, GitHubConfig, HttpConfig
from cleargrc.frameworks.loader import clear_catalog_cache
from cleargrc.storage.db import init_db, reset_engine


@pytest.fixture()
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / ".cleargrc"
    home.mkdir()
    monkeypatch.setenv("CLEARGRC_HOME", str(home))
    monkeypatch.setenv("CLEARGRC_DB", str(home / "cleargrc.db"))
    monkeypatch.setenv("CLEARGRC_CONFIG", str(tmp_path / "cleargrc.yaml"))
    monkeypatch.chdir(tmp_path)
    reset_engine()
    clear_catalog_cache()
    init_db()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "SECURITY.md").write_text("# Security\nReport issues privately.\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("httpx==0.28.1\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def config(workspace: Path) -> AppConfig:
    return AppConfig(
        organization="Test Org",
        repo_path=str(workspace / "repo"),
        github=GitHubConfig(owner="acme", repo="app", org="acme", default_branch="main"),
        http=HttpConfig(targets=["https://app.example.test"], allow_private_targets=False),
        backup=BackupConfig(
            enabled=True,
            schedule="0 2 * * *",
            destination="s3://example-backups",
            encryption_at_rest=True,
            encryption_algorithm="AES-256-GCM",
        ),
    )


@pytest.fixture()
def client(workspace: Path) -> TestClient:
    return TestClient(create_app())
