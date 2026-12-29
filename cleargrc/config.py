"""Runtime configuration for ClearGRC."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

DEFAULT_CONFIG_NAME = "cleargrc.yaml"
DEFAULT_HOME_DIR = ".cleargrc"


class GitHubConfig(BaseModel):
    owner: str = ""
    repo: str = ""
    org: str = ""
    default_branch: str = "main"
    token_env: str = "GITHUB_TOKEN"


class HttpConfig(BaseModel):
    targets: list[str] = Field(default_factory=list)
    timeout_seconds: float = 10.0
    allow_private_targets: bool = False
    tls_expiry_warn_days: int = 30


class BackupConfig(BaseModel):
    enabled: bool = False
    schedule: str = ""
    destination: str = ""
    encryption_at_rest: bool = False
    encryption_algorithm: str = ""


class AppConfig(BaseModel):
    organization: str = "Example Organisation"
    repo_path: str = "."
    github: GitHubConfig = Field(default_factory=GitHubConfig)
    http: HttpConfig = Field(default_factory=HttpConfig)
    backup: BackupConfig = Field(default_factory=BackupConfig)
    required_policy_acks: list[str] = Field(default_factory=lambda: ["all-staff"])


def home_dir() -> Path:
    override = os.environ.get("CLEARGRC_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return Path.cwd() / DEFAULT_HOME_DIR


def config_path() -> Path:
    override = os.environ.get("CLEARGRC_CONFIG")
    if override:
        return Path(override).expanduser().resolve()
    cwd_config = Path.cwd() / DEFAULT_CONFIG_NAME
    if cwd_config.exists():
        return cwd_config
    return home_dir() / DEFAULT_CONFIG_NAME


def db_path() -> Path:
    override = os.environ.get("CLEARGRC_DB")
    if override:
        return Path(override).expanduser().resolve()
    return home_dir() / "cleargrc.db"


def default_config_dict() -> dict[str, Any]:
    return AppConfig().model_dump()


def load_config(path: Path | None = None) -> AppConfig:
    target = path or config_path()
    if not target.exists():
        return AppConfig()
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    return AppConfig.model_validate(raw)


def write_config(config: AppConfig, path: Path | None = None) -> Path:
    target = path or (Path.cwd() / DEFAULT_CONFIG_NAME)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = config.model_dump()
    target.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return target


def ensure_home() -> Path:
    path = home_dir()
    path.mkdir(parents=True, exist_ok=True)
    return path
