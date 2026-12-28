"""Local repository and configuration checks."""

from __future__ import annotations

import os
import re
from pathlib import Path

from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.models import CheckResult, CheckStatus

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".cleargrc", "dist", "build"}
LOCKFILES = [
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
]
SECRET_FILE_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "credentials.json",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
}
SECRET_PATTERNS = [
    re.compile(r"BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"(?i)(aws_secret_access_key|secret_key|api_secret)\s*[:=]\s*['\"][^'\"]{8,}"),
]
TEXT_SUFFIXES = {".env", ".py", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".txt", ".md", ".js", ".ts"}


def _walk_files(root: Path) -> list[Path]:
    files: list[Path] = []
    if not root.exists():
        return files
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for name in filenames:
            files.append(Path(dirpath) / name)
    return files


class EnvSecretLeakCheck(BaseCheck):
    id = "local.env_secrets"
    title = "No committed environment secrets"
    description = "Looks for .env files and high-risk secret patterns in the repository."
    suite = "local"

    def run(self, context: CheckContext) -> CheckResult:
        root = context.repo_path
        findings: list[dict[str, str]] = []
        for path in _walk_files(root):
            rel = str(path.relative_to(root))
            if path.name in SECRET_FILE_NAMES or path.name.startswith(".env."):
                if path.name in {".env.example", ".env.sample"}:
                    continue
                findings.append({"path": rel, "reason": "secret-bearing filename"})
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in SECRET_FILE_NAMES:
                continue
            try:
                if path.stat().st_size > 512_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    findings.append({"path": rel, "reason": f"pattern {pattern.pattern}"})
                    break
        evidence = {"repo_path": str(root), "findings": findings}
        if findings:
            return self.result(
                CheckStatus.FAIL,
                f"Found {len(findings)} potential secret leak(s).",
                evidence=evidence,
                remediation=(
                    "Remove secrets from the repository, rotate exposed credentials, and keep .env files untracked."
                ),
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "No obvious secret files or high-risk secret patterns were found.",
            evidence=evidence,
            timestamp=context.now,
        )


class LockfileCheck(BaseCheck):
    id = "local.lockfile"
    title = "Dependency lockfile present"
    description = "Confirms a dependency lockfile exists so builds are reproducible."
    suite = "local"

    def run(self, context: CheckContext) -> CheckResult:
        root = context.repo_path
        present = [name for name in LOCKFILES if (root / name).exists()]
        evidence = {"repo_path": str(root), "lockfiles": present, "looked_for": LOCKFILES}
        if present:
            return self.result(
                CheckStatus.PASS,
                f"Lockfile present: {', '.join(present)}.",
                evidence=evidence,
                timestamp=context.now,
            )
        requirements = root / "requirements.txt"
        if requirements.exists():
            text = requirements.read_text(encoding="utf-8", errors="ignore")
            pinned = "--hash=" in text or "==" in text
            if pinned:
                evidence["lockfiles"] = ["requirements.txt"]
                return self.result(
                    CheckStatus.PASS,
                    "Pinned requirements.txt provides locked dependencies.",
                    evidence=evidence,
                    timestamp=context.now,
                )
        return self.result(
            CheckStatus.FAIL,
            "No dependency lockfile was found.",
            evidence=evidence,
            remediation="Commit a lockfile such as uv.lock, poetry.lock, or package-lock.json.",
            timestamp=context.now,
        )


class SecurityPolicyCheck(BaseCheck):
    id = "local.security_md"
    title = "Security policy present"
    description = "Confirms SECURITY.md exists at the repository root or .github folder."
    suite = "local"

    def run(self, context: CheckContext) -> CheckResult:
        root = context.repo_path
        candidates = [root / "SECURITY.md", root / ".github" / "SECURITY.md", root / "docs" / "SECURITY.md"]
        found = [str(path.relative_to(root)) for path in candidates if path.exists()]
        evidence = {"found": found}
        if found:
            return self.result(
                CheckStatus.PASS,
                f"Security policy found at {found[0]}.",
                evidence=evidence,
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.FAIL,
            "SECURITY.md is missing.",
            evidence=evidence,
            remediation="Add a SECURITY.md describing how to report vulnerabilities.",
            timestamp=context.now,
        )


class BackupEncryptionCheck(BaseCheck):
    id = "local.backup_encryption"
    title = "Backup and encryption configuration"
    description = "Verifies backup is enabled and encryption at rest is configured."
    suite = "local"

    def run(self, context: CheckContext) -> CheckResult:
        backup = context.config.backup
        evidence = backup.model_dump()
        missing = []
        if not backup.enabled:
            missing.append("backup.enabled")
        if not backup.destination:
            missing.append("backup.destination")
        if not backup.encryption_at_rest:
            missing.append("backup.encryption_at_rest")
        if backup.encryption_at_rest and not backup.encryption_algorithm:
            missing.append("backup.encryption_algorithm")
        evidence["missing"] = missing
        if missing:
            return self.result(
                CheckStatus.FAIL,
                "Backup or encryption settings are incomplete.",
                evidence=evidence,
                remediation="Enable encrypted backups and record the destination and algorithm in cleargrc.yaml.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Backups are enabled and encryption at rest is configured.",
            evidence=evidence,
            timestamp=context.now,
        )


LOCAL_CHECKS = [
    EnvSecretLeakCheck(),
    LockfileCheck(),
    SecurityPolicyCheck(),
    BackupEncryptionCheck(),
]
