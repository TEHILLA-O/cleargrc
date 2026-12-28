"""GitHub security checks. Uses GITHUB_TOKEN and is mockable in tests."""

from __future__ import annotations

import os
from typing import Any

import httpx

from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.models import CheckResult, CheckStatus


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: float = 15.0):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "ClearGRC/0.1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def get(self, path: str) -> httpx.Response:
        with httpx.Client(timeout=self.timeout, headers=self._headers()) as client:
            return client.get(f"https://api.github.com{path}")


def _client(context: CheckContext) -> Any:
    return context.github_client or GitHubClient()


def _repo_slug(context: CheckContext) -> str:
    owner = context.config.github.owner
    repo = context.config.github.repo
    return f"{owner}/{repo}"


def _missing_target(check: BaseCheck, context: CheckContext) -> CheckResult | None:
    if not context.config.github.owner or not context.config.github.repo:
        return check.result(
            CheckStatus.WARN,
            "GitHub owner/repo is not configured.",
            evidence={"configured": False},
            remediation="Set github.owner and github.repo in cleargrc.yaml.",
            timestamp=context.now,
        )
    client = _client(context)
    token = getattr(client, "token", None)
    if token is None:
        token = os.environ.get(context.config.github.token_env, "")
    if not token and context.github_client is None:
        return check.result(
            CheckStatus.WARN,
            "GITHUB_TOKEN is not set; GitHub checks cannot be authenticated.",
            evidence={"token_present": False},
            remediation="Export a GitHub token with repo read access as GITHUB_TOKEN.",
            timestamp=context.now,
        )
    return None


class BranchProtectionCheck(BaseCheck):
    id = "github.branch_protection"
    title = "Default branch protection enabled"
    description = "Confirms the default branch has protection rules."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        branch = context.config.github.default_branch
        path = f"/repos/{_repo_slug(context)}/branches/{branch}/protection"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code}
        if response.status_code == 200:
            payload = response.json()
            evidence["protection"] = {
                "required_pull_request_reviews": bool(payload.get("required_pull_request_reviews")),
                "enforce_admins": bool((payload.get("enforce_admins") or {}).get("enabled")),
            }
            return self.result(
                CheckStatus.PASS,
                f"Branch protection is enabled on '{branch}'.",
                evidence=evidence,
                timestamp=context.now,
            )
        if response.status_code == 404:
            return self.result(
                CheckStatus.FAIL,
                f"Branch protection is not enabled on '{branch}'.",
                evidence=evidence,
                remediation="Enable branch protection for the default branch, including required pull requests.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.ERROR,
            f"GitHub API returned {response.status_code} while reading branch protection.",
            evidence=evidence,
            remediation="Confirm the token can read repository administration settings.",
            timestamp=context.now,
        )


class RequiredReviewsCheck(BaseCheck):
    id = "github.required_reviews"
    title = "Required pull request reviews"
    description = "Confirms pull requests require at least one approving review."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        branch = context.config.github.default_branch
        path = f"/repos/{_repo_slug(context)}/branches/{branch}/protection"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code}
        if response.status_code != 200:
            return self.result(
                CheckStatus.FAIL,
                "Required reviews cannot be confirmed because branch protection is unavailable.",
                evidence=evidence,
                remediation="Enable branch protection and require pull request reviews before merging.",
                timestamp=context.now,
            )
        reviews = (response.json() or {}).get("required_pull_request_reviews") or {}
        count = int(reviews.get("required_approving_review_count") or 0)
        evidence["required_approving_review_count"] = count
        if count >= 1:
            return self.result(
                CheckStatus.PASS,
                f"Default branch requires {count} approving review(s).",
                evidence=evidence,
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.FAIL,
            "Pull request reviews are not required on the default branch.",
            evidence=evidence,
            remediation="Require at least one approving review before merge.",
            timestamp=context.now,
        )


class SecretScanningCheck(BaseCheck):
    id = "github.secret_scanning"
    title = "Secret scanning enabled"
    description = "Confirms GitHub secret scanning is enabled for the repository."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        path = f"/repos/{_repo_slug(context)}"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code}
        if response.status_code != 200:
            return self.result(
                CheckStatus.ERROR,
                f"Unable to read repository metadata ({response.status_code}).",
                evidence=evidence,
                remediation="Confirm the token can read the repository.",
                timestamp=context.now,
            )
        analysis = (response.json() or {}).get("security_and_analysis") or {}
        scanning = (analysis.get("secret_scanning") or {}).get("status")
        push = (analysis.get("secret_scanning_push_protection") or {}).get("status")
        evidence["secret_scanning"] = scanning
        evidence["secret_scanning_push_protection"] = push
        if scanning == "enabled":
            status = CheckStatus.PASS if push == "enabled" else CheckStatus.WARN
            message = (
                "Secret scanning is enabled."
                if status == CheckStatus.PASS
                else "Secret scanning is enabled, but push protection is not."
            )
            return self.result(
                status,
                message,
                evidence=evidence,
                remediation="Enable secret scanning push protection.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.FAIL,
            "Secret scanning is not enabled.",
            evidence=evidence,
            remediation="Enable secret scanning and push protection in repository security settings.",
            timestamp=context.now,
        )


class DependabotCheck(BaseCheck):
    id = "github.dependabot"
    title = "Dependabot alerts enabled"
    description = "Confirms vulnerability alerts / Dependabot are enabled."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        path = f"/repos/{_repo_slug(context)}/vulnerability-alerts"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code}
        if response.status_code == 204:
            return self.result(
                CheckStatus.PASS,
                "Dependabot vulnerability alerts are enabled.",
                evidence=evidence,
                timestamp=context.now,
            )
        if response.status_code == 404:
            return self.result(
                CheckStatus.FAIL,
                "Dependabot vulnerability alerts are disabled.",
                evidence=evidence,
                remediation="Enable Dependabot alerts and security updates.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.ERROR,
            f"Unexpected Dependabot API status {response.status_code}.",
            evidence=evidence,
            remediation="Confirm the token can read vulnerability alerts.",
            timestamp=context.now,
        )


class TwoFactorHygieneCheck(BaseCheck):
    id = "github.two_factor"
    title = "Organisation 2FA requirement"
    description = "Checks whether the GitHub organisation requires two-factor authentication."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        org = context.config.github.org or context.config.github.owner
        path = f"/orgs/{org}"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code, "org": org}
        if response.status_code == 404:
            return self.result(
                CheckStatus.WARN,
                "Target is not a GitHub organisation; organisation-wide 2FA cannot be verified.",
                evidence=evidence,
                remediation="Host production code in an organisation that requires 2FA for all members.",
                timestamp=context.now,
            )
        if response.status_code != 200:
            return self.result(
                CheckStatus.ERROR,
                f"Unable to read organisation settings ({response.status_code}).",
                evidence=evidence,
                remediation="Use a token that can read organisation metadata.",
                timestamp=context.now,
            )
        required = bool((response.json() or {}).get("two_factor_requirement_enabled"))
        evidence["two_factor_requirement_enabled"] = required
        if required:
            return self.result(
                CheckStatus.PASS,
                f"Organisation '{org}' requires two-factor authentication.",
                evidence=evidence,
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.FAIL,
            f"Organisation '{org}' does not require two-factor authentication.",
            evidence=evidence,
            remediation="Enable the organisation setting that requires 2FA for all members.",
            timestamp=context.now,
        )


class PrivateRepoHygieneCheck(BaseCheck):
    id = "github.repo_hygiene"
    title = "Repository visibility and security hygiene"
    description = "Flags public repositories and missing security metadata."
    suite = "github"

    def run(self, context: CheckContext) -> CheckResult:
        skipped = _missing_target(self, context)
        if skipped:
            return skipped
        path = f"/repos/{_repo_slug(context)}"
        response = _client(context).get(path)
        evidence = {"path": path, "status_code": response.status_code}
        if response.status_code != 200:
            return self.result(
                CheckStatus.ERROR,
                f"Unable to read repository ({response.status_code}).",
                evidence=evidence,
                remediation="Confirm github.owner and github.repo, and that the token can read the repo.",
                timestamp=context.now,
            )
        payload = response.json() or {}
        private = bool(payload.get("private"))
        archived = bool(payload.get("archived"))
        default_branch = payload.get("default_branch")
        evidence.update(
            {
                "private": private,
                "archived": archived,
                "default_branch": default_branch,
                "visibility": payload.get("visibility"),
            }
        )
        if archived:
            return self.result(
                CheckStatus.WARN,
                "Repository is archived.",
                evidence=evidence,
                remediation="Confirm archived repositories are excluded from production scope.",
                timestamp=context.now,
            )
        if private:
            return self.result(
                CheckStatus.PASS,
                "Repository is private.",
                evidence=evidence,
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.WARN,
            "Repository is public. Confirm this is intentional and that secret scanning is enforced.",
            evidence=evidence,
            remediation="Keep production source private unless publication is an explicit decision.",
            timestamp=context.now,
        )


GITHUB_CHECKS = [
    BranchProtectionCheck(),
    RequiredReviewsCheck(),
    SecretScanningCheck(),
    DependabotCheck(),
    TwoFactorHygieneCheck(),
    PrivateRepoHygieneCheck(),
]
