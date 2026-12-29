"""Web and TLS security checks with SSRF protection."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.checks.ssrf import SsrfError, assert_public_url
from cleargrc.models import CheckResult, CheckStatus

MAX_REDIRECTS = 5


class GuardedHttpClient:
    def __init__(self, timeout: float = 10.0, allow_private: bool = False):
        self.timeout = timeout
        self.allow_private = allow_private

    def request(self, method: str, url: str) -> httpx.Response:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            assert_public_url(current, allow_private=self.allow_private)
            with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                response = client.request(method, current, headers={"User-Agent": "ClearGRC/0.1"})
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    return response
                current = str(response.url.join(location))
                continue
            return response
        raise SsrfError("Too many redirects")


def _client(context: CheckContext) -> Any:
    if context.http_client is not None:
        return context.http_client
    return GuardedHttpClient(
        timeout=context.config.http.timeout_seconds,
        allow_private=context.config.http.allow_private_targets,
    )


def _targets(context: CheckContext) -> list[str]:
    return list(context.config.http.targets)


def _no_targets(check: BaseCheck, context: CheckContext) -> CheckResult:
    return check.result(
        CheckStatus.WARN,
        "No HTTP targets configured.",
        evidence={"targets": []},
        remediation="Add one or more https URLs under http.targets in cleargrc.yaml.",
        timestamp=context.now,
    )


def _fetch(context: CheckContext, url: str) -> tuple[httpx.Response | None, str | None]:
    try:
        if context.http_client is None:
            assert_public_url(url, allow_private=context.config.http.allow_private_targets)
        response = _client(context).request("GET", url)
        return response, None
    except SsrfError as exc:
        return None, str(exc)
    except httpx.HTTPError as exc:
        return None, str(exc)


def fetch_certificate(hostname: str, port: int = 443, timeout: float = 10.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    with (
        socket.create_connection((hostname, port), timeout=timeout) as sock,
        ctx.wrap_socket(sock, server_hostname=hostname) as wrapped,
    ):
        cert = wrapped.getpeercert()
    not_after = cert.get("notAfter")
    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    return {"not_after": expires.isoformat(), "subject": cert.get("subject"), "issuer": cert.get("issuer")}


class HttpsEnforcedCheck(BaseCheck):
    id = "http.https_enforced"
    title = "HTTPS enforced"
    description = "HTTP requests should redirect to HTTPS."
    suite = "http"

    def run(self, context: CheckContext) -> CheckResult:
        targets = _targets(context)
        if not targets:
            return _no_targets(self, context)
        findings = []
        failed = False
        warned = False
        for target in targets:
            parsed = urlparse(target)
            http_url = f"http://{parsed.hostname}{parsed.path or '/'}"
            response, error = _fetch(context, http_url)
            item: dict[str, Any] = {"target": target, "probe": http_url}
            if error:
                item["error"] = error
                failed = True
            else:
                assert response is not None
                location = response.headers.get("location", "")
                item["status_code"] = response.status_code
                item["location"] = location
                if response.is_redirect and location.lower().startswith("https://"):
                    item["https_redirect"] = True
                elif parsed.scheme == "https" and response.status_code < 400:
                    item["https_redirect"] = False
                    warned = True
                else:
                    item["https_redirect"] = False
                    failed = True
            findings.append(item)
        evidence = {"findings": findings}
        if failed:
            return self.result(
                CheckStatus.FAIL,
                "One or more targets do not enforce HTTPS.",
                evidence=evidence,
                remediation="Redirect all HTTP traffic to HTTPS with a 301/308 response.",
                timestamp=context.now,
            )
        if warned:
            return self.result(
                CheckStatus.WARN,
                "HTTPS is available but HTTP did not redirect on every target.",
                evidence=evidence,
                remediation="Add an HTTP-to-HTTPS redirect at the edge.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "HTTP requests redirect to HTTPS.",
            evidence=evidence,
            timestamp=context.now,
        )


class HstsCheck(BaseCheck):
    id = "http.hsts"
    title = "HTTP Strict Transport Security"
    description = "HTTPS responses should include a strong HSTS header."
    suite = "http"

    def run(self, context: CheckContext) -> CheckResult:
        return _header_check(
            self,
            context,
            header="strict-transport-security",
            missing_message="HSTS header is missing.",
            remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            validator=lambda value: "max-age=" in value.lower() and _hsts_max_age(value) >= 15552000,
        )


class CspCheck(BaseCheck):
    id = "http.csp"
    title = "Content Security Policy"
    description = "HTTPS responses should include a Content-Security-Policy header."
    suite = "http"

    def run(self, context: CheckContext) -> CheckResult:
        return _header_check(
            self,
            context,
            header="content-security-policy",
            missing_message="Content-Security-Policy header is missing.",
            remediation="Publish a Content-Security-Policy that restricts script and object sources.",
            validator=lambda value: "default-src" in value.lower() or "script-src" in value.lower(),
        )


class FrameOptionsCheck(BaseCheck):
    id = "http.x_frame_options"
    title = "Clickjacking protection"
    description = "Responses should deny framing via X-Frame-Options or CSP frame-ancestors."
    suite = "http"

    def run(self, context: CheckContext) -> CheckResult:
        targets = _targets(context)
        if not targets:
            return _no_targets(self, context)
        findings = []
        failed = False
        for target in targets:
            https_url = _https_url(target)
            response, error = _fetch(context, https_url)
            item: dict[str, Any] = {"target": https_url}
            if error:
                item["error"] = error
                failed = True
            else:
                assert response is not None
                xfo = response.headers.get("x-frame-options", "")
                csp = response.headers.get("content-security-policy", "")
                item["x_frame_options"] = xfo
                item["csp"] = csp
                allowed = xfo.upper() in {"DENY", "SAMEORIGIN"} or "frame-ancestors" in csp.lower()
                item["protected"] = allowed
                if not allowed:
                    failed = True
            findings.append(item)
        evidence = {"findings": findings}
        if failed:
            return self.result(
                CheckStatus.FAIL,
                "Clickjacking protection is missing on one or more targets.",
                evidence=evidence,
                remediation="Set X-Frame-Options to DENY or SAMEORIGIN, or add CSP frame-ancestors.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "Framing protections are present.",
            evidence=evidence,
            timestamp=context.now,
        )


class TlsExpiryCheck(BaseCheck):
    id = "http.tls_expiry"
    title = "TLS certificate expiry"
    description = "TLS certificates should be valid and not close to expiry."
    suite = "http"

    def run(self, context: CheckContext) -> CheckResult:
        targets = _targets(context)
        if not targets:
            return _no_targets(self, context)
        findings = []
        failed = False
        warned = False
        fetcher = context.extras.get("tls_fetcher", fetch_certificate)
        warn_days = context.config.http.tls_expiry_warn_days
        for target in targets:
            parsed = urlparse(_https_url(target))
            hostname = parsed.hostname or ""
            item: dict[str, Any] = {"target": target, "hostname": hostname}
            try:
                if context.http_client is None:
                    assert_public_url(
                        f"https://{hostname}",
                        allow_private=context.config.http.allow_private_targets,
                    )
                cert = fetcher(hostname)
                expires = datetime.fromisoformat(cert["not_after"])
                remaining = (expires - context.now).days
                item.update(cert)
                item["days_remaining"] = remaining
                if remaining < 0:
                    failed = True
                elif remaining <= warn_days:
                    warned = True
            except Exception as exc:  # noqa: BLE001 - certificate inspection must not crash a scan
                item["error"] = str(exc)
                failed = True
            findings.append(item)
        evidence = {"findings": findings, "warn_days": warn_days}
        if failed:
            return self.result(
                CheckStatus.FAIL,
                "One or more TLS certificates are expired or could not be inspected.",
                evidence=evidence,
                remediation="Renew certificates before expiry and automate replacement.",
                timestamp=context.now,
            )
        if warned:
            return self.result(
                CheckStatus.WARN,
                "One or more TLS certificates expire soon.",
                evidence=evidence,
                remediation="Renew certificates at least 30 days before expiry.",
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.PASS,
            "TLS certificates are valid and outside the warning window.",
            evidence=evidence,
            timestamp=context.now,
        )


def _https_url(target: str) -> str:
    parsed = urlparse(target)
    host = parsed.hostname or target
    path = parsed.path or "/"
    return f"https://{host}{path}"


def _hsts_max_age(value: str) -> int:
    for part in value.split(";"):
        piece = part.strip().lower()
        if piece.startswith("max-age="):
            try:
                return int(piece.split("=", 1)[1])
            except ValueError:
                return 0
    return 0


def _header_check(
    check: BaseCheck,
    context: CheckContext,
    *,
    header: str,
    missing_message: str,
    remediation: str,
    validator,
) -> CheckResult:
    targets = _targets(context)
    if not targets:
        return _no_targets(check, context)
    findings = []
    failed = False
    for target in targets:
        https_url = _https_url(target)
        response, error = _fetch(context, https_url)
        item: dict[str, Any] = {"target": https_url}
        if error:
            item["error"] = error
            failed = True
        else:
            assert response is not None
            value = response.headers.get(header, "")
            item["status_code"] = response.status_code
            item[header] = value
            item["ok"] = bool(value) and validator(value)
            if not item["ok"]:
                failed = True
        findings.append(item)
    evidence = {"findings": findings}
    if failed:
        return check.result(
            CheckStatus.FAIL,
            missing_message,
            evidence=evidence,
            remediation=remediation,
            timestamp=context.now,
        )
    return check.result(
        CheckStatus.PASS,
        f"{header} is present and meets the baseline.",
        evidence=evidence,
        timestamp=context.now,
    )


# parsedate_to_datetime is retained for potential HTTP-date parsing of expiry headers.
_ = parsedate_to_datetime

HTTP_CHECKS = [
    HttpsEnforcedCheck(),
    HstsCheck(),
    CspCheck(),
    FrameOptionsCheck(),
    TlsExpiryCheck(),
]
