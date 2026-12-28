"""Test doubles for GitHub and HTTP."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FakeResponse:
    status_code: int
    payload: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    url: Any = None
    is_redirect: bool = False

    def json(self) -> dict[str, Any]:
        return self.payload


class FakeGitHub:
    token = "test-token"

    def __init__(self, routes: dict[str, FakeResponse]):
        self.routes = routes

    def get(self, path: str) -> FakeResponse:
        if path not in self.routes:
            return FakeResponse(404, {})
        return self.routes[path]


class FakeHttp:
    def __init__(self, responses: dict[str, FakeResponse]):
        self.responses = responses

    def request(self, method: str, url: str) -> FakeResponse:
        if url not in self.responses:
            # Allow prefix match without query strings.
            for key, value in self.responses.items():
                if url.startswith(key):
                    return value
            return FakeResponse(404, headers={})
        return self.responses[url]
