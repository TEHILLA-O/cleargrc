"""SSRF guard tests."""

import pytest

from cleargrc.checks.ssrf import SsrfError, assert_public_url


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/admin",
        "https://192.168.1.10/status",
        "http://10.0.0.8/",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/",
        "ftp://example.com/file",
    ],
)
def test_ssrf_blocks_private_and_unsupported(url: str):
    with pytest.raises(SsrfError):
        assert_public_url(url)


def test_ssrf_allows_private_when_configured():
    assert_public_url("http://127.0.0.1/", allow_private=True)


def test_ssrf_allows_public_literal():
    addresses = assert_public_url("https://1.1.1.1/")
    assert addresses == ["1.1.1.1"]
