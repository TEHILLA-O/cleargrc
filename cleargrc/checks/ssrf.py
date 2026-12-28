"""SSRF guard for outbound HTTP and TLS checks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


class SsrfError(ValueError):
    """Raised when a target resolves to a blocked address."""


def _is_blocked_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return True
    if ip.is_reserved or ip.is_unspecified:
        return True
    return any(ip in network for network in BLOCKED_NETWORKS)


def resolve_host(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise SsrfError(f"Unable to resolve host '{hostname}'") from exc
    addresses = sorted({item[4][0] for item in infos})
    if not addresses:
        raise SsrfError(f"Unable to resolve host '{hostname}'")
    return addresses


def assert_public_url(url: str, *, allow_private: bool = False) -> list[str]:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SsrfError(f"Unsupported URL scheme '{parsed.scheme}'")
    hostname = parsed.hostname
    if not hostname:
        raise SsrfError("URL is missing a hostname")
    if allow_private:
        return []
    if hostname.lower() in BLOCKED_HOSTNAMES or hostname.lower().endswith(".localhost"):
        raise SsrfError(f"Blocked hostname '{hostname}'")
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_blocked_ip(str(literal)):
            raise SsrfError(f"Blocked address '{hostname}'")
        return [str(literal)]
    addresses = resolve_host(hostname)
    blocked = [addr for addr in addresses if _is_blocked_ip(addr)]
    if blocked:
        raise SsrfError(f"Host '{hostname}' resolves to blocked address {blocked[0]}")
    return addresses
