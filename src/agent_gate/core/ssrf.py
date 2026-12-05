"""SSRF validation for downstream tool execution URLs."""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class SSRFError(ValueError):
    """Raised when a downstream URL violates SSRF or host allowlist rules."""


def _validate_ip_address(ip: IPAddress) -> None:
    """Reject private, loopback, link-local, multicast, reserved, or unspecified IPs."""
    candidates: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)

    for candidate in candidates:
        if (
            candidate.is_private
            or candidate.is_loopback
            or candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_reserved
            or candidate.is_unspecified
        ):
            raise SSRFError(f"Blocked non-public IP address: {ip}")


async def validate_downstream_url(
    url: str,
    *,
    allowed_hosts: list[str],
    allow_private: bool,
) -> None:
    """Validate scheme, host allowlist, and resolved IP addresses for downstream_url."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError(f"Unsupported URL scheme: {parsed.scheme!r}")

    hostname = parsed.hostname
    if not hostname:
        raise SSRFError("Downstream URL must include a hostname")

    if allowed_hosts:
        normalized_allowlist = {host.strip().lower() for host in allowed_hosts if host.strip()}
        if hostname.lower() not in normalized_allowlist:
            raise SSRFError(f"Host {hostname!r} is not in allowed_downstream_hosts")

    if allow_private:
        return

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        _validate_ip_address(literal_ip)
        return

    port = parsed.port or (443 if scheme == "https" else 80)
    loop = asyncio.get_running_loop()
    try:
        addr_infos = await loop.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise SSRFError(f"Unable to resolve downstream host {hostname!r}: {exc}") from exc

    if not addr_infos:
        raise SSRFError(f"No IP addresses resolved for downstream host {hostname!r}")

    for _, _, _, _, sockaddr in addr_infos:
        addr_str = str(sockaddr[0]).split("%", 1)[0]
        _validate_ip_address(ipaddress.ip_address(addr_str))
