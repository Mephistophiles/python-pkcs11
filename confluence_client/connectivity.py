"""Host reachability check via TCP socket."""

from __future__ import annotations

import socket

from .exceptions import ConnectivityError


def check_host_reachable(host: str, port: int = 443, timeout: float = 5.0) -> None:
    """Raise ConnectivityError if host:port is unreachable."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        raise ConnectivityError(
            f"Cannot reach {host}:{port} — is VPN connected? ({exc})"
        ) from exc
