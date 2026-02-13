"""Confluence API client exceptions."""


class ConfluenceError(Exception):
    """Base exception for all Confluence client errors."""


class ConfigError(ConfluenceError):
    """Configuration is missing or invalid."""


class ConnectivityError(ConfluenceError):
    """Host is unreachable (VPN down, DNS failure, etc.)."""


class AuthenticationError(ConfluenceError):
    """401 — invalid or expired token."""


class NotFoundError(ConfluenceError):
    """404 — page / space / attachment not found."""


class TokenError(ConfluenceError):
    """PKCS#11 token access error (missing token, wrong PIN, no cert/key)."""


class ADFSError(ConfluenceError):
    """ADFS WS-Trust authentication error."""


class APIError(ConfluenceError):
    """Any other non-2xx response from Confluence REST API."""

    def __init__(self, status_code: int, message: str, response_body: str = ""):
        self.status_code = status_code
        self.response_body = response_body
        super().__init__(f"HTTP {status_code}: {message}")
