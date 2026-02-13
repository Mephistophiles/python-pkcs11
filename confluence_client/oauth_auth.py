"""OAuth 2.0 client credentials authentication for Confluence."""

from __future__ import annotations

from typing import Optional

import requests

from .exceptions import AuthenticationError


def obtain_oauth_token(
    token_url: str,
    client_id: str,
    client_secret: str,
    *,
    scope: Optional[str] = None,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> str:
    """Exchange client credentials for an OAuth 2.0 access token.

    Returns the access_token string.
    """
    data = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if scope:
        data["scope"] = scope

    resp = requests.post(
        token_url,
        data=data,
        headers={"Accept": "application/json"},
        verify=verify_ssl,
        timeout=timeout,
    )
    if not resp.ok:
        raise AuthenticationError(
            f"OAuth token request failed (HTTP {resp.status_code}): {resp.text[:500]}"
        )

    body = resp.json()
    access_token = body.get("access_token")
    if not access_token:
        raise AuthenticationError(
            "OAuth response did not contain access_token"
        )
    return access_token
