"""Configuration loading from env vars / .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

from .exceptions import ConfigError

_VALID_AUTH_MODES = ("token", "adfs", "oauth", "cookie")
_VALID_ADFS_AUTH_TYPES = ("certificate", "userpass", "cert_file", "kerberos")


@dataclass(frozen=True)
class ConfluenceConfig:
    """Immutable Confluence connection settings."""

    base_url: str
    token: Optional[str] = None
    verify_ssl: bool = True
    timeout: int = 30
    # Auth mode: token | adfs | oauth | cookie
    auth_mode: str = "token"
    # ── ADFS common ──
    adfs_url: Optional[str] = None
    adfs_realm: Optional[str] = None
    adfs_auth_type: str = "certificate"
    # ADFS certificate (PKCS#11 eToken)
    pkcs11_lib: Optional[str] = None
    pkcs11_pin: Optional[str] = None
    pkcs11_slot: int = 0
    # ADFS userpass
    adfs_username: Optional[str] = None
    adfs_password: Optional[str] = None
    # ADFS cert_file (mTLS with PEM files)
    adfs_cert_file: Optional[str] = None
    adfs_cert_key: Optional[str] = None
    # ── OAuth 2.0 ──
    oauth_token_url: Optional[str] = None
    oauth_client_id: Optional[str] = None
    oauth_client_secret: Optional[str] = None
    oauth_scope: Optional[str] = None
    # ── Cookie ──
    session_cookie: Optional[str] = None

    @property
    def host(self) -> str:
        return urlparse(self.base_url).hostname or ""

    @property
    def port(self) -> int:
        parsed = urlparse(self.base_url)
        if parsed.port:
            return parsed.port
        return 443 if parsed.scheme == "https" else 80


def load_config(
    *,
    base_url: Optional[str] = None,
    token: Optional[str] = None,
    verify_ssl: Optional[bool] = None,
    timeout: Optional[int] = None,
    env_file: Optional[str] = None,
    auth_mode: Optional[str] = None,
    # ADFS
    adfs_url: Optional[str] = None,
    adfs_realm: Optional[str] = None,
    adfs_auth_type: Optional[str] = None,
    pkcs11_lib: Optional[str] = None,
    pkcs11_pin: Optional[str] = None,
    pkcs11_slot: Optional[int] = None,
    adfs_username: Optional[str] = None,
    adfs_password: Optional[str] = None,
    adfs_cert_file: Optional[str] = None,
    adfs_cert_key: Optional[str] = None,
    # OAuth
    oauth_token_url: Optional[str] = None,
    oauth_client_id: Optional[str] = None,
    oauth_client_secret: Optional[str] = None,
    oauth_scope: Optional[str] = None,
    # Cookie
    session_cookie: Optional[str] = None,
) -> ConfluenceConfig:
    """Build config with priority: explicit args > env vars > .env file."""
    if env_file:
        path = Path(env_file)
        if not path.is_file():
            raise ConfigError(f".env file not found: {env_file}")
        load_dotenv(path, override=True)
    else:
        load_dotenv()  # default .env lookup

    def _resolve(arg: Optional[str], env_var: str) -> Optional[str]:
        return arg or os.getenv(env_var, "") or None

    resolved_url = base_url or os.getenv("CONFLUENCE_BASE_URL", "")
    resolved_token = _resolve(token, "CONFLUENCE_TOKEN")
    resolved_adfs_url = _resolve(adfs_url, "ADFS_URL")
    resolved_adfs_realm = _resolve(adfs_realm, "ADFS_REALM")
    resolved_pkcs11_lib = _resolve(pkcs11_lib, "PKCS11_LIB")
    resolved_pkcs11_pin = _resolve(pkcs11_pin, "PKCS11_PIN")
    resolved_adfs_username = _resolve(adfs_username, "ADFS_USERNAME")
    resolved_adfs_password = _resolve(adfs_password, "ADFS_PASSWORD")
    resolved_adfs_cert_file = _resolve(adfs_cert_file, "ADFS_CERT_FILE")
    resolved_adfs_cert_key = _resolve(adfs_cert_key, "ADFS_CERT_KEY")
    resolved_oauth_token_url = _resolve(oauth_token_url, "OAUTH_TOKEN_URL")
    resolved_oauth_client_id = _resolve(oauth_client_id, "OAUTH_CLIENT_ID")
    resolved_oauth_client_secret = _resolve(oauth_client_secret, "OAUTH_CLIENT_SECRET")
    resolved_oauth_scope = _resolve(oauth_scope, "OAUTH_SCOPE")
    resolved_session_cookie = _resolve(session_cookie, "CONFLUENCE_SESSION_COOKIE")

    slot_env = os.getenv("PKCS11_SLOT")
    if pkcs11_slot is not None:
        resolved_slot = pkcs11_slot
    elif slot_env is not None:
        resolved_slot = int(slot_env)
    else:
        resolved_slot = 0

    resolved_adfs_auth_type = (
        adfs_auth_type or os.getenv("ADFS_AUTH_TYPE", "") or "certificate"
    )

    # ── Auto-detect auth mode ──
    if auth_mode:
        resolved_mode = auth_mode
    else:
        env_mode = os.getenv("CONFLUENCE_AUTH_MODE", "")
        if env_mode:
            resolved_mode = env_mode
        elif resolved_adfs_url and not resolved_token:
            resolved_mode = "adfs"
        elif resolved_oauth_token_url and not resolved_token:
            resolved_mode = "oauth"
        elif resolved_session_cookie and not resolved_token:
            resolved_mode = "cookie"
        else:
            resolved_mode = "token"

    if resolved_mode not in _VALID_AUTH_MODES:
        raise ConfigError(
            f"Invalid auth_mode: {resolved_mode!r} "
            f"(expected one of {', '.join(_VALID_AUTH_MODES)})"
        )

    if not resolved_url:
        raise ConfigError(
            "base_url is required (set CONFLUENCE_BASE_URL or pass --base-url)"
        )
    resolved_url = resolved_url.rstrip("/")

    # ── Per-mode validation ──
    if resolved_mode == "token":
        if not resolved_token:
            raise ConfigError(
                "token is required (set CONFLUENCE_TOKEN or pass --token)"
            )

    elif resolved_mode == "adfs":
        if not resolved_adfs_url:
            raise ConfigError(
                "adfs_url is required for ADFS auth (set ADFS_URL or pass --adfs-url)"
            )
        if not resolved_adfs_realm:
            raise ConfigError(
                "adfs_realm is required for ADFS auth (set ADFS_REALM or pass --adfs-realm)"
            )
        if resolved_adfs_auth_type not in _VALID_ADFS_AUTH_TYPES:
            raise ConfigError(
                f"Invalid adfs_auth_type: {resolved_adfs_auth_type!r} "
                f"(expected one of {', '.join(_VALID_ADFS_AUTH_TYPES)})"
            )
        if resolved_adfs_auth_type == "certificate":
            if not resolved_pkcs11_lib:
                raise ConfigError(
                    "pkcs11_lib is required for ADFS certificate auth "
                    "(set PKCS11_LIB or pass --pkcs11-lib)"
                )
        elif resolved_adfs_auth_type == "userpass":
            if not resolved_adfs_username:
                raise ConfigError(
                    "adfs_username is required for ADFS userpass auth "
                    "(set ADFS_USERNAME or pass --adfs-username)"
                )
        elif resolved_adfs_auth_type == "cert_file":
            if not resolved_adfs_cert_file:
                raise ConfigError(
                    "adfs_cert_file is required for ADFS cert_file auth "
                    "(set ADFS_CERT_FILE or pass --adfs-cert-file)"
                )
        # kerberos — no extra required fields

    elif resolved_mode == "oauth":
        if not resolved_oauth_token_url:
            raise ConfigError(
                "oauth_token_url is required for OAuth auth "
                "(set OAUTH_TOKEN_URL or pass --oauth-token-url)"
            )
        if not resolved_oauth_client_id:
            raise ConfigError(
                "oauth_client_id is required for OAuth auth "
                "(set OAUTH_CLIENT_ID or pass --oauth-client-id)"
            )
        if not resolved_oauth_client_secret:
            raise ConfigError(
                "oauth_client_secret is required for OAuth auth "
                "(set OAUTH_CLIENT_SECRET or pass --oauth-client-secret)"
            )

    elif resolved_mode == "cookie":
        if not resolved_session_cookie:
            raise ConfigError(
                "session_cookie is required for cookie auth "
                "(set CONFLUENCE_SESSION_COOKIE or pass --session-cookie)"
            )

    if verify_ssl is not None:
        ssl = verify_ssl
    else:
        ssl = os.getenv("CONFLUENCE_VERIFY_SSL", "true").lower() not in ("0", "false", "no")

    if timeout is not None:
        tout = timeout
    else:
        tout = int(os.getenv("CONFLUENCE_TIMEOUT", "30"))

    return ConfluenceConfig(
        base_url=resolved_url,
        token=resolved_token,
        verify_ssl=ssl,
        timeout=tout,
        auth_mode=resolved_mode,
        adfs_url=resolved_adfs_url,
        adfs_realm=resolved_adfs_realm,
        adfs_auth_type=resolved_adfs_auth_type,
        pkcs11_lib=resolved_pkcs11_lib,
        pkcs11_pin=resolved_pkcs11_pin,
        pkcs11_slot=resolved_slot,
        adfs_username=resolved_adfs_username,
        adfs_password=resolved_adfs_password,
        adfs_cert_file=resolved_adfs_cert_file,
        adfs_cert_key=resolved_adfs_cert_key,
        oauth_token_url=resolved_oauth_token_url,
        oauth_client_id=resolved_oauth_client_id,
        oauth_client_secret=resolved_oauth_client_secret,
        oauth_scope=resolved_oauth_scope,
        session_cookie=resolved_session_cookie,
    )
