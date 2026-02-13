"""Tests for config loading."""

import os
import pytest

from confluence_client.config import ConfluenceConfig, load_config
from confluence_client.exceptions import ConfigError


class TestConfluenceConfig:
    def test_host_https(self):
        cfg = ConfluenceConfig(base_url="https://wiki.example.com", token="t")
        assert cfg.host == "wiki.example.com"
        assert cfg.port == 443

    def test_host_http(self):
        cfg = ConfluenceConfig(base_url="http://wiki.local:8090", token="t")
        assert cfg.host == "wiki.local"
        assert cfg.port == 8090

    def test_frozen(self):
        cfg = ConfluenceConfig(base_url="https://x.com", token="t")
        with pytest.raises(AttributeError):
            cfg.base_url = "other"


class TestLoadConfig:
    def test_from_env_vars(self, monkeypatch):
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://wiki.test.com")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "tok-123")
        cfg = load_config()
        assert cfg.base_url == "https://wiki.test.com"
        assert cfg.token == "tok-123"
        assert cfg.verify_ssl is True
        assert cfg.timeout == 30

    def test_explicit_args_override_env(self, monkeypatch):
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://env.url")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "env-token")
        cfg = load_config(base_url="https://arg.url", token="arg-token")
        assert cfg.base_url == "https://arg.url"
        assert cfg.token == "arg-token"

    def test_missing_url_raises(self, monkeypatch):
        monkeypatch.delenv("CONFLUENCE_BASE_URL", raising=False)
        monkeypatch.delenv("CONFLUENCE_TOKEN", raising=False)
        with pytest.raises(ConfigError, match="base_url"):
            load_config()

    def test_missing_token_raises(self, monkeypatch):
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://x.com")
        monkeypatch.delenv("CONFLUENCE_TOKEN", raising=False)
        with pytest.raises(ConfigError, match="token"):
            load_config()

    def test_verify_ssl_false(self, monkeypatch):
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://x.com")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "t")
        monkeypatch.setenv("CONFLUENCE_VERIFY_SSL", "false")
        cfg = load_config()
        assert cfg.verify_ssl is False

    def test_trailing_slash_stripped(self, monkeypatch):
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://x.com/")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "t")
        cfg = load_config()
        assert cfg.base_url == "https://x.com"

    def test_env_file_not_found(self):
        with pytest.raises(ConfigError, match="not found"):
            load_config(env_file="/nonexistent/.env")

    def test_from_env_file(self, tmp_path, monkeypatch):
        monkeypatch.delenv("CONFLUENCE_BASE_URL", raising=False)
        monkeypatch.delenv("CONFLUENCE_TOKEN", raising=False)
        env_file = tmp_path / ".env"
        env_file.write_text(
            "CONFLUENCE_BASE_URL=https://from-file.com\n"
            "CONFLUENCE_TOKEN=file-token\n"
        )
        cfg = load_config(env_file=str(env_file))
        assert cfg.base_url == "https://from-file.com"
        assert cfg.token == "file-token"


class TestLoadConfigAdfs:
    """Tests for ADFS auth mode config loading."""

    _ALL_VARS = (
        "CONFLUENCE_BASE_URL", "CONFLUENCE_TOKEN", "CONFLUENCE_AUTH_MODE",
        "ADFS_URL", "ADFS_REALM", "ADFS_AUTH_TYPE",
        "PKCS11_LIB", "PKCS11_PIN", "PKCS11_SLOT",
        "ADFS_USERNAME", "ADFS_PASSWORD", "ADFS_CERT_FILE", "ADFS_CERT_KEY",
        "OAUTH_TOKEN_URL", "OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OAUTH_SCOPE",
        "CONFLUENCE_SESSION_COOKIE",
    )

    def _clear_env(self, monkeypatch):
        for var in self._ALL_VARS:
            monkeypatch.delenv(var, raising=False)

    def test_adfs_certificate_from_env_vars(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_AUTH_MODE", "adfs")
        monkeypatch.setenv("ADFS_URL", "https://adfs.test.com/trust")
        monkeypatch.setenv("ADFS_REALM", "https://confluence.test.com")
        monkeypatch.setenv("PKCS11_LIB", "/usr/lib/libeToken.so")
        monkeypatch.setenv("PKCS11_PIN", "1234")
        monkeypatch.setenv("PKCS11_SLOT", "2")

        cfg = load_config()
        assert cfg.auth_mode == "adfs"
        assert cfg.adfs_auth_type == "certificate"
        assert cfg.adfs_url == "https://adfs.test.com/trust"
        assert cfg.adfs_realm == "https://confluence.test.com"
        assert cfg.pkcs11_lib == "/usr/lib/libeToken.so"
        assert cfg.pkcs11_pin == "1234"
        assert cfg.pkcs11_slot == 2
        assert cfg.token is None

    def test_adfs_auto_detect(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("ADFS_URL", "https://adfs.test.com/trust")
        monkeypatch.setenv("ADFS_REALM", "https://realm")
        monkeypatch.setenv("PKCS11_LIB", "/lib.so")
        cfg = load_config()
        assert cfg.auth_mode == "adfs"

    def test_token_mode_when_token_present(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "my-token")
        monkeypatch.setenv("ADFS_URL", "https://adfs.test.com/trust")
        cfg = load_config()
        assert cfg.auth_mode == "token"
        assert cfg.token == "my-token"

    def test_adfs_missing_adfs_url_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="adfs_url"):
            load_config(auth_mode="adfs")

    def test_adfs_missing_realm_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="adfs_realm"):
            load_config(auth_mode="adfs", adfs_url="https://adfs/trust")

    def test_adfs_missing_pkcs11_lib_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="pkcs11_lib"):
            load_config(auth_mode="adfs", adfs_url="https://adfs/trust", adfs_realm="https://realm")

    def test_invalid_auth_mode_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="Invalid auth_mode"):
            load_config(auth_mode="ntlm")

    def test_invalid_adfs_auth_type_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="Invalid adfs_auth_type"):
            load_config(
                auth_mode="adfs", adfs_url="https://adfs/trust",
                adfs_realm="https://realm", adfs_auth_type="magic",
            )

    def test_backward_compat_token_mode(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://wiki.test.com")
        monkeypatch.setenv("CONFLUENCE_TOKEN", "tok-123")
        cfg = load_config()
        assert cfg.auth_mode == "token"
        assert cfg.token == "tok-123"
        assert cfg.adfs_url is None

    def test_explicit_args_override_env(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("ADFS_URL", "https://env-adfs/trust")
        cfg = load_config(
            auth_mode="adfs",
            adfs_url="https://arg-adfs/trust",
            adfs_realm="https://realm",
            pkcs11_lib="/arg/lib.so",
            pkcs11_slot=3,
        )
        assert cfg.adfs_url == "https://arg-adfs/trust"
        assert cfg.pkcs11_slot == 3

    def test_pkcs11_slot_default(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_AUTH_MODE", "adfs")
        monkeypatch.setenv("ADFS_URL", "https://adfs/trust")
        monkeypatch.setenv("ADFS_REALM", "https://realm")
        monkeypatch.setenv("PKCS11_LIB", "/lib.so")
        cfg = load_config()
        assert cfg.pkcs11_slot == 0

    # ── ADFS userpass ────────────────────────────────────────────────

    def test_adfs_userpass(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        cfg = load_config(
            auth_mode="adfs", adfs_url="https://adfs/trust",
            adfs_realm="https://realm", adfs_auth_type="userpass",
            adfs_username="DOMAIN\\user",
        )
        assert cfg.adfs_auth_type == "userpass"
        assert cfg.adfs_username == "DOMAIN\\user"

    def test_adfs_userpass_missing_username_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="adfs_username"):
            load_config(
                auth_mode="adfs", adfs_url="https://adfs/trust",
                adfs_realm="https://realm", adfs_auth_type="userpass",
            )

    # ── ADFS cert_file ───────────────────────────────────────────────

    def test_adfs_cert_file(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        cfg = load_config(
            auth_mode="adfs", adfs_url="https://adfs/trust",
            adfs_realm="https://realm", adfs_auth_type="cert_file",
            adfs_cert_file="/cert.pem", adfs_cert_key="/key.pem",
        )
        assert cfg.adfs_auth_type == "cert_file"
        assert cfg.adfs_cert_file == "/cert.pem"
        assert cfg.adfs_cert_key == "/key.pem"

    def test_adfs_cert_file_missing_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="adfs_cert_file"):
            load_config(
                auth_mode="adfs", adfs_url="https://adfs/trust",
                adfs_realm="https://realm", adfs_auth_type="cert_file",
            )

    # ── ADFS kerberos ────────────────────────────────────────────────

    def test_adfs_kerberos_no_extra_required(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        cfg = load_config(
            auth_mode="adfs", adfs_url="https://adfs/trust",
            adfs_realm="https://realm", adfs_auth_type="kerberos",
        )
        assert cfg.adfs_auth_type == "kerberos"

    # ── ADFS auth_type from env ──────────────────────────────────────

    def test_adfs_auth_type_from_env(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_AUTH_MODE", "adfs")
        monkeypatch.setenv("ADFS_URL", "https://adfs/trust")
        monkeypatch.setenv("ADFS_REALM", "https://realm")
        monkeypatch.setenv("ADFS_AUTH_TYPE", "userpass")
        monkeypatch.setenv("ADFS_USERNAME", "user")
        cfg = load_config()
        assert cfg.adfs_auth_type == "userpass"


class TestLoadConfigOAuth:
    """Tests for OAuth auth mode config loading."""

    def _clear_env(self, monkeypatch):
        for var in TestLoadConfigAdfs._ALL_VARS:
            monkeypatch.delenv(var, raising=False)

    def test_oauth_from_env(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_AUTH_MODE", "oauth")
        monkeypatch.setenv("OAUTH_TOKEN_URL", "https://auth/oauth2/token")
        monkeypatch.setenv("OAUTH_CLIENT_ID", "cid")
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", "csecret")
        monkeypatch.setenv("OAUTH_SCOPE", "read")

        cfg = load_config()
        assert cfg.auth_mode == "oauth"
        assert cfg.oauth_token_url == "https://auth/oauth2/token"
        assert cfg.oauth_client_id == "cid"
        assert cfg.oauth_client_secret == "csecret"
        assert cfg.oauth_scope == "read"

    def test_oauth_auto_detect(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("OAUTH_TOKEN_URL", "https://auth/token")
        monkeypatch.setenv("OAUTH_CLIENT_ID", "cid")
        monkeypatch.setenv("OAUTH_CLIENT_SECRET", "csecret")
        cfg = load_config()
        assert cfg.auth_mode == "oauth"

    def test_oauth_missing_token_url_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="oauth_token_url"):
            load_config(auth_mode="oauth")

    def test_oauth_missing_client_id_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="oauth_client_id"):
            load_config(auth_mode="oauth", oauth_token_url="https://auth/token")

    def test_oauth_missing_client_secret_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="oauth_client_secret"):
            load_config(
                auth_mode="oauth",
                oauth_token_url="https://auth/token",
                oauth_client_id="cid",
            )


class TestLoadConfigCookie:
    """Tests for cookie auth mode config loading."""

    def _clear_env(self, monkeypatch):
        for var in TestLoadConfigAdfs._ALL_VARS:
            monkeypatch.delenv(var, raising=False)

    def test_cookie_from_env(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_AUTH_MODE", "cookie")
        monkeypatch.setenv("CONFLUENCE_SESSION_COOKIE", "JSESSIONID=abc123")

        cfg = load_config()
        assert cfg.auth_mode == "cookie"
        assert cfg.session_cookie == "JSESSIONID=abc123"

    def test_cookie_auto_detect(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        monkeypatch.setenv("CONFLUENCE_SESSION_COOKIE", "abc123")
        cfg = load_config()
        assert cfg.auth_mode == "cookie"

    def test_cookie_missing_raises(self, monkeypatch):
        self._clear_env(monkeypatch)
        monkeypatch.setenv("CONFLUENCE_BASE_URL", "https://confluence.test.com")
        with pytest.raises(ConfigError, match="session_cookie"):
            load_config(auth_mode="cookie")
