"""Tests for CLI commands using CliRunner."""

import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from confluence_client.cli import cli
from confluence_client.models import Page, Space, SearchResponse, SearchResult, Attachment


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def mock_client():
    with patch("confluence_client.cli._build_client") as m:
        client = MagicMock()
        m.return_value = client
        yield client


class TestRootGroup:
    def test_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "Confluence eToken API client" in result.output

    def test_page_help(self, runner):
        result = runner.invoke(cli, ["page", "--help"])
        assert result.exit_code == 0
        assert "get" in result.output


class TestPageGet:
    def test_success(self, runner, mock_client):
        mock_client.get_page.return_value = Page(
            id="123", title="Hello", space_key="DEV", version=2
        )
        result = runner.invoke(cli, ["page", "get", "123"])
        assert result.exit_code == 0
        assert "[123] Hello" in result.output

    def test_json_output(self, runner, mock_client):
        mock_client.get_page.return_value = Page(
            id="123", title="Hello", space_key="DEV", version=2,
            _raw={"id": "123", "title": "Hello"},
        )
        result = runner.invoke(cli, ["page", "get", "123", "-j"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["id"] == "123"


class TestPageFind:
    def test_found(self, runner, mock_client):
        mock_client.get_page_by_title.return_value = Page(
            id="10", title="Found", space_key="DEV", version=1
        )
        result = runner.invoke(cli, ["page", "find", "-s", "DEV", "-t", "Found"])
        assert result.exit_code == 0
        assert "[10] Found" in result.output

    def test_not_found(self, runner, mock_client):
        mock_client.get_page_by_title.return_value = None
        result = runner.invoke(cli, ["page", "find", "-s", "DEV", "-t", "Nope"])
        assert "not found" in result.output


class TestPageCreate:
    def test_success(self, runner, mock_client):
        mock_client.create_page.return_value = Page(
            id="99", title="New", space_key="DEV", version=1
        )
        result = runner.invoke(cli, ["page", "create", "-s", "DEV", "-t", "New", "-b", "<p>hi</p>"])
        assert result.exit_code == 0
        assert "Created [99] New" in result.output


class TestPageDelete:
    def test_with_confirm(self, runner, mock_client):
        result = runner.invoke(cli, ["page", "delete", "123", "-y"])
        assert result.exit_code == 0
        assert "Deleted page 123" in result.output
        mock_client.delete_page.assert_called_once_with("123")


class TestSearch:
    def test_success(self, runner, mock_client):
        mock_client.search.return_value = SearchResponse(
            results=[SearchResult(title="R1", type="page", url="/x", content_id="1", space_key="DEV")],
            total_size=1,
        )
        result = runner.invoke(cli, ["search", "type=page"])
        assert result.exit_code == 0
        assert "1 result" in result.output
        assert "R1" in result.output


class TestSpaces:
    def test_success(self, runner, mock_client):
        mock_client.get_spaces.return_value = [
            Space(key="DEV", name="Development", type="global"),
        ]
        result = runner.invoke(cli, ["spaces"])
        assert result.exit_code == 0
        assert "[DEV] Development" in result.output


class TestAttachmentList:
    def test_success(self, runner, mock_client):
        mock_client.get_attachments.return_value = [
            Attachment(id="a1", title="f.pdf", media_type="application/pdf", file_size=2048),
        ]
        result = runner.invoke(cli, ["attachment", "list", "123"])
        assert result.exit_code == 0
        assert "f.pdf" in result.output


class TestAdfsCliFlags:
    """Tests that ADFS-related CLI flags are present and passed through."""

    def test_adfs_flags_in_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--auth-mode" in result.output
        assert "--adfs-url" in result.output
        assert "--adfs-realm" in result.output
        assert "--adfs-auth-type" in result.output
        assert "--pkcs11-lib" in result.output
        assert "--pin" in result.output
        assert "--pkcs11-slot" in result.output
        assert "--adfs-username" in result.output
        assert "--adfs-password" in result.output
        assert "--adfs-cert-file" in result.output
        assert "--adfs-cert-key" in result.output

    def test_adfs_certificate_flags_passed(self, runner):
        """Verify ADFS certificate flags are stored in ctx.obj."""
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "adfs",
                "--adfs-url", "https://adfs/trust",
                "--adfs-realm", "https://realm",
                "--adfs-auth-type", "certificate",
                "--pkcs11-lib", "/lib.so",
                "--pin", "1234",
                "--pkcs11-slot", "2",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["auth_mode"] == "adfs"
            assert call_ctx.obj["adfs_url"] == "https://adfs/trust"
            assert call_ctx.obj["adfs_realm"] == "https://realm"
            assert call_ctx.obj["adfs_auth_type"] == "certificate"
            assert call_ctx.obj["pkcs11_lib"] == "/lib.so"
            assert call_ctx.obj["pkcs11_pin"] == "1234"
            assert call_ctx.obj["pkcs11_slot"] == 2

    def test_adfs_userpass_flags_passed(self, runner):
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "adfs",
                "--adfs-url", "https://adfs/trust",
                "--adfs-realm", "https://realm",
                "--adfs-auth-type", "userpass",
                "--adfs-username", "DOMAIN\\user",
                "--adfs-password", "s3cret",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["adfs_auth_type"] == "userpass"
            assert call_ctx.obj["adfs_username"] == "DOMAIN\\user"
            assert call_ctx.obj["adfs_password"] == "s3cret"

    def test_adfs_cert_file_flags_passed(self, runner):
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "adfs",
                "--adfs-url", "https://adfs/trust",
                "--adfs-realm", "https://realm",
                "--adfs-auth-type", "cert_file",
                "--adfs-cert-file", "/cert.pem",
                "--adfs-cert-key", "/key.pem",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["adfs_auth_type"] == "cert_file"
            assert call_ctx.obj["adfs_cert_file"] == "/cert.pem"
            assert call_ctx.obj["adfs_cert_key"] == "/key.pem"

    def test_adfs_kerberos_flags_passed(self, runner):
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "adfs",
                "--adfs-url", "https://adfs/trust",
                "--adfs-realm", "https://realm",
                "--adfs-auth-type", "kerberos",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["adfs_auth_type"] == "kerberos"


class TestOAuthCliFlags:
    """Tests for OAuth CLI flags."""

    def test_oauth_flags_in_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--oauth-token-url" in result.output
        assert "--oauth-client-id" in result.output
        assert "--oauth-client-secret" in result.output
        assert "--oauth-scope" in result.output

    def test_oauth_flags_passed(self, runner):
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "oauth",
                "--oauth-token-url", "https://auth/oauth2/token",
                "--oauth-client-id", "cid",
                "--oauth-client-secret", "csecret",
                "--oauth-scope", "read write",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["auth_mode"] == "oauth"
            assert call_ctx.obj["oauth_token_url"] == "https://auth/oauth2/token"
            assert call_ctx.obj["oauth_client_id"] == "cid"
            assert call_ctx.obj["oauth_client_secret"] == "csecret"
            assert call_ctx.obj["oauth_scope"] == "read write"


class TestCookieCliFlags:
    """Tests for cookie CLI flags."""

    def test_session_cookie_in_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "--session-cookie" in result.output

    def test_cookie_flags_passed(self, runner):
        with patch("confluence_client.cli._build_client") as mock_build:
            mock_build.return_value = MagicMock()
            mock_build.return_value.get_spaces.return_value = []

            result = runner.invoke(cli, [
                "--auth-mode", "cookie",
                "--session-cookie", "JSESSIONID=abc123",
                "spaces",
            ])
            call_ctx = mock_build.call_args[0][0]
            assert call_ctx.obj["auth_mode"] == "cookie"
            assert call_ctx.obj["session_cookie"] == "JSESSIONID=abc123"
