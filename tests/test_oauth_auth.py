"""Tests for OAuth 2.0 authentication module."""

import pytest
import responses

from confluence_client.oauth_auth import obtain_oauth_token
from confluence_client.exceptions import AuthenticationError


class TestObtainOauthToken:
    @responses.activate
    def test_success(self):
        token_url = "https://auth.example.com/oauth2/token"
        responses.add(
            responses.POST, token_url,
            json={"access_token": "eyJ0eXAi...", "token_type": "Bearer", "expires_in": 3600},
            status=200,
        )
        token = obtain_oauth_token(token_url, "client-id", "client-secret")
        assert token == "eyJ0eXAi..."

        # Verify request body
        body = responses.calls[0].request.body
        assert "grant_type=client_credentials" in body
        assert "client_id=client-id" in body
        assert "client_secret=client-secret" in body

    @responses.activate
    def test_with_scope(self):
        token_url = "https://auth.example.com/oauth2/token"
        responses.add(
            responses.POST, token_url,
            json={"access_token": "scoped-token", "token_type": "Bearer"},
            status=200,
        )
        token = obtain_oauth_token(
            token_url, "cid", "csecret", scope="read write"
        )
        assert token == "scoped-token"
        body = responses.calls[0].request.body
        assert "scope=read+write" in body

    @responses.activate
    def test_http_error(self):
        token_url = "https://auth.example.com/oauth2/token"
        responses.add(
            responses.POST, token_url,
            json={"error": "invalid_client"}, status=401,
        )
        with pytest.raises(AuthenticationError, match="HTTP 401"):
            obtain_oauth_token(token_url, "bad-id", "bad-secret")

    @responses.activate
    def test_missing_access_token(self):
        token_url = "https://auth.example.com/oauth2/token"
        responses.add(
            responses.POST, token_url,
            json={"token_type": "Bearer"}, status=200,  # no access_token
        )
        with pytest.raises(AuthenticationError, match="access_token"):
            obtain_oauth_token(token_url, "cid", "csecret")
