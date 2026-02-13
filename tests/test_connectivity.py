"""Tests for connectivity check."""

import socket
from unittest.mock import patch

import pytest

from confluence_client.connectivity import check_host_reachable
from confluence_client.exceptions import ConnectivityError


class TestCheckHostReachable:
    @patch("confluence_client.connectivity.socket.create_connection")
    def test_success(self, mock_conn):
        mock_conn.return_value.__enter__ = lambda s: s
        mock_conn.return_value.__exit__ = lambda s, *a: None
        check_host_reachable("example.com", 443)
        mock_conn.assert_called_once_with(("example.com", 443), timeout=5.0)

    @patch("confluence_client.connectivity.socket.create_connection")
    def test_failure_raises(self, mock_conn):
        mock_conn.side_effect = OSError("Connection refused")
        with pytest.raises(ConnectivityError, match="Cannot reach"):
            check_host_reachable("unreachable.host", 443)
