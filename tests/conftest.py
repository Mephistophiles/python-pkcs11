"""Shared fixtures for tests."""

import pytest

from confluence_client.config import ConfluenceConfig
from confluence_client.client import ConfluenceClient

BASE_URL = "https://confluence.test.local"
TOKEN = "test-token-123"


@pytest.fixture
def config():
    return ConfluenceConfig(base_url=BASE_URL, token=TOKEN, verify_ssl=False)


@pytest.fixture
def client(config):
    return ConfluenceClient(config)
