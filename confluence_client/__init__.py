"""Confluence eToken API Client."""

from .client import ConfluenceClient
from .config import ConfluenceConfig, load_config
from .connectivity import check_host_reachable
from .exceptions import (
    ADFSError,
    APIError,
    AuthenticationError,
    ConfigError,
    ConfluenceError,
    ConnectivityError,
    NotFoundError,
    TokenError,
)
from .models import Attachment, Page, SearchResponse, SearchResult, Space

__all__ = [
    "ConfluenceClient",
    "ConfluenceConfig",
    "load_config",
    "check_host_reachable",
    "ConfluenceError",
    "ConfigError",
    "ConnectivityError",
    "AuthenticationError",
    "NotFoundError",
    "APIError",
    "TokenError",
    "ADFSError",
    "Page",
    "Space",
    "Attachment",
    "SearchResult",
    "SearchResponse",
]
