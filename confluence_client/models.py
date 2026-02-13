"""Data models for Confluence API entities."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Page:
    id: str
    title: str
    space_key: str
    version: int
    body: str = ""
    status: str = "current"
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> Page:
        body = ""
        if "body" in data:
            storage = data["body"].get("storage", {})
            body = storage.get("value", "")
        return cls(
            id=str(data["id"]),
            title=data.get("title", ""),
            space_key=data.get("space", {}).get("key", ""),
            version=data.get("version", {}).get("number", 0),
            body=body,
            status=data.get("status", "current"),
            _raw=data,
        )


@dataclass
class Space:
    key: str
    name: str
    type: str
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> Space:
        return cls(
            key=data["key"],
            name=data.get("name", ""),
            type=data.get("type", ""),
            _raw=data,
        )


@dataclass
class Attachment:
    id: str
    title: str
    media_type: str
    file_size: int
    page_id: str = ""
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> Attachment:
        extensions = data.get("extensions", {})
        container = data.get("container", {})
        return cls(
            id=str(data["id"]),
            title=data.get("title", ""),
            media_type=extensions.get("mediaType", ""),
            file_size=extensions.get("fileSize", 0),
            page_id=str(container.get("id", "")),
            _raw=data,
        )


@dataclass
class SearchResult:
    title: str
    type: str
    url: str
    excerpt: str = ""
    content_id: str = ""
    space_key: str = ""
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> SearchResult:
        content = data.get("content", {})
        space = content.get("space", {}) if content else {}
        return cls(
            title=data.get("title", ""),
            type=content.get("type", data.get("entityType", "")),
            url=data.get("url", ""),
            excerpt=data.get("excerpt", ""),
            content_id=str(content.get("id", "")),
            space_key=space.get("key", ""),
            _raw=data,
        )


@dataclass
class SearchResponse:
    results: List[SearchResult]
    total_size: int
    _raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, data: Dict[str, Any]) -> SearchResponse:
        return cls(
            results=[SearchResult.from_api(r) for r in data.get("results", [])],
            total_size=data.get("totalSize", 0),
            _raw=data,
        )
