"""Confluence REST API client."""

from __future__ import annotations

import getpass
import logging
from pathlib import Path
from typing import Any, BinaryIO, Dict, Generator, List, Optional, Union

import requests

from .config import ConfluenceConfig
from .connectivity import check_host_reachable
from .exceptions import APIError, AuthenticationError, NotFoundError

from .models import Attachment, Page, SearchResponse, Space

logger = logging.getLogger(__name__)

_STATUS_MAP = {
    401: AuthenticationError,
    403: AuthenticationError,
    404: NotFoundError,
}


class ConfluenceClient:
    """High-level Confluence Server/DC REST API wrapper."""

    API_BASE = "/rest/api"

    def __init__(self, config: ConfluenceConfig, *, check_vpn: bool = False) -> None:
        self.config = config
        self._session = requests.Session()
        self._session.headers["Accept"] = "application/json"
        self._session.verify = config.verify_ssl

        if check_vpn:
            check_host_reachable(config.host, config.port)

        if config.auth_mode == "adfs":
            self._authenticate_adfs()
        elif config.auth_mode == "oauth":
            self._authenticate_oauth()
        elif config.auth_mode == "cookie":
            self._authenticate_cookie()
        else:
            self._session.headers["Authorization"] = f"Bearer {config.token}"

    def _authenticate_adfs(self) -> None:
        from .adfs_auth import authenticate_adfs

        cfg = self.config
        # Resolve secrets that may require prompting
        pin = cfg.pkcs11_pin
        if cfg.adfs_auth_type == "certificate" and not pin:
            pin = getpass.getpass("eToken PIN: ")
        password = cfg.adfs_password
        if cfg.adfs_auth_type == "userpass" and not password:
            password = getpass.getpass("ADFS password: ")

        cookies = authenticate_adfs(
            adfs_url=cfg.adfs_url,
            realm=cfg.adfs_realm,
            confluence_base_url=cfg.base_url,
            adfs_auth_type=cfg.adfs_auth_type,
            pkcs11_lib=cfg.pkcs11_lib,
            pin=pin,
            pkcs11_slot=cfg.pkcs11_slot,
            username=cfg.adfs_username,
            password=password,
            cert_file=cfg.adfs_cert_file,
            cert_key=cfg.adfs_cert_key,
            verify_ssl=cfg.verify_ssl,
            timeout=cfg.timeout,
        )
        self._session.cookies.update(cookies)

    def _authenticate_oauth(self) -> None:
        from .oauth_auth import obtain_oauth_token

        cfg = self.config
        access_token = obtain_oauth_token(
            token_url=cfg.oauth_token_url,
            client_id=cfg.oauth_client_id,
            client_secret=cfg.oauth_client_secret,
            scope=cfg.oauth_scope,
            verify_ssl=cfg.verify_ssl,
            timeout=cfg.timeout,
        )
        self._session.headers["Authorization"] = f"Bearer {access_token}"

    def _authenticate_cookie(self) -> None:
        cookie_str = self.config.session_cookie
        # Support "NAME=VALUE" or just "VALUE" (defaults to JSESSIONID)
        if "=" in cookie_str:
            name, _, value = cookie_str.partition("=")
        else:
            name, value = "JSESSIONID", cookie_str
        self._session.cookies.set(name, value)

    # ── internal helpers ────────────────────────────────────────────

    def _url(self, path: str) -> str:
        return f"{self.config.base_url}{self.API_BASE}{path}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
        data: Any = None,
        files: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        stream: bool = False,
    ) -> requests.Response:
        url = self._url(path)
        logger.debug("%s %s params=%s", method, url, params)

        merged_headers = {}
        if headers:
            merged_headers.update(headers)

        resp = self._session.request(
            method,
            url,
            params=params,
            json=json,
            data=data,
            files=files,
            headers=merged_headers,
            timeout=self.config.timeout,
            stream=stream,
        )

        if resp.ok:
            return resp

        exc_cls = _STATUS_MAP.get(resp.status_code)
        if exc_cls:
            raise exc_cls(resp.text)

        raise APIError(resp.status_code, resp.reason, resp.text)

    def _paginate(
        self, path: str, params: Optional[Dict[str, Any]] = None, limit: int = 25
    ) -> Generator[Dict[str, Any], None, None]:
        params = dict(params or {})
        params.setdefault("limit", limit)
        start = 0
        while True:
            params["start"] = start
            resp = self._request("GET", path, params=params)
            body = resp.json()
            results = body.get("results", [])
            yield from results
            links = body.get("_links", {})
            if "next" not in links or not results:
                break
            start += len(results)

    # ── pages ───────────────────────────────────────────────────────

    def get_page(
        self, page_id: str, *, expand: str = "body.storage,version,space"
    ) -> Page:
        resp = self._request("GET", f"/content/{page_id}", params={"expand": expand})
        return Page.from_api(resp.json())

    def get_page_by_title(
        self, space_key: str, title: str, *, expand: str = "body.storage,version,space"
    ) -> Optional[Page]:
        resp = self._request(
            "GET",
            "/content",
            params={
                "spaceKey": space_key,
                "title": title,
                "expand": expand,
                "limit": 1,
            },
        )
        results = resp.json().get("results", [])
        return Page.from_api(results[0]) if results else None

    def create_page(
        self,
        space_key: str,
        title: str,
        body: str,
        *,
        parent_id: Optional[str] = None,
        representation: str = "storage",
    ) -> Page:
        payload: Dict[str, Any] = {
            "type": "page",
            "title": title,
            "space": {"key": space_key},
            "body": {representation: {"value": body, "representation": representation}},
        }
        if parent_id:
            payload["ancestors"] = [{"id": parent_id}]

        resp = self._request("POST", "/content", json=payload)
        return Page.from_api(resp.json())

    def update_page(
        self,
        page_id: str,
        *,
        title: Optional[str] = None,
        body: Optional[str] = None,
        version_message: Optional[str] = None,
        representation: str = "storage",
    ) -> Page:
        current = self.get_page(page_id)
        new_version = current.version + 1
        payload: Dict[str, Any] = {
            "type": "page",
            "title": title or current.title,
            "version": {"number": new_version},
        }
        if version_message:
            payload["version"]["message"] = version_message

        if body is not None:
            payload["body"] = {
                representation: {"value": body, "representation": representation}
            }

        resp = self._request("PUT", f"/content/{page_id}", json=payload)
        return Page.from_api(resp.json())

    def delete_page(self, page_id: str) -> None:
        self._request("DELETE", f"/content/{page_id}")

    # ── search ──────────────────────────────────────────────────────

    def search(self, cql: str, *, limit: int = 25) -> SearchResponse:
        resp = self._request(
            "GET", "/search", params={"cql": cql, "limit": limit}
        )
        return SearchResponse.from_api(resp.json())

    # ── spaces ──────────────────────────────────────────────────────

    def get_spaces(
        self, *, type: Optional[str] = None, limit: int = 25
    ) -> List[Space]:
        params: Dict[str, Any] = {}
        if type:
            params["type"] = type
        return [Space.from_api(s) for s in self._paginate("/space", params, limit)]

    def get_space(self, space_key: str) -> Space:
        resp = self._request("GET", f"/space/{space_key}")
        return Space.from_api(resp.json())

    # ── attachments ─────────────────────────────────────────────────

    def get_attachments(self, page_id: str) -> List[Attachment]:
        return [
            Attachment.from_api(a)
            for a in self._paginate(f"/content/{page_id}/child/attachment")
        ]

    def upload_attachment(
        self,
        page_id: str,
        file: Union[str, Path, BinaryIO],
        *,
        filename: Optional[str] = None,
        comment: Optional[str] = None,
    ) -> Attachment:
        headers = {"X-Atlassian-Token": "nocheck"}
        if isinstance(file, (str, Path)):
            path = Path(file)
            filename = filename or path.name
            fp = open(path, "rb")
            close = True
        else:
            fp = file
            filename = filename or getattr(fp, "name", "upload")
            close = False

        try:
            files_payload = {"file": (filename, fp)}
            data = {}
            if comment:
                data["comment"] = comment
            resp = self._request(
                "POST",
                f"/content/{page_id}/child/attachment",
                files=files_payload,
                data=data or None,
                headers=headers,
            )
        finally:
            if close:
                fp.close()

        results = resp.json().get("results", [])
        return Attachment.from_api(results[0])

    def download_attachment(
        self, page_id: str, filename: str, *, dest: Optional[Union[str, Path]] = None
    ) -> Path:
        attachments = self.get_attachments(page_id)
        match = next((a for a in attachments if a.title == filename), None)
        if match is None:
            raise NotFoundError(f"Attachment '{filename}' not found on page {page_id}")

        download_path = match._raw.get("_links", {}).get("download", "")
        if not download_path:
            raise NotFoundError(f"No download link for attachment '{filename}'")

        url = f"{self.config.base_url}{download_path}"
        resp = self._session.get(url, timeout=self.config.timeout, stream=True)
        resp.raise_for_status()

        dest_path = Path(dest) if dest else Path(filename)
        with open(dest_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)
        return dest_path
