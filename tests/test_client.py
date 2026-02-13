"""Tests for ConfluenceClient using responses mock."""

import json
import pytest
import responses

from confluence_client.client import ConfluenceClient
from confluence_client.exceptions import APIError, AuthenticationError, NotFoundError
from confluence_client.models import Page, Space

BASE = "https://confluence.test.local"
API = f"{BASE}/rest/api"


# ── helpers ─────────────────────────────────────────────────────────

def _page_json(page_id="123", title="Test Page", space_key="DEV", version=1, body="<p>hi</p>"):
    return {
        "id": page_id,
        "title": title,
        "space": {"key": space_key},
        "version": {"number": version},
        "body": {"storage": {"value": body, "representation": "storage"}},
        "status": "current",
        "_links": {},
    }


def _space_json(key="DEV", name="Development", type_="global"):
    return {"key": key, "name": name, "type": type_, "_links": {}}


# ── page tests ──────────────────────────────────────────────────────

class TestGetPage:
    @responses.activate
    def test_success(self, client):
        responses.add(responses.GET, f"{API}/content/123", json=_page_json(), status=200)
        page = client.get_page("123")
        assert isinstance(page, Page)
        assert page.id == "123"
        assert page.title == "Test Page"
        assert page.space_key == "DEV"

    @responses.activate
    def test_not_found(self, client):
        responses.add(responses.GET, f"{API}/content/999", json={}, status=404)
        with pytest.raises(NotFoundError):
            client.get_page("999")

    @responses.activate
    def test_auth_error(self, client):
        responses.add(responses.GET, f"{API}/content/123", json={}, status=401)
        with pytest.raises(AuthenticationError):
            client.get_page("123")


class TestGetPageByTitle:
    @responses.activate
    def test_found(self, client):
        responses.add(
            responses.GET,
            f"{API}/content",
            json={"results": [_page_json()]},
            status=200,
        )
        page = client.get_page_by_title("DEV", "Test Page")
        assert page is not None
        assert page.title == "Test Page"

    @responses.activate
    def test_not_found_returns_none(self, client):
        responses.add(
            responses.GET, f"{API}/content", json={"results": []}, status=200
        )
        page = client.get_page_by_title("DEV", "Nope")
        assert page is None


class TestCreatePage:
    @responses.activate
    def test_success(self, client):
        created = _page_json(page_id="456", title="New Page")
        responses.add(responses.POST, f"{API}/content", json=created, status=200)
        page = client.create_page("DEV", "New Page", "<p>body</p>")
        assert page.id == "456"

    @responses.activate
    def test_with_parent(self, client):
        created = _page_json(page_id="456")
        responses.add(responses.POST, f"{API}/content", json=created, status=200)
        client.create_page("DEV", "Child", "<p>body</p>", parent_id="100")
        body = json.loads(responses.calls[0].request.body)
        assert body["ancestors"] == [{"id": "100"}]


class TestUpdatePage:
    @responses.activate
    def test_success(self, client):
        responses.add(
            responses.GET, f"{API}/content/123", json=_page_json(version=3), status=200
        )
        updated = _page_json(version=4, title="Updated")
        responses.add(responses.PUT, f"{API}/content/123", json=updated, status=200)
        page = client.update_page("123", title="Updated", body="<p>new</p>")
        assert page.version == 4
        body = json.loads(responses.calls[1].request.body)
        assert body["version"]["number"] == 4


class TestDeletePage:
    @responses.activate
    def test_success(self, client):
        responses.add(responses.DELETE, f"{API}/content/123", status=204)
        client.delete_page("123")

    @responses.activate
    def test_not_found(self, client):
        responses.add(responses.DELETE, f"{API}/content/999", status=404)
        with pytest.raises(NotFoundError):
            client.delete_page("999")


# ── search tests ────────────────────────────────────────────────────

class TestSearch:
    @responses.activate
    def test_success(self, client):
        responses.add(
            responses.GET,
            f"{API}/search",
            json={
                "results": [
                    {
                        "title": "Found",
                        "url": "/wiki/x",
                        "excerpt": "snippet",
                        "content": {"id": "10", "type": "page", "space": {"key": "DEV"}},
                    }
                ],
                "totalSize": 1,
            },
            status=200,
        )
        result = client.search("type=page")
        assert result.total_size == 1
        assert result.results[0].title == "Found"


# ── space tests ─────────────────────────────────────────────────────

class TestGetSpaces:
    @responses.activate
    def test_success(self, client):
        responses.add(
            responses.GET,
            f"{API}/space",
            json={"results": [_space_json()], "_links": {}},
            status=200,
        )
        spaces = client.get_spaces()
        assert len(spaces) == 1
        assert spaces[0].key == "DEV"


class TestGetSpace:
    @responses.activate
    def test_success(self, client):
        responses.add(
            responses.GET, f"{API}/space/DEV", json=_space_json(), status=200
        )
        space = client.get_space("DEV")
        assert space.name == "Development"


# ── pagination test ─────────────────────────────────────────────────

class TestPagination:
    @responses.activate
    def test_two_pages(self, client):
        responses.add(
            responses.GET,
            f"{API}/space",
            json={
                "results": [_space_json("A", "Alpha"), _space_json("B", "Beta")],
                "_links": {"next": "/rest/api/space?start=2"},
            },
            status=200,
        )
        responses.add(
            responses.GET,
            f"{API}/space",
            json={
                "results": [_space_json("C", "Charlie")],
                "_links": {},
            },
            status=200,
        )
        spaces = client.get_spaces()
        assert len(spaces) == 3
        assert [s.key for s in spaces] == ["A", "B", "C"]


# ── attachments ─────────────────────────────────────────────────────

class TestAttachments:
    @responses.activate
    def test_list(self, client):
        responses.add(
            responses.GET,
            f"{API}/content/123/child/attachment",
            json={
                "results": [
                    {
                        "id": "att1",
                        "title": "doc.pdf",
                        "extensions": {"mediaType": "application/pdf", "fileSize": 1024},
                        "container": {"id": "123"},
                        "_links": {},
                    }
                ],
                "_links": {},
            },
            status=200,
        )
        atts = client.get_attachments("123")
        assert len(atts) == 1
        assert atts[0].title == "doc.pdf"

    @responses.activate
    def test_upload(self, client, tmp_path):
        test_file = tmp_path / "test.txt"
        test_file.write_text("hello")
        responses.add(
            responses.POST,
            f"{API}/content/123/child/attachment",
            json={
                "results": [
                    {
                        "id": "att2",
                        "title": "test.txt",
                        "extensions": {"mediaType": "text/plain", "fileSize": 5},
                        "container": {"id": "123"},
                        "_links": {},
                    }
                ]
            },
            status=200,
        )
        att = client.upload_attachment("123", str(test_file))
        assert att.title == "test.txt"


# ── error mapping ───────────────────────────────────────────────────

class TestErrorMapping:
    @responses.activate
    def test_500_raises_api_error(self, client):
        responses.add(
            responses.GET, f"{API}/content/1", body="Server Error", status=500
        )
        with pytest.raises(APIError) as exc_info:
            client.get_page("1")
        assert exc_info.value.status_code == 500

    @responses.activate
    def test_403_raises_auth_error(self, client):
        responses.add(responses.GET, f"{API}/content/1", body="Forbidden", status=403)
        with pytest.raises(AuthenticationError):
            client.get_page("1")
