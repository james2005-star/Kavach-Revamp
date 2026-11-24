from __future__ import annotations

from fastapi.testclient import TestClient

import kavach.api as api
from kavach.api import create_app


def client():
    # The injected coordinator keeps tests from constructing live ministers.
    return TestClient(create_app(coordinator=object()))


def test_logo_asset_is_served():
    with client() as c:
        response = c.get("/assets/kavach-shield.png")
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/png"
    assert response.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_old_dashboard_routes_are_gone():
    with client() as c:
        assert c.get("/api/session").status_code == 404
        assert c.get("/api/status").status_code == 404
        assert c.get("/api/catalog").status_code == 404
        assert c.post("/api/login", json={"password": "x"}).status_code == 404
        assert c.post("/api/logout").status_code == 404


def test_old_download_address_redirects_to_the_home_page():
    with client() as c:
        response = c.get("/download", follow_redirects=False)
    assert response.status_code == 308
    assert response.headers["location"] == "/"


def test_pages_stylesheet_is_served():
    with client() as c:
        response = c.get("/assets/pages.css")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/css")


def test_home_page_without_a_build_offers_no_dead_link(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "VSIX_FILE", tmp_path / "kavach.vsix")
    with client() as c:
        response = c.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "not published yet" in response.text
    assert "/downloads/kavach.vsix" not in response.text
    assert "{{" not in response.text
    # The rest of the page does not depend on the build being present.
    assert "Extensions: Install from VSIX" in response.text
    assert "GitHub Copilot agent mode" in response.text
    assert "Claude Code" in response.text
    assert "Shadow mode" in response.text
    assert 'href="/privacy"' in response.text
    assert 'id="limits-title"' in response.text
    # The old dashboard is gone: no form, and the page script calls nothing.
    assert "<form" not in response.text
    assert "fetch(" not in response.text and "XMLHttpRequest" not in response.text


def test_home_page_with_a_build_links_to_it(monkeypatch, tmp_path):
    build = tmp_path / "kavach.vsix"
    build.write_bytes(b"PK\x03\x04" + b"0" * 2044)
    monkeypatch.setattr(api, "VSIX_FILE", build)
    with client() as c:
        response = c.get("/")
    assert response.status_code == 200
    assert response.text.count('href="/downloads/kavach.vsix"') == 3
    assert "not published yet" not in response.text
    assert "2 KB" in response.text
    assert api.hashlib.sha256(build.read_bytes()).hexdigest() in response.text
    assert "{{" not in response.text


def test_download_page_reports_outcomes_separately_and_makes_no_held_out_claim(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "VSIX_FILE", tmp_path / "kavach.vsix")
    with client() as c:
        text = c.get("/").text
    for column in (">Block<", ">Escalate<", ">Allow<"):
        assert column in text
    lowered = text.lower()
    assert "held-out" not in lowered and "held out" not in lowered
    # Accuracy is mentioned once, to say that none is claimed.
    assert lowered.count("accuracy") == 1 and "no accuracy claim" in lowered


def test_vsix_is_404_when_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "VSIX_FILE", tmp_path / "kavach.vsix")
    with client() as c:
        response = c.get("/downloads/kavach.vsix")
    assert response.status_code == 404
    assert "not published" in response.json()["detail"]


def test_vsix_is_served_as_an_attachment_when_present(monkeypatch, tmp_path):
    build = tmp_path / "kavach.vsix"
    build.write_bytes(b"PK\x03\x04 not a real extension")
    monkeypatch.setattr(api, "VSIX_FILE", build)
    with client() as c:
        response = c.get("/downloads/kavach.vsix")
    assert response.status_code == 200
    assert response.content == build.read_bytes()
    assert response.headers["content-type"] == "application/vsix"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith("attachment")
    assert "kavach.vsix" in disposition


def test_downloads_route_serves_only_the_extension():
    with client() as c:
        for path in ("/downloads/", "/downloads/other.vsix", "/downloads/..%2F..%2FREADME.md"):
            assert c.get(path).status_code == 404


def test_privacy_notice_is_rendered_from_the_repository_file():
    with client() as c:
        response = c.get("/privacy")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "<h2>What KAVACH reads</h2>" in response.text
    assert "<code>~/.kavach-vscode/events.jsonl</code>" in response.text
    assert "30 days" in response.text
    assert "<table>" in response.text
    assert "<!--PRIVACY_CONTENT-->" not in response.text


def test_privacy_notice_is_404_when_the_file_is_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "PRIVACY_NOTICE", tmp_path / "PRIVACY.md")
    with client() as c:
        response = c.get("/privacy")
    assert response.status_code == 404


def test_markdown_renderer_escapes_html_and_only_links_safe_targets():
    rendered = api._render_markdown(
        "# Title <script>\n\nText with `code` and **bold** and [a link](/privacy).\n\n"
        "- one\n- two [bad](javascript:alert(1))\n\n| A | B |\n|---|---|\n| 1 | 2 |\n"
    )
    assert "<script>" not in rendered
    assert "<h1>Title &lt;script&gt;</h1>" in rendered
    assert "<code>code</code>" in rendered and "<strong>bold</strong>" in rendered
    assert '<a href="/privacy">a link</a>' in rendered
    assert "javascript:" not in rendered.replace("[bad](javascript:alert(1))", "")
    assert "<li>one</li>" in rendered
    assert "<th>A</th>" in rendered and "<td>2</td>" in rendered
