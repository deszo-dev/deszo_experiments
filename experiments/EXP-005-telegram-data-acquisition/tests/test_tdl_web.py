from pathlib import Path

from fastapi.testclient import TestClient

from tdl_web import create_app


def test_standalone_exporter_and_legacy_route_serve_assets(tmp_path: Path) -> None:
    application = create_app(tmp_path)
    with TestClient(application) as browser:
        homepage = browser.get("/")
        assert homepage.status_code == 200
        assert "EXP-005" in homepage.text
        assert "lead_funnel_demo" not in homepage.text
        tool_page = browser.get("/tools/telegram-export")
        assert tool_page.status_code == 200
        assert "Экспорт Telegram-чата" in tool_page.text
        assert browser.get("/static/tdl_app.js").status_code == 200
        assert browser.get("/static/tdl_styles.css").status_code == 200
        assert homepage.text == tool_page.text

        state = browser.get("/api/state").json()
        assert state["tdl_available"] is False
        assert state["auth_stage"] == "idle"
