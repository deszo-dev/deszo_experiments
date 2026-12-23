from pathlib import Path
from types import SimpleNamespace
import time

from fastapi.testclient import TestClient

from app import create_app


class SessionPasswordNeededError(Exception):
    pass


class PhoneCodeInvalidError(Exception):
    pass


class FakeEntity:
    def __init__(self, identifier, title=None, *, is_self=False, username=None) -> None:
        self.id = identifier
        self.title = title
        self.is_self = is_self
        self.username = username


class FakeDialog:
    def __init__(self, entity, name, *, is_user=False, is_group=False, is_channel=False):
        self.entity = entity
        self.name = name
        self.is_user = is_user
        self.is_group = is_group
        self.is_channel = is_channel


class FakeTelegramClient:
    def __init__(self) -> None:
        self.authorized = False
        self.connected = False
        self.logged_out = False
        self.sent_phone = None

    async def connect(self):
        self.connected = True

    async def disconnect(self):
        self.connected = False

    async def is_user_authorized(self):
        return self.authorized

    async def log_out(self):
        self.logged_out = True
        self.authorized = False

    async def send_code_request(self, phone):
        self.sent_phone = phone
        return SimpleNamespace(phone_code_hash="test-code-hash")

    async def sign_in(self, *, phone=None, code=None, phone_code_hash=None, password=None):
        if password is not None:
            if password != "correct horse":
                raise PhoneCodeInvalidError()
            self.authorized = True
            return SimpleNamespace()
        if code == "needs-2fa":
            raise SessionPasswordNeededError()
        if code != "12345":
            raise PhoneCodeInvalidError()
        self.authorized = True
        return SimpleNamespace()

    def iter_dialogs(self, *, limit=None):
        async def iterator():
            yield FakeDialog(
                FakeEntity(321, title="Рабочая группа", username="team"),
                "Рабочая группа",
                is_group=True,
            )
            yield FakeDialog(
                FakeEntity(654, is_self=True),
                "Избранное",
                is_user=True,
            )

        return iterator()


class ExportingFakeTelegramClient(FakeTelegramClient):
    def iter_messages(self, entity, *, reverse, min_id):
        async def iterator():
            if min_id < 1:
                yield SimpleNamespace(
                    id=1,
                    date=None,
                    raw_text="Тестовое сообщение",
                    message="Тестовое сообщение",
                    action=None,
                    sender_id=42,
                    sender=SimpleNamespace(
                        first_name="Тест",
                        last_name="Пользователь",
                        username="tester",
                    ),
                    post_author=None,
                    entities=[],
                    reply_to_msg_id=None,
                    reply_to=None,
                    edit_date=None,
                    views=None,
                    forwards=None,
                    reactions=None,
                    media=None,
                    poll=None,
                )

        return iterator()


def test_authentication_uses_memory_session_and_supports_2fa(tmp_path: Path) -> None:
    created_clients = []

    def client_factory(session, api_id, api_hash):
        client = FakeTelegramClient()
        created_clients.append(client)
        return client

    application = create_app(tmp_path, client_factory=client_factory)
    with TestClient(application) as browser:
        homepage = browser.get("/")
        assert homepage.status_code == 200
        assert "Экспорт Telegram-чата" in homepage.text
        assert browser.get("/static/app.js").status_code == 200
        assert browser.get("/api/state").json()["auth_stage"] == "credentials"

        saved = browser.post(
            "/api/credentials",
            json={"api_id": 12345, "api_hash": "hash-secret"},
        )
        assert saved.status_code == 200
        assert saved.json()["auth_stage"] == "phone"
        assert "hash-secret" not in saved.text
        assert (tmp_path / "sessions" / "telethon" / "settings.json").exists()

        code_requested = browser.post(
            "/api/auth/request-code",
            json={"phone": "+79990000000"},
        )
        assert code_requested.status_code == 200
        assert code_requested.json()["auth_stage"] == "code"
        assert created_clients[0].sent_phone == "+79990000000"

        password_needed = browser.post(
            "/api/auth/verify-code",
            json={"code": "needs-2fa"},
        )
        assert password_needed.status_code == 200
        assert password_needed.json()["auth_stage"] == "password"

        authenticated = browser.post(
            "/api/auth/verify-password",
            json={"password": "correct horse"},
        )
        assert authenticated.status_code == 200
        assert authenticated.json()["auth_stage"] == "chats"
        assert authenticated.json()["authenticated"] is True

        chats = browser.get("/api/chats").json()["items"]
        assert chats == [
            {
                "key": "321",
                "title": "Рабочая группа",
                "type": "group",
                "username": "team",
            },
            {
                "key": "654",
                "title": "Избранное",
                "type": "saved_messages",
                "username": None,
            },
        ]

        logged_out = browser.post("/api/logout")
        assert logged_out.status_code == 200
        assert logged_out.json()["auth_stage"] == "phone"
        assert created_clients[0].logged_out is True

    assert not list(tmp_path.rglob("*.session"))


def test_export_endpoint_writes_result_json(tmp_path: Path) -> None:
    def client_factory(session, api_id, api_hash):
        return ExportingFakeTelegramClient()

    application = create_app(tmp_path, client_factory=client_factory)
    with TestClient(application) as browser:
        browser.post(
            "/api/credentials",
            json={"api_id": 12345, "api_hash": "hash-secret"},
        )
        browser.post(
            "/api/auth/request-code",
            json={"phone": "+79990000000"},
        )
        browser.post("/api/auth/verify-code", json={"code": "12345"})

        items = browser.get("/api/chats").json()["items"]
        started = browser.post("/api/exports", json={"chat_key": items[0]["key"]})
        assert started.status_code == 200

        job = None
        for _ in range(50):
            job = browser.get("/api/exports/current").json()["job"]
            if job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.01)

        assert job is not None
        assert job["status"] == "completed"
        assert job["result_path"].endswith("result.json")
        result_path = tmp_path / job["result_path"]
        assert result_path.exists()
        assert "Тестовое сообщение" in result_path.read_text(encoding="utf-8")
