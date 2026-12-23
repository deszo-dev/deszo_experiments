import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from exporter import (
    ExportTarget,
    create_export_directory,
    export_chat,
    sanitize_folder_name,
)


class FloodWaitError(Exception):
    def __init__(self, seconds: int) -> None:
        super().__init__(seconds)
        self.seconds = seconds


class FakeClient:
    def __init__(self, messages, *, flood_after_first: bool = False) -> None:
        self.messages = list(messages)
        self.flood_after_first = flood_after_first
        self.wait_sent = False
        self.min_ids = []

    def iter_messages(self, entity, *, reverse, min_id):
        self.min_ids.append(min_id)

        async def iterator():
            for message in sorted(self.messages, key=lambda item: item.id):
                if message.id <= min_id:
                    continue
                if self.flood_after_first and not self.wait_sent and message.id == 2:
                    self.wait_sent = True
                    raise FloodWaitError(3)
                yield message

        return iterator()


class FailingClient:
    def iter_messages(self, entity, *, reverse, min_id):
        async def iterator():
            raise RuntimeError("network failure")
            yield None

        return iterator()


class MessageEntityUrl:
    def __init__(self, offset, length, url) -> None:
        self.offset = offset
        self.length = length
        self.url = url


class MessageActionChatCreate:
    def __init__(self, title) -> None:
        self.title = title


def make_message(
    identifier,
    text,
    *,
    action=None,
    media=None,
    photo=None,
    file_info=None,
    entities=None,
    reactions=None,
):
    return SimpleNamespace(
        id=identifier,
        date=datetime(2026, 7, 19, 12, identifier, tzinfo=timezone.utc),
        raw_text=text,
        message=text,
        action=action,
        sender_id=42,
        sender=SimpleNamespace(first_name="Павел", last_name="Иванов", username="pavel"),
        post_author=None,
        entities=entities or [],
        reply_to_msg_id=identifier - 1 if identifier > 1 else None,
        reply_to=None,
        edit_date=None,
        views=12,
        forwards=1,
        reactions=reactions,
        media=media,
        poll=None,
        photo=photo,
        voice=False,
        video_note=False,
        video=False,
        audio=False,
        document=None,
        file=file_info,
    )


def target() -> ExportTarget:
    return ExportTarget(
        peer_id="-100777",
        title="Чат: ИИ / тест",
        chat_type="channel",
        username="ai_test",
        entity=object(),
    )


def test_export_is_chronological_utf8_and_resumes_after_flood_wait(tmp_path: Path) -> None:
    reactions = SimpleNamespace(
        results=[
            SimpleNamespace(
                reaction=SimpleNamespace(emoticon="🔥"),
                count=7,
                chosen_order=0,
            )
        ]
    )
    media = SimpleNamespace()
    file_info = SimpleNamespace(
        name="picture.jpg",
        mime_type="image/jpeg",
        size=123,
        duration=None,
    )
    messages = [
        make_message(
            2,
            "Привет 👋 https://example.com",
            entities=[MessageEntityUrl(10, 19, "https://example.com")],
            reactions=reactions,
            media=media,
            photo=object(),
            file_info=file_info,
        ),
        make_message(1, "", action=MessageActionChatCreate("Тестовый чат")),
    ]
    client = FakeClient(messages, flood_after_first=True)
    progress = []
    waited = []

    async def collect_progress(payload):
        progress.append(payload.copy())

    async def fake_sleep(seconds):
        waited.append(seconds)

    result = asyncio.run(
        export_chat(
            client,
            target(),
            tmp_path / "tg_chats",
            progress_callback=collect_progress,
            sleep=fake_sleep,
        )
    )

    raw = result.read_text(encoding="utf-8")
    exported = json.loads(raw)
    assert "Привет 👋" in raw
    assert [message["id"] for message in exported["messages"]] == [1, 2]
    assert exported["schema_version"] == 1
    assert exported["chat"]["title"] == "Чат: ИИ / тест"
    assert exported["messages"][1]["entities"] == [
        {
            "type": "url",
            "offset": 10,
            "length": 19,
            "url": "https://example.com",
        }
    ]
    assert exported["messages"][1]["reactions"][0]["value"] == "🔥"
    assert exported["messages"][1]["media"] == {
        "type": "photo",
        "file_name": "picture.jpg",
        "mime_type": "image/jpeg",
        "size": 123,
        "duration_seconds": None,
    }
    assert exported["messages"][0]["service_action"]["type"] == "ChatCreate"
    assert waited == [3]
    assert client.min_ids == [0, 1]
    assert any(item["status"] == "waiting" for item in progress)
    assert not list(result.parent.glob("*.part"))
    assert list(result.parent.glob("*.jpg")) == []


def test_safe_folder_names_and_collisions_do_not_overwrite(tmp_path: Path) -> None:
    assert sanitize_folder_name("CON") == "_CON"
    assert all(
        character not in '<>:"/\\\\|?*'
        for character in sanitize_folder_name('Чат<>:"/\\\\|?*')
    )

    first = create_export_directory(tmp_path, target())
    second = create_export_directory(tmp_path, target())

    assert first != second
    assert first.exists()
    assert second.exists()
    assert first.name.startswith("Чат_ ИИ _ тест__-100777")
    assert second.name.startswith("Чат_ ИИ _ тест__-100777__")


def test_failed_export_leaves_error_file_without_result_json(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        asyncio.run(export_chat(FailingClient(), target(), tmp_path / "tg_chats"))

    directories = list((tmp_path / "tg_chats").iterdir())
    assert len(directories) == 1
    export_directory = directories[0]
    assert not (export_directory / "result.json").exists()
    assert not (export_directory / "result.json.part").exists()
    assert "RuntimeError" in (export_directory / "export-error.txt").read_text(
        encoding="utf-8"
    )
