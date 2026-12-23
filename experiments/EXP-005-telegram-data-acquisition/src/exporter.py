"""Export a Telegram dialog to a compact, stable JSON document."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable


ProgressCallback = Callable[[dict[str, Any]], Awaitable[None] | None]
SleepFunction = Callable[[float], Awaitable[Any]]

_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}
_UNSAFE_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


@dataclass(frozen=True)
class ExportTarget:
    """A dialog selected by the authenticated user."""

    peer_id: str
    title: str
    chat_type: str
    username: str | None
    entity: Any


def sanitize_folder_name(value: str, fallback: str = "chat") -> str:
    """Make a human-readable, Windows-safe folder name."""

    cleaned = _UNSAFE_FILENAME_CHARS.sub("_", value).strip(" .")
    if not cleaned:
        cleaned = fallback

    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"

    cleaned = cleaned[:80].rstrip(" .")
    return cleaned or fallback


def create_export_directory(output_root: Path, target: ExportTarget) -> Path:
    """Create a new output directory without overwriting a prior export."""

    output_root.mkdir(parents=True, exist_ok=True)
    title = sanitize_folder_name(target.title)
    peer_id = sanitize_folder_name(str(target.peer_id), fallback="peer")
    base_name = f"{title}__{peer_id}"

    for attempt in range(1000):
        suffix = ""
        if attempt:
            timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            suffix = f"__{timestamp}" if attempt == 1 else f"__{timestamp}_{attempt}"
        candidate = output_root / f"{base_name}{suffix}"
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            continue

    raise RuntimeError("Не удалось подобрать свободную папку для экспорта.")


async def export_chat(
    client: Any,
    target: ExportTarget,
    output_root: Path,
    *,
    progress_callback: ProgressCallback | None = None,
    sleep: SleepFunction = asyncio.sleep,
) -> Path:
    """Write a complete, chronological JSON export and return its final path."""

    export_directory = create_export_directory(output_root, target)
    partial_path = export_directory / "result.json.part"
    result_path = export_directory / "result.json"
    exported_messages = 0

    await _notify(
        progress_callback,
        status="exporting",
        exported_messages=exported_messages,
        output_directory=str(export_directory),
    )

    try:
        with partial_path.open("w", encoding="utf-8", newline="\n") as handle:
            _write_document_start(handle, target)
            first_message = True

            async for message in _iter_messages_with_flood_wait(
                client,
                target.entity,
                exported_messages,
                progress_callback,
                sleep,
            ):
                if not first_message:
                    handle.write(",\n")
                handle.write("    ")
                handle.write(_indented_json(serialize_message(message), indentation=4))
                first_message = False
                exported_messages += 1

                await _notify(
                    progress_callback,
                    status="exporting",
                    exported_messages=exported_messages,
                    output_directory=str(export_directory),
                )

            handle.write("\n  ]\n}\n")

        os.replace(partial_path, result_path)
    except Exception as error:
        partial_path.unlink(missing_ok=True)
        _write_error_file(export_directory, error)
        await _notify(
            progress_callback,
            status="failed",
            exported_messages=exported_messages,
            output_directory=str(export_directory),
            error="Экспорт не завершён. Проверьте подключение и повторите попытку.",
        )
        raise

    await _notify(
        progress_callback,
        status="completed",
        exported_messages=exported_messages,
        output_directory=str(export_directory),
        result_path=str(result_path),
    )
    return result_path


async def _iter_messages_with_flood_wait(
    client: Any,
    entity: Any,
    exported_messages: int,
    progress_callback: ProgressCallback | None,
    sleep: SleepFunction,
):
    """Resume Telethon iteration after a server-requested FloodWait pause."""

    last_message_id = 0
    while True:
        try:
            async for message in client.iter_messages(
                entity,
                reverse=True,
                min_id=last_message_id,
            ):
                message_id = int(getattr(message, "id", 0) or 0)
                if message_id <= last_message_id:
                    continue
                last_message_id = message_id
                exported_messages += 1
                yield message
            return
        except Exception as error:
            seconds = _flood_wait_seconds(error)
            if seconds is None:
                raise

            await _notify(
                progress_callback,
                status="waiting",
                exported_messages=exported_messages,
                wait_seconds=seconds,
                error=f"Telegram просит подождать {seconds} сек.",
            )
            await sleep(seconds)
            await _notify(
                progress_callback,
                status="exporting",
                exported_messages=exported_messages,
            )


def serialize_message(message: Any) -> dict[str, Any]:
    """Convert a Telethon Message-like object into schema version 1."""

    action = getattr(message, "action", None)
    text = getattr(message, "raw_text", None)
    if text is None:
        text = getattr(message, "message", None)

    return {
        "id": _json_safe(getattr(message, "id", None)),
        "date": _iso_datetime(getattr(message, "date", None)),
        "kind": "service" if action is not None else "message",
        "sender": _serialize_sender(message),
        "text": text or "",
        "entities": _serialize_entities(getattr(message, "entities", None)),
        "reply_to_message_id": _reply_to_message_id(message),
        "edited_at": _iso_datetime(getattr(message, "edit_date", None)),
        "views": _json_safe(getattr(message, "views", None)),
        "forwards": _json_safe(getattr(message, "forwards", None)),
        "reactions": _serialize_reactions(getattr(message, "reactions", None)),
        "media": _serialize_media(message),
        "service_action": _serialize_action(action),
    }


def _write_document_start(handle: Any, target: ExportTarget) -> None:
    exported_at = _iso_datetime(datetime.now(timezone.utc))
    chat = {
        "peer_id": str(target.peer_id),
        "title": target.title,
        "type": target.chat_type,
        "username": target.username,
    }
    handle.write("{\n")
    handle.write('  "schema_version": 1,\n')
    handle.write(f'  "exported_at": {json.dumps(exported_at)},\n')
    handle.write(f'  "chat": {_indented_json(chat, indentation=2)},\n')
    handle.write('  "messages": [\n')


def _indented_json(value: Any, indentation: int) -> str:
    serialized = json.dumps(value, ensure_ascii=False, indent=2, default=_json_safe)
    return serialized.replace("\n", "\n" + " " * indentation)


def _serialize_sender(message: Any) -> dict[str, Any] | None:
    sender = getattr(message, "sender", None)
    sender_id = getattr(message, "sender_id", None)
    sender_name = _display_name(sender) or getattr(message, "post_author", None)
    username = getattr(sender, "username", None) if sender is not None else None

    if sender_id is None and not sender_name and not username:
        return None

    return {
        "id": str(sender_id) if sender_id is not None else None,
        "name": sender_name,
        "username": username,
    }


def _serialize_entities(entities: Any) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for entity in entities or []:
        entity_type = entity.__class__.__name__.removeprefix("MessageEntity")
        serialized: dict[str, Any] = {"type": entity_type.casefold()}
        for field_name in (
            "offset",
            "length",
            "url",
            "user_id",
            "language",
            "document_id",
        ):
            value = getattr(entity, field_name, None)
            if value is not None:
                serialized[field_name] = _json_safe(value)
        result.append(serialized)
    return result


def _serialize_reactions(reactions: Any) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in getattr(reactions, "results", None) or []:
        reaction = getattr(item, "reaction", None)
        if reaction is None:
            continue

        if getattr(reaction, "emoticon", None) is not None:
            reaction_type = "emoji"
            value = reaction.emoticon
        elif getattr(reaction, "document_id", None) is not None:
            reaction_type = "custom_emoji"
            value = str(reaction.document_id)
        else:
            reaction_type = reaction.__class__.__name__
            value = None

        result.append(
            {
                "type": reaction_type,
                "value": value,
                "count": _json_safe(getattr(item, "count", None)),
                "chosen": bool(getattr(item, "chosen_order", None) is not None),
            }
        )
    return result


def _serialize_media(message: Any) -> dict[str, Any] | None:
    media = getattr(message, "media", None)
    if media is None and getattr(message, "poll", None) is None:
        return None

    if getattr(message, "photo", None) is not None:
        media_type = "photo"
    elif getattr(message, "voice", False):
        media_type = "voice"
    elif getattr(message, "video_note", False):
        media_type = "video_note"
    elif getattr(message, "video", False):
        media_type = "video"
    elif getattr(message, "audio", False):
        media_type = "audio"
    elif getattr(message, "document", None) is not None:
        media_type = "document"
    elif getattr(message, "poll", None) is not None:
        media_type = "poll"
    else:
        media_type = media.__class__.__name__.removeprefix("MessageMedia").casefold()

    file_info = getattr(message, "file", None)
    return {
        "type": media_type,
        "file_name": getattr(file_info, "name", None) if file_info else None,
        "mime_type": getattr(file_info, "mime_type", None) if file_info else None,
        "size": _json_safe(getattr(file_info, "size", None)) if file_info else None,
        "duration_seconds": _json_safe(getattr(file_info, "duration", None))
        if file_info
        else None,
    }


def _serialize_action(action: Any) -> dict[str, Any] | None:
    if action is None:
        return None

    details: dict[str, Any] = {}
    for field_name in (
        "title",
        "user_id",
        "users",
        "chat_id",
        "channel_id",
        "ttl",
        "period",
        "currency",
        "amount",
        "reason",
    ):
        value = getattr(action, field_name, None)
        if value is not None:
            details[field_name] = _json_safe(value)

    return {
        "type": action.__class__.__name__.removeprefix("MessageAction"),
        "details": details,
    }


def _reply_to_message_id(message: Any) -> int | None:
    direct_value = getattr(message, "reply_to_msg_id", None)
    if direct_value is not None:
        return _json_safe(direct_value)
    reply = getattr(message, "reply_to", None)
    return _json_safe(getattr(reply, "reply_to_msg_id", None))


def _display_name(entity: Any) -> str | None:
    if entity is None:
        return None
    title = getattr(entity, "title", None)
    if title:
        return title
    names = [getattr(entity, "first_name", None), getattr(entity, "last_name", None)]
    name = " ".join(part for part in names if part)
    return name or getattr(entity, "username", None)


def _iso_datetime(value: Any) -> str | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return _iso_datetime(value)
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    return str(value)


def _flood_wait_seconds(error: Exception) -> int | None:
    if error.__class__.__name__ not in {"FloodWaitError", "FloodWait"}:
        return None
    seconds = getattr(error, "seconds", None)
    if isinstance(seconds, int) and seconds >= 0:
        return seconds
    return None


async def _notify(
    callback: ProgressCallback | None,
    **payload: Any,
) -> None:
    if callback is None:
        return
    try:
        result = callback(payload)
        if inspect.isawaitable(result):
            await result
    except Exception:
        # Progress reporting must never make a successful export fail.
        return


def _write_error_file(export_directory: Path, error: Exception) -> None:
    error_file = export_directory / "export-error.txt"
    message = (
        "Экспорт не завершён. Неполный JSON удалён.\n"
        f"Тип ошибки: {error.__class__.__name__}\n"
        "Проверьте подключение к Telegram и повторите попытку.\n"
    )
    error_file.write_text(message, encoding="utf-8")
