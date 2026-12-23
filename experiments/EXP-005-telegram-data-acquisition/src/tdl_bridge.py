"""Local, browser-facing bridge for the portable ``tdl`` command-line tool.

The bridge deliberately invokes ``tdl`` without a shell.  The browser never
gets to compose a command line: it can only select a dialog returned by tdl
and submit a 2FA password through stdin when Telegram asks for it.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, Callable
from uuid import uuid4

from exporter import sanitize_folder_name


ProcessFactory = Callable[..., Awaitable[Any]]

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CURSOR_UP = re.compile(r"\x1b\[(?:\d+)?A")
_QR_CHARS = {" ", "█", "▀", "▄"}
_MAX_LOGIN_OUTPUT = 16_000


class TdlError(RuntimeError):
    """Base error intentionally safe to show in the local UI."""


class TdlUnavailableError(TdlError):
    pass


class TdlBusyError(TdlError):
    pass


class TdlCommandError(TdlError):
    pass


class TdlAuthenticationError(TdlError):
    pass


@dataclass(frozen=True)
class TdlChat:
    peer_id: str
    title: str
    chat_type: str
    username: str | None

    def as_public(self) -> dict[str, str | None]:
        return {
            "key": self.peer_id,
            "title": self.title,
            "type": self.chat_type,
            "username": self.username,
        }


@dataclass
class TdlExportJob:
    identifier: str
    chat: TdlChat
    output_directory: Path
    status: str = "queued"
    exported_messages: int = 0
    error: str | None = None
    result_path: Path | None = None

    def as_public(self, workspace: Path) -> dict[str, Any]:
        return {
            "id": self.identifier,
            "status": self.status,
            "exported_messages": self.exported_messages,
            "error": self.error,
            "output_directory": _relative_path(self.output_directory, workspace),
            "result_path": _relative_path(self.result_path, workspace),
            "chat_title": self.chat.title,
        }


class TdlBridge:
    """Own the tdl subprocesses and expose their safe, local state."""

    def __init__(
        self,
        workspace: Path,
        *,
        executable: Path | None = None,
        namespace: str = "browser-ui",
        process_factory: ProcessFactory | None = None,
    ) -> None:
        self.workspace = workspace.resolve()
        self.runtime_directory = self.workspace / "runtime" / "tdl"
        self.storage_directory = self.workspace / "sessions" / "browser"
        self.executable = (
            executable or self.runtime_directory / "bin" / "tdl.exe"
        ).resolve()
        self.namespace = namespace
        self._process_factory = process_factory or asyncio.create_subprocess_exec

        self.authenticated = False
        self.auth_stage = "idle"
        self.login_message = ""
        self.login_error: str | None = None
        self.login_qr_art: str | None = None
        self.chats: dict[str, TdlChat] = {}

        self.login_process: Any | None = None
        self.login_task: asyncio.Task[None] | None = None
        self._login_raw_tail = ""
        self._login_output = ""

        self.export_job: TdlExportJob | None = None
        self.export_process: Any | None = None
        self.export_task: asyncio.Task[None] | None = None

    @property
    def available(self) -> bool:
        return self.executable.is_file()

    def as_public_state(self) -> dict[str, Any]:
        job = self.export_job.as_public(self.workspace) if self.export_job else None
        return {
            "tdl_available": self.available,
            "authenticated": self.authenticated,
            "auth_stage": self.auth_stage,
            "login_message": self.login_message,
            "login_error": self.login_error,
            "qr_art": self.login_qr_art if self.auth_stage == "qr" else None,
            "has_local_session": self._has_local_session(),
            "job": job,
        }

    async def start_qr_login(self) -> None:
        self._ensure_available()
        self._ensure_not_exporting()
        if self._login_is_active():
            raise TdlBusyError("QR-вход уже ожидает подтверждения.")

        self.storage_directory.mkdir(parents=True, exist_ok=True)
        self.authenticated = False
        self.chats.clear()
        self.auth_stage = "starting"
        self.login_message = "Готовим QR-код для входа…"
        self.login_error = None
        self.login_qr_art = None
        self._login_raw_tail = ""
        self._login_output = ""

        self.login_process = await self._spawn(
            *self._common_arguments(),
            "login",
            "--type",
            "qr",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        self.login_task = asyncio.create_task(self._watch_login(self.login_process))

    async def submit_2fa_password(self, password: str) -> None:
        if self.auth_stage != "password" or self.login_process is None:
            raise TdlAuthenticationError("Telegram сейчас не запрашивает пароль 2FA.")
        if not password:
            raise TdlAuthenticationError("Введите пароль 2FA.")

        writer = getattr(self.login_process, "stdin", None)
        if writer is None:
            raise TdlAuthenticationError("Не удалось передать пароль локальному процессу.")

        try:
            writer.write(password.encode("utf-8") + b"\n")
            drain = getattr(writer, "drain", None)
            if drain is not None:
                await drain()
        except (BrokenPipeError, ConnectionError) as error:
            raise TdlAuthenticationError("Окно входа Telegram уже закрыто.") from error

        self.auth_stage = "waiting"
        self.login_message = "Проверяем пароль 2FA…"
        self.login_qr_art = None

    async def cancel_login(self) -> None:
        process = self.login_process
        task = self.login_task
        self.login_process = None
        self.login_task = None

        if process is not None:
            await _stop_process(process)
        if task is not None and not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

        self.auth_stage = "idle"
        self.login_message = "Вход отменён."
        self.login_error = None
        self.login_qr_art = None
        self._login_raw_tail = ""

    async def restore_local_session(self) -> None:
        self._ensure_available()
        self._ensure_not_exporting()
        if self._login_is_active():
            raise TdlBusyError("Сначала завершите или отмените текущий вход.")

        self.auth_stage = "loading_chats"
        self.login_message = "Проверяем локальную сессию…"
        self.login_error = None
        try:
            await self._load_chats()
        except TdlCommandError as error:
            self.authenticated = False
            self.auth_stage = "idle"
            self.login_message = ""
            raise TdlAuthenticationError(
                "Локальная сессия не найдена или больше не действует. Войдите по QR-коду."
            ) from error

        self.authenticated = True
        self.auth_stage = "chats"
        self.login_message = ""

    async def list_chats(self) -> list[TdlChat]:
        if not self.authenticated:
            raise TdlAuthenticationError("Сначала войдите в Telegram.")
        return list(self.chats.values())

    async def start_export(self, chat_key: str) -> TdlExportJob:
        self._ensure_available()
        if not self.authenticated:
            raise TdlAuthenticationError("Сначала войдите в Telegram.")
        self._ensure_not_exporting()
        if self._login_is_active():
            raise TdlBusyError("Сначала завершите вход в Telegram.")

        chat = self.chats.get(chat_key)
        if chat is None:
            raise TdlAuthenticationError("Выбранный чат больше не найден. Обновите список.")

        output_directory = self._create_export_directory(chat)
        job = TdlExportJob(
            identifier=uuid4().hex,
            chat=chat,
            output_directory=output_directory,
        )
        self.export_job = job
        self.export_task = asyncio.create_task(self._run_export(job))
        return job

    async def cancel_export(self) -> None:
        if not self._export_is_active():
            return

        process = self.export_process
        task = self.export_task
        if process is not None:
            await _stop_process(process)
        if task is not None and not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    async def clear_local_session(self) -> None:
        self._ensure_not_exporting()
        if self._login_is_active():
            raise TdlBusyError("Сначала завершите или отмените текущий вход.")

        # Deleting the UI session must leave CLI and batch profiles intact.
        profile = self.storage_directory / self.namespace
        if profile.resolve().parent != self.workspace / "sessions" / "browser":
            raise TdlError("Небезопасный путь сессии.")
        profile.unlink(missing_ok=True)

        self.authenticated = False
        self.chats.clear()
        self.auth_stage = "idle"
        self.login_message = "Локальная сессия удалена."
        self.login_error = None
        self.login_qr_art = None

    async def shutdown(self) -> None:
        await self.cancel_login()
        await self.cancel_export()

    async def _watch_login(self, process: Any) -> None:
        try:
            stdout = getattr(process, "stdout", None)
            if stdout is None:
                raise TdlCommandError("tdl не открыл поток вывода для QR-входа.")

            while True:
                chunk = await stdout.read(2048)
                if not chunk:
                    break
                self._consume_login_output(_decode_output(chunk))

            return_code = await process.wait()
            self._consume_login_output("", flush=True)
            if self.login_process is not process:
                return

            if return_code != 0:
                self.authenticated = False
                self.auth_stage = "error"
                self.login_qr_art = None
                self.login_error = _login_error_message(self._login_output)
                self.login_message = ""
                return

            self.auth_stage = "loading_chats"
            self.login_qr_art = None
            self.login_message = "Загружаем список чатов…"
            try:
                await self._load_chats()
            except TdlCommandError:
                self.authenticated = False
                self.auth_stage = "error"
                self.login_error = "Вход подтверждён, но список чатов загрузить не удалось. Повторите попытку."
                self.login_message = ""
                return

            self.authenticated = True
            self.auth_stage = "chats"
            self.login_message = ""
            self.login_error = None
        except asyncio.CancelledError:
            raise
        except Exception:
            if self.login_process is process:
                self.authenticated = False
                self.auth_stage = "error"
                self.login_qr_art = None
                self.login_error = "Не удалось завершить вход через tdl. Повторите QR-вход."
                self.login_message = ""
        finally:
            if self.login_process is process:
                self.login_process = None
                self.login_task = None

    def _consume_login_output(self, text: str, *, flush: bool = False) -> None:
        self._login_raw_tail += text
        while True:
            match = _CURSOR_UP.search(self._login_raw_tail)
            if match is None:
                break
            section = self._login_raw_tail[: match.start()]
            self._record_login_text(section)
            qr_art = _extract_latest_qr(_strip_ansi(section))
            if qr_art is not None and self.login_process is not None:
                self.auth_stage = "qr"
                self.login_message = "Отсканируйте QR-код в приложении Telegram."
                self.login_qr_art = qr_art
            self._login_raw_tail = self._login_raw_tail[match.end() :]

        visible_tail = _strip_ansi(self._login_raw_tail)
        self._record_login_text(visible_tail)
        if "Enter 2FA Password:" in self._login_output:
            self.auth_stage = "password"
            self.login_message = "Telegram запрашивает пароль двухфакторной защиты."
            self.login_qr_art = None
        elif "Login successfully!" in self._login_output:
            self.auth_stage = "loading_chats"
            self.login_message = "Завершаем вход…"
            self.login_qr_art = None

        if flush:
            self._login_raw_tail = ""

    def _record_login_text(self, text: str) -> None:
        clean = _strip_ansi(text)
        if not clean:
            return
        self._login_output = (self._login_output + clean)[-_MAX_LOGIN_OUTPUT:]

    async def _load_chats(self) -> None:
        output = await self._run_tdl("chat", "ls", "--output", "json")
        records = _decode_dialogs(output)
        chats: dict[str, TdlChat] = {}
        for item in records:
            identifier = item.get("id")
            if identifier is None:
                continue
            peer_id = str(identifier)
            username = item.get("username")
            if not isinstance(username, str) or username.strip() in {"", "-"}:
                username = None
            title = item.get("visible_name")
            if not isinstance(title, str) or not title.strip():
                title = username or peer_id
            chat_type = item.get("type")
            if chat_type not in {"private", "group", "channel"}:
                chat_type = "group"
            chats[peer_id] = TdlChat(
                peer_id=peer_id,
                title=title.strip(),
                chat_type=chat_type,
                username=username,
            )
        self.chats = chats

    async def _run_export(self, job: TdlExportJob) -> None:
        partial_path = job.output_directory / "tdl-export.json.part"
        result_path = job.output_directory / "tdl-export.json"
        job.status = "exporting"
        try:
            self.export_process = await self._spawn(
                *self._common_arguments(),
                "chat",
                "export",
                "--chat",
                job.chat.peer_id,
                "--all",
                "--with-content",
                "--output",
                str(partial_path),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            output, _ = await self.export_process.communicate()
            return_code = getattr(self.export_process, "returncode", None)
            if return_code is None:
                return_code = await self.export_process.wait()
            if return_code != 0:
                raise TdlCommandError(_command_error_message(_decode_output(output)))
            if not partial_path.is_file():
                raise TdlCommandError("tdl завершился без файла экспорта.")

            job.exported_messages = await asyncio.to_thread(
                _export_message_count, partial_path
            )
            os.replace(partial_path, result_path)
            job.status = "completed"
            job.result_path = result_path
        except asyncio.CancelledError:
            partial_path.unlink(missing_ok=True)
            job.status = "cancelled"
            job.error = "Экспорт отменён. Неполный JSON удалён."
            _write_export_error(job.output_directory, "Экспорт был отменён пользователем.")
            raise
        except Exception:
            partial_path.unlink(missing_ok=True)
            job.status = "failed"
            job.error = "Экспорт не завершён. Неполный JSON удалён. Повторите попытку."
            _write_export_error(job.output_directory, job.error)
        finally:
            self.export_process = None
            if self.export_task is asyncio.current_task():
                self.export_task = None

    async def _run_tdl(self, *arguments: str) -> str:
        process = await self._spawn(
            *self._common_arguments(),
            *arguments,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        output, _ = await process.communicate()
        return_code = getattr(process, "returncode", None)
        if return_code is None:
            return_code = await process.wait()
        decoded = _decode_output(output)
        if return_code != 0:
            raise TdlCommandError(_command_error_message(decoded))
        return decoded

    async def _spawn(self, *arguments: str, **options: Any) -> Any:
        self._ensure_available()
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return await self._process_factory(
            str(self.executable),
            *arguments,
            cwd=str(self.workspace),
            creationflags=creationflags,
            **options,
        )

    def _common_arguments(self) -> list[str]:
        self.storage_directory.mkdir(parents=True, exist_ok=True)
        return [
            "--storage",
            f"type=bolt,path={self.storage_directory}",
            "--ns",
            self.namespace,
            "--limit",
            "1",
            "--threads",
            "1",
            "--delay",
            "1s",
            "--disable-progress-ps",
        ]

    def _create_export_directory(self, chat: TdlChat) -> Path:
        root = self.workspace / "tg_chats"
        root.mkdir(parents=True, exist_ok=True)
        title = sanitize_folder_name(chat.title)
        peer_id = sanitize_folder_name(chat.peer_id, fallback="peer")
        base_name = f"{title}__{peer_id}"

        for attempt in range(1_000):
            suffix = ""
            if attempt:
                timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                suffix = f"__{timestamp}" if attempt == 1 else f"__{timestamp}_{attempt}"
            candidate = root / f"{base_name}{suffix}"
            try:
                candidate.mkdir()
                return candidate
            except FileExistsError:
                continue
        raise RuntimeError("Не удалось создать папку для экспорта.")

    def _ensure_available(self) -> None:
        if not self.available:
            raise TdlUnavailableError(
                "tdl не найден. Установите portable-версию в runtime\\tdl\\bin."
            )

    def _ensure_not_exporting(self) -> None:
        if self._export_is_active():
            raise TdlBusyError("Дождитесь завершения текущего экспорта.")

    def _login_is_active(self) -> bool:
        return self.login_task is not None and not self.login_task.done()

    def _export_is_active(self) -> bool:
        return self.export_task is not None and not self.export_task.done()

    def _has_local_session(self) -> bool:
        try:
            return (self.storage_directory / self.namespace).is_file()
        except OSError:
            return False


async def _stop_process(process: Any) -> None:
    if getattr(process, "returncode", None) is not None:
        return
    with suppress(ProcessLookupError):
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), timeout=3)
    except (asyncio.TimeoutError, ProcessLookupError):
        with suppress(ProcessLookupError):
            process.kill()
        with suppress(ProcessLookupError):
            await process.wait()


def _decode_output(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    return ""


def _strip_ansi(value: str) -> str:
    return _ANSI_ESCAPE.sub("", value).replace("\r", "")


def _extract_latest_qr(value: str) -> str | None:
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in value.splitlines():
        if len(line) >= 16 and set(line).issubset(_QR_CHARS):
            current.append(line)
            continue
        if len(current) >= 8:
            blocks.append(current)
        current = []
    if len(current) >= 8:
        blocks.append(current)
    if not blocks:
        return None
    candidate = blocks[-1]
    if max(map(len, candidate), default=0) < 16:
        return None
    return "\n".join(candidate)


def _decode_dialogs(output: str) -> list[dict[str, Any]]:
    clean = _strip_ansi(output).strip()
    try:
        value = json.loads(clean)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        value = None
        for index in (i for i, char in enumerate(clean) if char == "["):
            try:
                candidate, _ = decoder.raw_decode(clean[index:])
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, list):
                value = candidate
        if value is None:
            raise TdlCommandError("tdl вернул непонятный список чатов.") from None
    if not isinstance(value, list):
        raise TdlCommandError("tdl вернул непонятный список чатов.")
    return [item for item in value if isinstance(item, dict)]


def _export_message_count(path: Path) -> int:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    messages = data.get("messages") if isinstance(data, dict) else None
    return len(messages) if isinstance(messages, list) else 0


def _command_error_message(output: str) -> str:
    lowered = _strip_ansi(output).lower()
    if "flood" in lowered:
        return "Telegram временно ограничил запросы. Подождите и повторите попытку."
    if "auth" in lowered or "session" in lowered:
        return "Локальная сессия Telegram больше не действует. Войдите по QR-коду заново."
    return "tdl не смог выполнить операцию Telegram. Проверьте подключение и повторите попытку."


def _login_error_message(output: str) -> str:
    lowered = _strip_ansi(output).lower()
    if "2fa" in lowered or "password" in lowered:
        return "Telegram запросил пароль 2FA, но вход не завершился. Начните QR-вход заново."
    if "flood" in lowered:
        return "Telegram временно ограничил попытки входа. Подождите и повторите позже."
    return "Не удалось завершить QR-вход. Обновите QR-код и повторите попытку."


def _write_export_error(directory: Path, message: str) -> None:
    (directory / "export-error.txt").write_text(
        f"Экспорт tdl не завершён.\n{message}\n",
        encoding="utf-8",
    )


def _relative_path(path: Path | None, workspace: Path) -> str | None:
    if path is None:
        return None
    try:
        return str(path.resolve().relative_to(workspace))
    except ValueError:
        return str(path)
