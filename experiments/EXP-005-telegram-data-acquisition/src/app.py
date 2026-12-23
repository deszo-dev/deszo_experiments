"""Local FastAPI application for exporting one Telegram chat at a time."""

from __future__ import annotations

import asyncio
import os
import threading
import webbrowser
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from tga_paths import data_directory

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from telethon import TelegramClient, utils
from telethon.sessions import MemorySession

from config import ApiCredentials, load_credentials, save_credentials
from exporter import ExportTarget, export_chat


APP_DIRECTORY = Path(__file__).resolve().parent
STATIC_DIRECTORY = APP_DIRECTORY / "static"
TEMPLATE_DIRECTORY = APP_DIRECTORY / "templates"

ClientFactory = Callable[[MemorySession, int, str], Any]


class CredentialsPayload(BaseModel):
    api_id: int = Field(gt=0)
    api_hash: str = Field(min_length=1, max_length=256)


class PhonePayload(BaseModel):
    phone: str = Field(min_length=3, max_length=32)


class CodePayload(BaseModel):
    code: str = Field(min_length=1, max_length=32)


class PasswordPayload(BaseModel):
    password: str = Field(min_length=1, max_length=512)


class ExportPayload(BaseModel):
    chat_key: str = Field(min_length=1, max_length=64)


@dataclass
class ExportJob:
    identifier: str
    target: ExportTarget
    status: str = "queued"
    exported_messages: int = 0
    wait_seconds: int | None = None
    error: str | None = None
    output_directory: str | None = None
    result_path: str | None = None

    def as_public(self, workspace_directory: Path) -> dict[str, Any]:
        return {
            "id": self.identifier,
            "status": self.status,
            "exported_messages": self.exported_messages,
            "wait_seconds": self.wait_seconds,
            "error": self.error,
            "output_directory": _relative_path(
                self.output_directory, workspace_directory
            ),
            "result_path": _relative_path(self.result_path, workspace_directory),
            "chat_title": self.target.title,
        }


@dataclass
class RuntimeState:
    workspace_directory: Path
    credentials_path: Path
    client_factory: ClientFactory
    client: Any | None = None
    authenticated: bool = False
    phone: str | None = None
    phone_code_hash: str | None = None
    password_required: bool = False
    chats: dict[str, ExportTarget] = field(default_factory=dict)
    export_job: ExportJob | None = None
    export_task: asyncio.Task[Any] | None = None

    def clear_authentication(self) -> None:
        self.authenticated = False
        self.phone = None
        self.phone_code_hash = None
        self.password_required = False
        self.chats.clear()


def default_client_factory(
    session: MemorySession,
    api_id: int,
    api_hash: str,
) -> TelegramClient:
    # A MemorySession deliberately prevents a .session file from being created.
    return TelegramClient(session, api_id, api_hash, flood_sleep_threshold=0)


def create_app(
    workspace_directory: Path | None = None,
    client_factory: ClientFactory = default_client_factory,
) -> FastAPI:
    workspace = (workspace_directory or data_directory()).resolve()
    state = RuntimeState(
        workspace_directory=workspace,
        credentials_path=workspace / "sessions" / "telethon" / "settings.json",
        client_factory=client_factory,
    )
    templates = Jinja2Templates(directory=str(TEMPLATE_DIRECTORY))

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        await _shutdown_state(state)

    application = FastAPI(
        title="Telegram chat exporter",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    application.state.runtime = state
    application.mount("/static", StaticFiles(directory=str(STATIC_DIRECTORY)), name="static")

    @application.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request=request, name="index.html")

    @application.get("/api/state")
    async def get_state() -> dict[str, Any]:
        return _state_payload(state)

    @application.post("/api/credentials")
    async def save_api_credentials(payload: CredentialsPayload) -> dict[str, Any]:
        _ensure_no_active_export(state)
        api_hash = payload.api_hash.strip()
        if not api_hash:
            raise HTTPException(status_code=400, detail="Укажите api_hash.")

        await _disconnect_client(state, revoke=False)
        state.clear_authentication()
        save_credentials(
            state.credentials_path,
            ApiCredentials(api_id=payload.api_id, api_hash=api_hash),
        )
        return _state_payload(state)

    @application.post("/api/auth/request-code")
    async def request_code(payload: PhonePayload) -> dict[str, Any]:
        _ensure_no_active_export(state)
        credentials = load_credentials(state.credentials_path)
        if credentials is None:
            raise HTTPException(
                status_code=400,
                detail="Сначала укажите api_id и api_hash.",
            )

        phone = payload.phone.strip()
        if not phone:
            raise HTTPException(status_code=400, detail="Укажите номер телефона.")

        await _disconnect_client(state, revoke=False)
        state.clear_authentication()
        try:
            client = state.client_factory(
                MemorySession(),
                credentials.api_id,
                credentials.api_hash,
            )
            state.client = client
            await client.connect()
            sent_code = await client.send_code_request(phone)
            state.phone = phone
            state.phone_code_hash = getattr(sent_code, "phone_code_hash", None)
            if not state.phone_code_hash:
                raise RuntimeError("Telegram не вернул данные для подтверждения кода.")
        except Exception as error:
            await _disconnect_client(state, revoke=False)
            raise _telegram_http_error(error) from None

        return _state_payload(state)

    @application.post("/api/auth/verify-code")
    async def verify_code(payload: CodePayload) -> dict[str, Any]:
        if state.client is None or not state.phone or not state.phone_code_hash:
            raise HTTPException(
                status_code=400,
                detail="Сначала запросите новый код Telegram.",
            )

        code = payload.code.strip()
        if not code:
            raise HTTPException(status_code=400, detail="Введите код Telegram.")

        try:
            await state.client.sign_in(
                phone=state.phone,
                code=code,
                phone_code_hash=state.phone_code_hash,
            )
        except Exception as error:
            if _is_password_required(error):
                state.password_required = True
                return _state_payload(state)
            raise _telegram_http_error(error) from None

        try:
            await _finish_authorization(state)
        except Exception as error:
            raise _telegram_http_error(error) from None
        return _state_payload(state)

    @application.post("/api/auth/verify-password")
    async def verify_password(payload: PasswordPayload) -> dict[str, Any]:
        if state.client is None or not state.password_required:
            raise HTTPException(
                status_code=400,
                detail="Сначала подтвердите код Telegram.",
            )

        try:
            await state.client.sign_in(password=payload.password)
            await _finish_authorization(state)
        except Exception as error:
            raise _telegram_http_error(error) from None
        return _state_payload(state)

    @application.post("/api/logout")
    async def logout() -> dict[str, Any]:
        _ensure_no_active_export(state)
        await _disconnect_client(state, revoke=True)
        state.clear_authentication()
        return _state_payload(state)

    @application.get("/api/chats")
    async def list_chats() -> dict[str, Any]:
        if not state.authenticated:
            raise HTTPException(status_code=401, detail="Сначала войдите в Telegram.")

        items = [
            {
                "key": chat_key,
                "title": target.title,
                "type": target.chat_type,
                "username": target.username,
            }
            for chat_key, target in state.chats.items()
        ]
        return {"items": items}

    @application.post("/api/exports")
    async def start_export(payload: ExportPayload) -> dict[str, Any]:
        if not state.authenticated or state.client is None:
            raise HTTPException(status_code=401, detail="Сначала войдите в Telegram.")
        _ensure_no_active_export(state)

        target = state.chats.get(payload.chat_key)
        if target is None:
            raise HTTPException(
                status_code=404,
                detail="Чат не найден. Обновите страницу и выберите его снова.",
            )

        job = ExportJob(identifier=uuid4().hex, target=target)
        state.export_job = job
        state.export_task = asyncio.create_task(_run_export(state, job))
        return job.as_public(state.workspace_directory)

    @application.get("/api/exports/current")
    async def current_export() -> dict[str, Any]:
        if state.export_job is None:
            return {"job": None}
        return {"job": state.export_job.as_public(state.workspace_directory)}

    return application


async def _finish_authorization(state: RuntimeState) -> None:
    if state.client is None:
        raise RuntimeError("Клиент Telegram не инициализирован.")
    state.chats = await _load_chats(state.client)
    state.authenticated = True
    state.phone_code_hash = None
    state.password_required = False


async def _load_chats(client: Any) -> dict[str, ExportTarget]:
    chats: dict[str, ExportTarget] = {}
    async for dialog in client.iter_dialogs(limit=None):
        target = _target_from_dialog(dialog)
        if target is not None:
            chats[target.peer_id] = target
    return chats


def _target_from_dialog(dialog: Any) -> ExportTarget | None:
    entity = getattr(dialog, "entity", None)
    if entity is None or entity.__class__.__name__ == "EncryptedChat":
        return None

    chat_type = _chat_type(dialog, entity)
    if chat_type is None:
        return None

    try:
        peer_id = str(utils.get_peer_id(entity))
    except Exception:
        peer_id = str(getattr(entity, "id", ""))
    if not peer_id:
        return None

    title = getattr(dialog, "name", None) or _entity_display_name(entity) or peer_id
    username = getattr(entity, "username", None)
    return ExportTarget(
        peer_id=peer_id,
        title=title,
        chat_type=chat_type,
        username=username,
        entity=entity,
    )


def _chat_type(dialog: Any, entity: Any) -> str | None:
    if getattr(entity, "is_self", False):
        return "saved_messages"
    if getattr(dialog, "is_user", False):
        return "private"
    if getattr(dialog, "is_group", False):
        return "group"
    if getattr(dialog, "is_channel", False):
        return "channel"
    return None


def _entity_display_name(entity: Any) -> str | None:
    title = getattr(entity, "title", None)
    if title:
        return title
    name = " ".join(
        part
        for part in (
            getattr(entity, "first_name", None),
            getattr(entity, "last_name", None),
        )
        if part
    )
    return name or getattr(entity, "username", None)


async def _run_export(state: RuntimeState, job: ExportJob) -> None:
    async def update_progress(payload: dict[str, Any]) -> None:
        job.status = payload.get("status", job.status)
        job.exported_messages = int(payload.get("exported_messages", job.exported_messages))
        job.wait_seconds = payload.get("wait_seconds")
        job.error = payload.get("error")
        job.output_directory = payload.get("output_directory", job.output_directory)
        job.result_path = payload.get("result_path", job.result_path)

    try:
        result_path = await export_chat(
            state.client,
            job.target,
            state.workspace_directory / "tg_chats",
            progress_callback=update_progress,
        )
    except asyncio.CancelledError:
        job.status = "failed"
        job.error = "Экспорт остановлен при закрытии приложения."
        raise
    except Exception:
        job.status = "failed"
        job.error = "Экспорт не завершён. Проверьте подключение и повторите попытку."
    else:
        job.status = "completed"
        job.result_path = str(result_path)
        job.wait_seconds = None


def _state_payload(state: RuntimeState) -> dict[str, Any]:
    credentials_configured = load_credentials(state.credentials_path) is not None
    job = (
        state.export_job.as_public(state.workspace_directory)
        if state.export_job is not None
        else None
    )
    return {
        "credentials_configured": credentials_configured,
        "authenticated": state.authenticated,
        "auth_stage": _auth_stage(state, credentials_configured),
        "job": job,
    }


def _auth_stage(state: RuntimeState, credentials_configured: bool) -> str:
    if state.authenticated:
        return "chats"
    if state.password_required:
        return "password"
    if state.phone_code_hash:
        return "code"
    return "phone" if credentials_configured else "credentials"


def _ensure_no_active_export(state: RuntimeState) -> None:
    if state.export_task is not None and not state.export_task.done():
        raise HTTPException(
            status_code=409,
            detail="Дождитесь завершения текущего экспорта.",
        )


async def _disconnect_client(state: RuntimeState, *, revoke: bool) -> None:
    client = state.client
    state.client = None
    if client is None:
        return

    if revoke:
        try:
            if await client.is_user_authorized():
                await client.log_out()
        except Exception:
            pass

    try:
        await client.disconnect()
    except Exception:
        pass


async def _shutdown_state(state: RuntimeState) -> None:
    if state.export_task is not None and not state.export_task.done():
        state.export_task.cancel()
        try:
            await state.export_task
        except asyncio.CancelledError:
            pass
    await _disconnect_client(state, revoke=True)
    state.clear_authentication()


def _is_password_required(error: Exception) -> bool:
    return error.__class__.__name__ == "SessionPasswordNeededError"


def _telegram_http_error(error: Exception) -> HTTPException:
    name = error.__class__.__name__
    if name in {"ApiIdInvalidError", "ApiIdPublishedFloodError"}:
        detail = "Telegram не принял api_id или api_hash."
        status_code = 400
    elif "PhoneCode" in name:
        detail = "Telegram не принял код. Запросите новый и попробуйте снова."
        status_code = 400
    elif "Password" in name:
        detail = "Telegram не принял пароль двухфакторной защиты."
        status_code = 400
    elif isinstance(error, (OSError, TimeoutError, ConnectionError)):
        detail = "Не удалось подключиться к Telegram. Проверьте интернет."
        status_code = 502
    else:
        detail = "Telegram отклонил запрос или временно недоступен. Повторите попытку."
        status_code = 502
    return HTTPException(status_code=status_code, detail=detail)


def _relative_path(path: str | None, workspace_directory: Path) -> str | None:
    if not path:
        return None
    try:
        return str(Path(path).resolve().relative_to(workspace_directory))
    except (OSError, ValueError):
        return path


app = create_app()


def main() -> None:
    port = int(os.environ.get("TG_EXPORTER_PORT", "8766"))
    url = f"http://127.0.0.1:{port}"
    if os.environ.get("TG_NO_BROWSER") != "1":
        threading.Timer(0.7, lambda: webbrowser.open_new_tab(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
