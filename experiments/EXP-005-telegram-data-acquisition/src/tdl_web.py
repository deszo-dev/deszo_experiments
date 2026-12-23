"""Local Telegram export tool for EXP-005."""

from __future__ import annotations

import os
import threading
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable

from tga_paths import data_directory

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from tdl_bridge import (
    TdlAuthenticationError,
    TdlBridge,
    TdlBusyError,
    TdlError,
    TdlUnavailableError,
)


APP_DIRECTORY = Path(__file__).resolve().parent
STATIC_DIRECTORY = APP_DIRECTORY / "static"
TEMPLATE_DIRECTORY = APP_DIRECTORY / "templates"

BridgeFactory = Callable[[Path], TdlBridge]


class PasswordPayload(BaseModel):
    password: str = Field(min_length=1, max_length=512)


class ExportPayload(BaseModel):
    chat_key: str = Field(min_length=1, max_length=64)


def create_app(
    workspace_directory: Path | None = None,
    bridge_factory: BridgeFactory = TdlBridge,
) -> FastAPI:
    workspace = (workspace_directory or data_directory()).resolve()
    bridge = bridge_factory(workspace)
    templates = Jinja2Templates(directory=str(TEMPLATE_DIRECTORY))

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        await bridge.shutdown()

    application = FastAPI(
        title="EXP-005 / Telegram Data Acquisition",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    application.state.tdl_bridge = bridge
    application.mount("/static", StaticFiles(directory=str(STATIC_DIRECTORY)), name="static")

    @application.get("/", response_class=HTMLResponse)
    @application.get("/tools/telegram-export", response_class=HTMLResponse)
    async def telegram_export_tool(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request=request, name="tdl_index.html")

    @application.get("/api/state")
    async def get_state() -> dict[str, Any]:
        return bridge.as_public_state()

    @application.post("/api/login/qr")
    async def start_qr_login() -> dict[str, Any]:
        try:
            await bridge.start_qr_login()
        except TdlError as error:
            raise _http_error(error) from None
        return bridge.as_public_state()

    @application.post("/api/login/password")
    async def submit_2fa_password(payload: PasswordPayload) -> dict[str, Any]:
        try:
            await bridge.submit_2fa_password(payload.password)
        except TdlError as error:
            raise _http_error(error) from None
        return bridge.as_public_state()

    @application.post("/api/login/cancel")
    async def cancel_login() -> dict[str, Any]:
        await bridge.cancel_login()
        return bridge.as_public_state()

    @application.post("/api/session/restore")
    async def restore_session() -> dict[str, Any]:
        try:
            await bridge.restore_local_session()
        except TdlError as error:
            raise _http_error(error) from None
        return bridge.as_public_state()

    @application.post("/api/session/clear")
    async def clear_session() -> dict[str, Any]:
        try:
            await bridge.clear_local_session()
        except TdlError as error:
            raise _http_error(error) from None
        return bridge.as_public_state()

    @application.get("/api/chats")
    async def list_chats() -> dict[str, Any]:
        try:
            chats = await bridge.list_chats()
        except TdlError as error:
            raise _http_error(error) from None
        return {"items": [chat.as_public() for chat in chats]}

    @application.post("/api/exports")
    async def start_export(payload: ExportPayload) -> dict[str, Any]:
        try:
            job = await bridge.start_export(payload.chat_key)
        except TdlError as error:
            raise _http_error(error) from None
        return job.as_public(workspace)

    @application.get("/api/exports/current")
    async def current_export() -> dict[str, Any]:
        job = bridge.export_job
        return {"job": job.as_public(workspace) if job is not None else None}

    @application.post("/api/exports/cancel")
    async def cancel_export() -> dict[str, Any]:
        await bridge.cancel_export()
        job = bridge.export_job
        return {"job": job.as_public(workspace) if job is not None else None}

    return application


def _http_error(error: TdlError) -> HTTPException:
    if isinstance(error, TdlUnavailableError):
        status_code = 503
    elif isinstance(error, TdlBusyError):
        status_code = 409
    elif isinstance(error, TdlAuthenticationError):
        status_code = 401
    else:
        status_code = 400
    return HTTPException(status_code=status_code, detail=str(error))


app = create_app()


def main() -> None:
    port = int(os.environ.get("TG_EXPORTER_PORT", "8765"))
    url = f"http://127.0.0.1:{port}"
    if os.environ.get("TG_NO_BROWSER") != "1":
        threading.Timer(0.7, lambda: webbrowser.open_new_tab(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
