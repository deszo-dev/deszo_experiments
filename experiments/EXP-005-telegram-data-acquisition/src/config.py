"""Small, local-only configuration helpers for the exporter."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ApiCredentials:
    """Telegram application credentials, never included in an export."""

    api_id: int
    api_hash: str


def load_credentials(path: Path) -> ApiCredentials | None:
    """Return saved API credentials or None when no usable config exists."""

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        api_id = int(raw["api_id"])
        api_hash = str(raw["api_hash"]).strip()
    except (FileNotFoundError, OSError, ValueError, TypeError, KeyError):
        return None

    if api_id <= 0 or not api_hash:
        return None
    return ApiCredentials(api_id=api_id, api_hash=api_hash)


def save_credentials(path: Path, credentials: ApiCredentials) -> None:
    """Atomically persist only API application credentials on this machine."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f"{path.name}.tmp")
    payload = {
        "api_id": credentials.api_id,
        "api_hash": credentials.api_hash,
    }
    temporary_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary_path, path)
