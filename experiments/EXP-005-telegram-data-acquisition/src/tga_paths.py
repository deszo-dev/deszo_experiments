"""Data owned by this experiment is kept separate from the code."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def data_directory() -> Path:
    location = Path(os.environ.get("TG_DATA_DIR") or ROOT / ".local")
    if not location.is_absolute():
        raise ValueError("TG_DATA_DIR must be an absolute path")
    return location.resolve()
