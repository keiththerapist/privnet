from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "PrivNet"


def _base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


BASE_DIR = _base_dir()
BIN_DIR = BASE_DIR / "bin"
CONFIG_OVERRIDES_DIR = BASE_DIR / "configs"

_local_appdata = os.environ.get("LOCALAPPDATA")
DATA_DIR = (
    Path(_local_appdata) if _local_appdata else Path.home() / ".local" / "share"
) / APP_NAME
CONFIG_DIR = DATA_DIR / "config"
LOG_DIR = DATA_DIR / "logs"
SETTINGS_FILE = DATA_DIR / "settings.json"
PROXY_BACKUP_FILE = DATA_DIR / "network-proxy-backup.json"
DNS_BACKUP_FILE = DATA_DIR / "network-dns-backup.json"


def ensure_dirs() -> None:
    for path in (BIN_DIR, CONFIG_OVERRIDES_DIR, DATA_DIR, CONFIG_DIR, LOG_DIR):
        path.mkdir(parents=True, exist_ok=True)
