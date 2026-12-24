"""配置与传输记录持久化模块（默认存储在 %APPDATA%\WanDrop\config.json）。"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from . import APP_NAME, DEFAULT_MAILBOX_URL, DEFAULT_TRANSIT_RELAY

MAX_HISTORY_ITEMS = 100


def get_config_dir() -> Path:
    """获取跨平台配置目录，Windows 下为 %APPDATA%\WanDrop。"""
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / APP_NAME
    return Path.home() / ".config" / APP_NAME.lower()


def get_config_path() -> Path:
    """返回 config.json 的完整路径。"""
    return get_config_dir() / "config.json"


def get_default_download_dir() -> Path:
    """返回默认接收目录：Downloads\WanDrop。"""
    return Path.home() / "Downloads" / APP_NAME


def default_config() -> dict[str, Any]:
    """默认配置项。"""
    return {
        "download_dir": str(get_default_download_dir()),
        "mailbox_url": DEFAULT_MAILBOX_URL,
        "transit_relay": DEFAULT_TRANSIT_RELAY,
        "enable_direct_tcp": True,
        "use_custom_relay": False,
        "history": [],
    }


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """读取配置文件；不存在或损坏时安全回退到默认值。"""
    path = config_path or get_config_path()
    cfg = default_config()
    if not path.exists():
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for key in (
                "download_dir",
                "mailbox_url",
                "transit_relay",
                "enable_direct_tcp",
                "use_custom_relay",
            ):
                if key in raw:
                    cfg[key] = raw[key]
            if isinstance(raw.get("history"), list):
                cfg["history"] = raw["history"][:MAX_HISTORY_ITEMS]
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    return cfg


def save_config(cfg: dict[str, Any], config_path: Path | None = None) -> None:
    """原子写入配置文件，避免异常中断造成 JSON 损坏。"""
    path = config_path or get_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def append_history(
    cfg: dict[str, Any],
    *,
    direction: str,
    filename: str,
    size_bytes: int,
    status: str,
    mode: str = "",
    detail: str = "",
    config_path: Path | None = None,
) -> dict[str, Any]:
    """新增一条传输记录并立即持久化。"""
    entry = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "direction": direction,
        "filename": filename,
        "size_bytes": int(size_bytes),
        "status": status,
        "mode": mode,
        "detail": detail,
    }
    history = list(cfg.get("history", []))
    history.insert(0, entry)
    cfg["history"] = history[:MAX_HISTORY_ITEMS]
    save_config(cfg, config_path=config_path)
    return entry


def get_effective_relays(cfg: dict[str, Any]) -> tuple[str, str]:
    """返回当前生效的 (mailbox_url, transit_relay)。"""
    if cfg.get("use_custom_relay"):
        mb = (cfg.get("mailbox_url") or DEFAULT_MAILBOX_URL).strip()
        tr = (cfg.get("transit_relay") or DEFAULT_TRANSIT_RELAY).strip()
        return mb, tr
    return DEFAULT_MAILBOX_URL, DEFAULT_TRANSIT_RELAY
