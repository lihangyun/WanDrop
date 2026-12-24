"""安全与完整性工具：HKDF-SHA256、短取件码、SHA-256、文件名净化与防路径穿越。"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path
from typing import Callable, Optional

# 易读、无歧义的英文单词表（用于生成短取件码：例如 7-river-apple）
WORDLIST = [
    "apple", "atlas", "amber", "arrow", "audio",
    "baker", "basic", "beach", "berry", "blade",
    "bloom", "bonus", "brave", "brick", "brook",
    "cabin", "camel", "candy", "cargo", "cedar",
    "chair", "chalk", "charm", "chess", "chief",
    "civic", "clear", "clock", "cloud", "coach",
    "coast", "comet", "coral", "craft", "crane",
    "crisp", "crown", "cycle", "daisy", "dance",
    "delta", "diary", "draft", "dream", "drift",
    "eagle", "earth", "ember", "entry", "equal",
    "fable", "feast", "field", "flame", "flash",
    "float", "flora", "flute", "focus", "force",
    "frame", "fresh", "frost", "fruit", "ghost",
    "giant", "glass", "globe", "glory", "grace",
    "grain", "grape", "grass", "green", "guide",
    "happy", "haven", "heart", "hedge", "honey",
    "honor", "horse", "hotel", "house", "ideal",
    "image", "index", "ivory", "jewel", "jolly",
    "juice", "kayak", "label", "laser", "lemon",
    "light", "lilac", "linen", "lotus", "lucky",
    "lunar", "magic", "mango", "maple", "marsh",
    "medal", "melon", "metal", "minor", "model",
    "month", "music", "noble", "north", "novel",
    "oasis", "ocean", "olive", "onion", "opera",
    "orbit", "outer", "panel", "paper", "party",
    "patch", "pearl", "pedal", "penny", "piano",
    "pilot", "pixel", "plain", "plant", "plate",
    "plaza", "polar", "porch", "pound", "power",
    "press", "price", "pride", "prime", "prism",
    "prize", "pulse", "queen", "quest", "quick",
    "quiet", "quilt", "radar", "radio", "range",
    "rapid", "raven", "reach", "ridge", "river",
    "robin", "robot", "royal", "rugby", "ruler",
    "saint", "salad", "scale", "scene", "scope",
    "scout", "shade", "shape", "share", "sharp",
    "shell", "shift", "shine", "shore", "sight",
    "skill", "slate", "sleep", "slide", "slope",
    "smart", "smile", "smoke", "snake", "solar",
    "solid", "sonic", "sound", "south", "space",
    "spark", "spice", "spine", "spoon", "sport",
    "spray", "stage", "stamp", "stand", "steel",
    "stone", "storm", "story", "study", "sugar",
    "sunny", "super", "sweet", "swift", "swing",
    "table", "taste", "tempo", "terra", "theme",
    "thorn", "tiger", "toast", "today", "token",
    "topic", "torch", "total", "tower", "trace",
    "track", "trade", "trail", "train", "trend",
    "trial", "tribe", "trick", "trio", "trout",
    "trust", "tulip", "turbo", "twist", "union",
    "unity", "upper", "urban", "valid", "value",
    "vault", "video", "villa", "vivid", "vocal",
    "voice", "wagon", "water", "wheat", "wheel",
    "white", "whole", "width", "windy", "world",
    "wrist", "yacht", "young", "youth", "zebra",
]

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def hkdf_sha256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """RFC 5869 HKDF-SHA256 密钥派生（纯标准库实现，无额外依赖）。"""
    if length <= 0:
        raise ValueError("length must be positive")
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def derive_phase_key(shared_key: bytes, side: str, phase: str) -> bytes:
    """按照 Magic Wormhole 规范派生某个通信阶段的加密密钥。"""
    side_hash = hashlib.sha256(side.encode("utf-8")).digest()
    phase_hash = hashlib.sha256(phase.encode("utf-8")).digest()
    info = b"wormhole:phase:" + side_hash + phase_hash
    return hkdf_sha256(shared_key, 32, info=info)


def derive_transit_key(shared_key: bytes, appid: str) -> bytes:
    """派生 Transit 通道主密钥。"""
    info = f"{appid}/transit-key".encode("utf-8")
    return hkdf_sha256(shared_key, 32, info=info)


def derive_record_keys(transit_key: bytes) -> tuple[bytes, bytes]:
    """派生发送方与接收方各自独立的单向流加密密钥。"""
    sender_key = hkdf_sha256(transit_key, 32, info=b"transit_record_sender_key")
    receiver_key = hkdf_sha256(transit_key, 32, info=b"transit_record_receiver_key")
    return sender_key, receiver_key


def generate_code(nameplate: str, word_count: int = 2) -> str:
    """生成易读、一次性的短取件码，例如 '7-river-apple'。"""
    words = [secrets.choice(WORDLIST) for _ in range(word_count)]
    return f"{nameplate.strip()}-{'-'.join(words)}"


def parse_code(code: str) -> tuple[str, str]:
    """解析并校验取件码，返回 (nameplate, normalized_full_code)。"""
    cleaned = code.strip().lower()
    cleaned = re.sub(r"\s+", "-", cleaned)
    if "-" not in cleaned:
        raise ValueError("取件码格式不正确，应为“数字-单词-单词”（例如 7-river-apple）")
    parts = [p for p in cleaned.split("-") if p]
    if len(parts) < 2 or not parts[0].isdigit():
        raise ValueError("取件码格式不正确，开头应为数字通道号（例如 7-river-apple）")
    return parts[0], "-".join(parts)


def compute_file_sha256(
    file_path: str | Path,
    chunk_size: int = 1024 * 1024,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> str:
    """流式计算文件 SHA-256 哈希，支持取消，大文件不爆内存。"""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            if cancel_check and cancel_check():
                raise InterruptedError("已取消校验")
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sanitize_filename(raw_name: str, fallback: str = "received_file") -> str:
    """严格净化远端传入的文件名，防止路径穿越、特殊设备名与控制字符。"""
    if not raw_name:
        return fallback
    name = raw_name.replace("\\", "/").split("/")[-1]
    name = _INVALID_FILENAME_CHARS.sub("_", name)
    name = name.strip(" .")
    if not name or name in {".", ".."}:
        return fallback
    stem = Path(name).stem.upper()
    if stem in WINDOWS_RESERVED_NAMES:
        name = f"_{name}"
    if len(name) > 200:
        p = Path(name)
        suffix = p.suffix[:20]
        name = f"{p.stem[:200 - len(suffix)]}{suffix}"
    return name


def safe_destination_path(base_dir: str | Path, raw_filename: str) -> Path:
    """生成严格限定在 base_dir 内的安全保存路径（自动避免覆盖同名文件）。"""
    base = Path(base_dir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    safe_name = sanitize_filename(raw_filename)
    candidate = (base / safe_name).resolve()

    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"检测到不安全的目标路径: {raw_filename}") from exc

    if not candidate.exists():
        return candidate

    stem = candidate.stem
    suffix = candidate.suffix
    idx = 1
    while True:
        alt = (base / f"{stem} ({idx}){suffix}").resolve()
        alt.relative_to(base)
        if not alt.exists():
            return alt
        idx += 1


def format_bytes(num_bytes: int | float) -> str:
    """将字节数格式化为易读字符串。"""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def parse_transit_relay(relay_spec: str) -> tuple[str, int]:
    """解析中继地址，支持 'tcp:host:port'、'host:port'、'tcp://host:port'。"""
    spec = (relay_spec or "").strip()
    if spec.startswith("tcp://"):
        spec = spec[len("tcp://"):]
    elif spec.startswith("tcp:"):
        spec = spec[len("tcp:"):]
    if ":" not in spec:
        raise ValueError(f"中继地址格式不正确（需要 host:port）: {relay_spec}")
    host, port_str = spec.rsplit(":", 1)
    host = host.strip(" []")
    if not host:
        raise ValueError(f"中继主机名不能为空: {relay_spec}")
    try:
        port = int(port_str.strip())
    except ValueError as exc:
        raise ValueError(f"中继端口必须是整数: {relay_spec}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"中继端口必须在 1-65535 之间: {port}")
    return host, port


def is_valid_websocket_url(url: str) -> bool:
    """校验 Mailbox WebSocket 地址格式。"""
    u = (url or "").strip().lower()
    return (u.startswith("ws://") or u.startswith("wss://")) and len(u) > 6


def make_temp_part_path(dest_path: Path) -> Path:
    """为接收中的文件生成同目录临时文件，避免写入半成品覆盖。"""
    return dest_path.with_name(f".{dest_path.name}.{secrets.token_hex(4)}.wandrop.part")


def remove_quietly(path: Optional[str | Path]) -> None:
    """安全删除临时文件，忽略不存在等非致命错误。"""
    if not path:
        return
    try:
        p = Path(path)
        if p.exists():
            os.remove(p)
    except OSError:
        pass
