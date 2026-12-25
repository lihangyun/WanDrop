"""高层文件传输逻辑：64 KB 流式分块读写、SHA-256 校验、防路径穿越落盘、实时速度与进度回调。"""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import APP_ID, DEFAULT_MAILBOX_URL, DEFAULT_TRANSIT_RELAY
from .archive import zip_directory
from .protocol import (
    RECORD_IO_TIMEOUT,
    MailboxClient,
    ProtocolError,
    establish_receiver_stream,
    establish_sender_stream,
)
from .security import (
    compute_file_sha256,
    generate_code,
    make_temp_part_path,
    parse_code,
    remove_quietly,
    safe_destination_path,
    sanitize_filename,
)

CHUNK_SIZE = 64 * 1024  # 64 KB 分块：海外中继较慢时也能平滑刷新进度


@dataclass
class TransferProgress:
    phase: str
    sent_bytes: int = 0
    total_bytes: int = 0
    speed_bps: float = 0.0
    percent: float = 0.0
    mode: str = ""
    filename: str = ""


@dataclass
class TransferResult:
    filename: str
    size_bytes: int
    sha256: str
    mode: str
    saved_path: Optional[str] = None


async def send_path(
    target_path: str | Path,
    *,
    mailbox_url: str = DEFAULT_MAILBOX_URL,
    transit_relay: str = DEFAULT_TRANSIT_RELAY,
    appid: str = APP_ID,
    enable_direct_tcp: bool = True,
    wait_timeout: float = 600.0,
    on_code: Optional[Callable[[str], None]] = None,
    on_status: Optional[Callable[[str], None]] = None,
    on_progress: Optional[Callable[[TransferProgress], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> TransferResult:
    """发送单个文件或文件夹（文件夹自动临时打包 zip）。"""
    path = Path(target_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"找不到要发送的文件或文件夹: {path}")

    temp_zip: Optional[Path] = None
    mailbox: Optional[MailboxClient] = None
    stream = None

    try:
        if path.is_dir():
            if on_status:
                on_status("正在将文件夹打包为临时 ZIP...")
            temp_zip, display_name = await asyncio.to_thread(
                zip_directory,
                path,
                lambda idx, total, name: on_status(f"正在打包 ({idx}/{total}): {name}") if on_status else None,
                cancel_check,
            )
            send_file = temp_zip
        else:
            send_file = path
            display_name = path.name

        display_name = sanitize_filename(display_name, fallback="wandrop_file")
        total_size = send_file.stat().st_size

        if on_status:
            on_status("正在计算 SHA-256 完整性校验值...")
        file_sha256 = await asyncio.to_thread(
            compute_file_sha256, send_file, 1024 * 1024, cancel_check
        )

        side = secrets.token_hex(8)
        mailbox = MailboxClient(mailbox_url=mailbox_url, appid=appid, side=side)
        if on_status:
            on_status("正在连接公共/自定义信令服务器并生成取件码...")
        await mailbox.connect()
        nameplate = await mailbox.allocate_and_open()
        full_code = generate_code(nameplate, word_count=2)

        if on_code:
            on_code(full_code)
        if on_status:
            on_status("取件码已生成，等待对方输入连接...")

        stream = await establish_sender_stream(
            mailbox=mailbox,
            appid=appid,
            full_code=full_code,
            transit_relay=transit_relay,
            enable_direct_tcp=enable_direct_tcp,
            timeout=wait_timeout,
            cancel_check=cancel_check,
            status_cb=on_status,
        )

        meta = {
            "type": "offer",
            "filename": display_name,
            "size": total_size,
            "sha256": file_sha256,
            "is_zipped_folder": path.is_dir(),
        }
        await stream.send_json(meta, timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)

        if on_progress:
            on_progress(
                TransferProgress(
                    phase="sending",
                    sent_bytes=0,
                    total_bytes=total_size,
                    speed_bps=0.0,
                    percent=0.0 if total_size > 0 else 100.0,
                    mode=stream.mode,
                    filename=display_name,
                )
            )
        if on_status:
            on_status(f"等待对方确认接收元数据（{stream.mode}）...")

        ack = await stream.recv_json(timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
        if ack.get("type") != "accept":
            raise ProtocolError(ack.get("reason") or "对方拒绝接收或未确认")

        if on_status:
            on_status(f"正在加密发送 {display_name}（{stream.mode}，若超 {int(RECORD_IO_TIMEOUT)} 秒无响应将自动超时）...")

        sent = 0
        start_time = time.monotonic()
        last_report = 0.0

        with open(send_file, "rb") as f:
            while True:
                if cancel_check and cancel_check():
                    raise InterruptedError("已取消发送")
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                await stream.send_record(chunk, timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
                sent += len(chunk)
                now = time.monotonic()
                if now - last_report >= 0.08 or sent == total_size:
                    elapsed = max(now - start_time, 1e-3)
                    pct = (sent / total_size * 100.0) if total_size > 0 else 100.0
                    if on_progress:
                        on_progress(
                            TransferProgress(
                                phase="sending",
                                sent_bytes=sent,
                                total_bytes=total_size,
                                speed_bps=sent / elapsed,
                                percent=min(100.0, pct),
                                mode=stream.mode,
                                filename=display_name,
                            )
                        )
                    last_report = now

        if total_size == 0 and on_progress:
            on_progress(
                TransferProgress(
                    phase="sending",
                    sent_bytes=0,
                    total_bytes=0,
                    speed_bps=0.0,
                    percent=100.0,
                    mode=stream.mode,
                    filename=display_name,
                )
            )

        if on_status:
            on_status("等待对方完成 SHA-256 校验确认...")
        done_msg = await stream.recv_json(timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
        if done_msg.get("type") != "done" or not done_msg.get("ok"):
            raise ProtocolError(done_msg.get("reason") or "对方校验失败，请重试")

        await mailbox.close(mood="happy")
        return TransferResult(
            filename=display_name,
            size_bytes=total_size,
            sha256=file_sha256,
            mode=stream.mode,
        )
    finally:
        if stream is not None:
            await stream.close()
        if mailbox is not None:
            await mailbox.close(mood="err")
        if temp_zip is not None:
            remove_quietly(temp_zip)


async def receive_to_dir(
    code: str,
    save_dir: str | Path,
    *,
    mailbox_url: str = DEFAULT_MAILBOX_URL,
    transit_relay: str = DEFAULT_TRANSIT_RELAY,
    appid: str = APP_ID,
    enable_direct_tcp: bool = True,
    on_status: Optional[Callable[[str], None]] = None,
    on_progress: Optional[Callable[[TransferProgress], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> TransferResult:
    """根据取件码接收文件到 save_dir（严格防路径穿越 + SHA-256 校验 + 原子落盘）。"""
    nameplate, normalized_code = parse_code(code)
    side = secrets.token_hex(8)
    mailbox: Optional[MailboxClient] = None
    stream = None
    part_path: Optional[Path] = None

    try:
        mailbox = MailboxClient(mailbox_url=mailbox_url, appid=appid, side=side)
        if on_status:
            on_status("正在连接信令服务器并加入取件通道...")
        await mailbox.connect()
        await mailbox.claim_and_open(nameplate)

        stream = await establish_receiver_stream(
            mailbox=mailbox,
            appid=appid,
            full_code=normalized_code,
            transit_relay=transit_relay,
            enable_direct_tcp=enable_direct_tcp,
            timeout=60.0,
            cancel_check=cancel_check,
            status_cb=on_status,
        )

        offer = await stream.recv_json(timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
        if offer.get("type") != "offer":
            raise ProtocolError("未收到有效的文件元数据")

        raw_filename = str(offer.get("filename", "received_file"))
        total_size = int(offer.get("size", 0))
        expected_sha = str(offer.get("sha256", "")).lower().strip()
        if total_size < 0:
            raise ProtocolError("文件大小非法")
        if len(expected_sha) != 64:
            raise ProtocolError("缺少有效的 SHA-256 校验值")

        dest_path = safe_destination_path(save_dir, raw_filename)
        part_path = make_temp_part_path(dest_path)

        # 立即刷新文件真实总大小，避免在首块到达前一直显示 0 B / 0 B
        if on_progress:
            on_progress(
                TransferProgress(
                    phase="receiving",
                    sent_bytes=0,
                    total_bytes=total_size,
                    speed_bps=0.0,
                    percent=0.0 if total_size > 0 else 100.0,
                    mode=stream.mode,
                    filename=dest_path.name,
                )
            )

        await stream.send_json({"type": "accept"}, timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
        if on_status:
            on_status(f"正在加密接收 {dest_path.name}（{stream.mode}，若超 {int(RECORD_IO_TIMEOUT)} 秒无响应将自动超时）...")

        received = 0
        hasher = hashlib.sha256()
        start_time = time.monotonic()
        last_report = 0.0

        with open(part_path, "wb") as f:
            while received < total_size:
                if cancel_check and cancel_check():
                    raise InterruptedError("已取消接收")
                chunk = await stream.recv_record(timeout=RECORD_IO_TIMEOUT, cancel_check=cancel_check)
                remaining = total_size - received
                if len(chunk) > remaining:
                    raise ProtocolError("收到超出声明大小的数据块")
                f.write(chunk)
                hasher.update(chunk)
                received += len(chunk)
                now = time.monotonic()
                if now - last_report >= 0.08 or received == total_size:
                    elapsed = max(now - start_time, 1e-3)
                    pct = (received / total_size * 100.0) if total_size > 0 else 100.0
                    if on_progress:
                        on_progress(
                            TransferProgress(
                                phase="receiving",
                                sent_bytes=received,
                                total_bytes=total_size,
                                speed_bps=received / elapsed,
                                percent=min(100.0, pct),
                                mode=stream.mode,
                                filename=dest_path.name,
                            )
                        )
                    last_report = now

        if total_size == 0 and on_progress:
            on_progress(
                TransferProgress(
                    phase="receiving",
                    sent_bytes=0,
                    total_bytes=0,
                    speed_bps=0.0,
                    percent=100.0,
                    mode=stream.mode,
                    filename=dest_path.name,
                )
            )

        actual_sha = hasher.hexdigest()
        if actual_sha != expected_sha:
            remove_quietly(part_path)
            part_path = None
            await stream.send_json(
                {"type": "done", "ok": False, "reason": "SHA-256 校验不一致"},
                timeout=RECORD_IO_TIMEOUT,
            )
            raise ProtocolError("SHA-256 完整性校验失败，文件可能已损坏，已自动删除临时文件")

        os.replace(part_path, dest_path)
        part_path = None
        await stream.send_json({"type": "done", "ok": True}, timeout=RECORD_IO_TIMEOUT)
        await mailbox.close(mood="happy")

        return TransferResult(
            filename=dest_path.name,
            size_bytes=total_size,
            sha256=actual_sha,
            mode=stream.mode,
            saved_path=str(dest_path),
        )
    finally:
        if part_path is not None:
            remove_quietly(part_path)
        if stream is not None:
            await stream.close()
        if mailbox is not None:
            await mailbox.close(mood="err")
