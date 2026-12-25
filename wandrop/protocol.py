"""纯 Python Magic Wormhole 协议实现（Mailbox WebSocket v1 + SPAKE2 + Transit 直连/中继 + NaCl SecretBox）。

零 Twisted 依赖，可在同一个 GUI 进程内反复发起任意次传输，且对 PyInstaller --onefile 极为友好。
默认兼容官方公共服务器：
  - Mailbox: ws://relay.magic-wormhole.io:4000/v1
  - Transit Relay: tcp:transit.magic-wormhole.io:4001
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import struct
from typing import Any, Callable, Optional

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox
from spake2 import SPAKE2_Symmetric

try:
    from websockets.asyncio.client import connect as ws_connect
except ImportError:  # pragma: no cover
    from websockets import connect as ws_connect  # type: ignore[no-redef]

from .security import (
    derive_phase_key,
    derive_record_keys,
    derive_transit_key,
    parse_transit_relay,
)

MAX_RECORD_SIZE = 16 * 1024 * 1024  # 单帧上限 16 MB，防止恶意超大包 OOM
RECORD_IO_TIMEOUT = 35.0  # 单帧读写空闲超时（秒），避免跨境中继静默断连无限卡死


class ProtocolError(RuntimeError):
    """协议协商、认证或网络传输异常。"""


def _counter_nonce(counter: int) -> bytes:
    """将单调递增计数器编码为 24 字节大端序 NaCl Nonce。"""
    return counter.to_bytes(24, byteorder="big")


def get_local_ipv4_hints() -> list[str]:
    """探测本机可用的非回环 IPv4 地址，用于局域网/公网直连竞速。"""
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except OSError:
        pass
    return sorted(ips)


class EncryptedStream:
    """基于 NaCl SecretBox + 单向递增 Nonce 的双向加密记录流（带读写超时）。"""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        send_key: bytes,
        recv_key: bytes,
        mode: str = "中继加密",
        io_timeout: float = RECORD_IO_TIMEOUT,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self._send_box = SecretBox(send_key)
        self._recv_box = SecretBox(recv_key)
        self._send_nonce = 0
        self._recv_nonce = 0
        self.mode = mode
        self.io_timeout = io_timeout
        self._closed = False

    def _timeout_message(self, action: str, timeout: float) -> str:
        return (
            f"{action}超时（{int(timeout)} 秒无响应），当前通道：{self.mode}。"
            "可能因跨境中继丢包/限速或连接已被静默重置。"
            "请重试、先发送小文件测试，或在「传输记录 / 设置」中切换更近的自建私有中继。"
        )

    async def _readexactly_with_timeout(
        self,
        n: int,
        timeout: float,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> bytes:
        task = asyncio.create_task(self.reader.readexactly(n))
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            while True:
                if cancel_check and cancel_check():
                    task.cancel()
                    raise InterruptedError("传输已取消")
                remaining = deadline - loop.time()
                if remaining <= 0:
                    task.cancel()
                    raise ProtocolError(self._timeout_message("接收数据", timeout))
                done, _ = await asyncio.wait({task}, timeout=min(0.4, remaining))
                if task in done:
                    return task.result()
        except asyncio.CancelledError:
            task.cancel()
            raise
        except asyncio.IncompleteReadError as exc:
            raise ProtocolError(
                f"对方已断开连接或通道意外中断（当前通道：{self.mode}）"
            ) from exc

    async def send_record(
        self,
        plaintext: bytes,
        *,
        timeout: Optional[float] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        if self._closed:
            raise ProtocolError("加密连接已关闭")
        if cancel_check and cancel_check():
            raise InterruptedError("传输已取消")
        if len(plaintext) > MAX_RECORD_SIZE:
            raise ProtocolError("单帧数据超过允许上限")
        eff_timeout = self.io_timeout if timeout is None else timeout
        encrypted = self._send_box.encrypt(plaintext, nonce=_counter_nonce(self._send_nonce))
        payload = bytes(encrypted)
        self._send_nonce += 1
        self.writer.write(struct.pack("!I", len(payload)) + payload)
        try:
            await asyncio.wait_for(self.writer.drain(), timeout=eff_timeout)
        except asyncio.TimeoutError as exc:
            raise ProtocolError(self._timeout_message("发送数据", eff_timeout)) from exc
        except OSError as exc:
            raise ProtocolError(f"发送数据时连接中断（{self.mode}）: {exc}") from exc

    async def recv_record(
        self,
        *,
        timeout: Optional[float] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> bytes:
        if self._closed:
            raise ProtocolError("加密连接已关闭")
        eff_timeout = self.io_timeout if timeout is None else timeout
        header = await self._readexactly_with_timeout(4, eff_timeout, cancel_check)
        (length,) = struct.unpack("!I", header)
        if length == 0 or length > MAX_RECORD_SIZE + 64:
            raise ProtocolError(f"收到异常加密帧长度: {length}")
        payload = await self._readexactly_with_timeout(length, eff_timeout, cancel_check)
        expected_nonce = _counter_nonce(self._recv_nonce)
        if len(payload) < 24 or payload[:24] != expected_nonce:
            raise ProtocolError("加密帧 Nonce 校验失败（可能存在重放或数据损坏）")
        try:
            plaintext = self._recv_box.decrypt(payload[24:], nonce=expected_nonce)
        except CryptoError as exc:
            raise ProtocolError("加密数据认证失败，密钥不匹配或内容被篡改") from exc
        self._recv_nonce += 1
        return plaintext

    async def send_json(
        self,
        obj: dict[str, Any],
        *,
        timeout: Optional[float] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        await self.send_record(
            json.dumps(obj, ensure_ascii=False).encode("utf-8"),
            timeout=timeout,
            cancel_check=cancel_check,
        )

    async def recv_json(
        self,
        *,
        timeout: Optional[float] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> dict[str, Any]:
        raw = await self.recv_record(timeout=timeout, cancel_check=cancel_check)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("解析加密控制消息失败") from exc
        if not isinstance(data, dict):
            raise ProtocolError("控制消息格式不正确")
        return data

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), timeout=3.0)
        except Exception:
            pass


class MailboxClient:
    """Magic Wormhole Mailbox WebSocket v1 异步客户端。"""

    def __init__(self, mailbox_url: str, appid: str, side: str) -> None:
        self.mailbox_url = mailbox_url
        self.appid = appid
        self.side = side
        self.ws: Any = None
        self.mailbox_id: Optional[str] = None
        self.nameplate: Optional[str] = None
        self._pending: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._messages: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._reader_task: Optional[asyncio.Task[None]] = None
        self._closed = False

    async def connect(self) -> None:
        try:
            self.ws = await ws_connect(self.mailbox_url, open_timeout=15, ping_interval=20, ping_timeout=20)
        except Exception as exc:
            raise ProtocolError(f"无法连接信令服务器 ({self.mailbox_url}): {exc}") from exc
        self._reader_task = asyncio.create_task(self._read_loop())
        await self._send({"type": "bind", "appid": self.appid, "side": self.side})
        try:
            await asyncio.wait_for(self._wait_type("welcome"), timeout=10)
        except asyncio.TimeoutError:
            pass

    async def _read_loop(self) -> None:
        try:
            async for raw in self.ws:
                try:
                    msg = json.loads(raw)
                except (TypeError, json.JSONDecodeError):
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("type") == "message":
                    await self._messages.put(msg)
                elif msg.get("type") == "error":
                    await self._pending.put(msg)
                else:
                    await self._pending.put(msg)
        except asyncio.CancelledError:
            return
        except Exception:
            await self._pending.put({"type": "_disconnected"})
            await self._messages.put({"type": "_disconnected"})

    async def _send(self, payload: dict[str, Any]) -> None:
        await self.ws.send(json.dumps(payload))

    async def _wait_type(self, expected_type: str, timeout: float = 30.0) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        stash: list[dict[str, Any]] = []
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise ProtocolError(f"等待信令服务器响应超时 ({expected_type})")
                msg = await asyncio.wait_for(self._pending.get(), timeout=remaining)
                mtype = msg.get("type")
                if mtype == expected_type:
                    return msg
                if mtype == "error":
                    raise ProtocolError(f"信令服务器返回错误: {msg.get('error', 'unknown')}")
                if mtype == "_disconnected":
                    raise ProtocolError("与信令服务器的连接已断开")
                stash.append(msg)
        finally:
            for item in stash:
                await self._pending.put(item)

    async def allocate_and_open(self) -> str:
        await self._send({"type": "allocate"})
        resp = await self._wait_type("allocated", timeout=15)
        self.nameplate = str(resp["nameplate"])
        await self.claim_and_open(self.nameplate)
        return self.nameplate

    async def claim_and_open(self, nameplate: str) -> str:
        self.nameplate = nameplate
        await self._send({"type": "claim", "nameplate": nameplate})
        resp = await self._wait_type("claimed", timeout=15)
        self.mailbox_id = str(resp["mailbox"])
        await self._send({"type": "open", "mailbox": self.mailbox_id})
        return self.mailbox_id

    async def send_phase(self, phase: str, body: bytes) -> None:
        await self._send({"type": "add", "phase": phase, "body": body.hex()})

    async def recv_peer_phase(
        self,
        expected_phase: str,
        timeout: float = 300.0,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> tuple[str, bytes]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        stash: list[dict[str, Any]] = []
        try:
            while True:
                if cancel_check and cancel_check():
                    raise InterruptedError("传输已取消")
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise ProtocolError(f"等待对方消息超时 ({expected_phase})")
                try:
                    msg = await asyncio.wait_for(self._messages.get(), timeout=min(0.5, remaining))
                except asyncio.TimeoutError:
                    continue
                if msg.get("type") == "_disconnected":
                    raise ProtocolError("等待对方连接时信令服务器断开")
                if msg.get("side") == self.side:
                    continue
                if msg.get("phase") == expected_phase:
                    try:
                        return str(msg["side"]), bytes.fromhex(msg["body"])
                    except (KeyError, ValueError) as exc:
                        raise ProtocolError("收到损坏的信令消息体") from exc
                stash.append(msg)
        finally:
            for item in stash:
                await self._messages.put(item)

    async def close(self, mood: str = "happy") -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self.ws is not None:
                if self.nameplate:
                    await self._send({"type": "release", "nameplate": self.nameplate})
                if self.mailbox_id:
                    await self._send({"type": "close", "mailbox": self.mailbox_id, "mood": mood})
                await self.ws.close()
        except Exception:
            pass
        if self._reader_task:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass


def _spake2_id_symmetric(appid: str) -> bytes:
    return hashlib.sha256(appid.encode("utf-8")).digest()


async def perform_pake_and_exchange_hints(
    mailbox: MailboxClient,
    appid: str,
    full_code: str,
    my_hints: list[dict[str, Any]],
    *,
    timeout: float = 300.0,
    cancel_check: Optional[Callable[[], bool]] = None,
    status_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bytes, list[dict[str, Any]], str]:
    """执行 SPAKE2 端到端密钥协商，并在加密信道内交换 Transit 连接提示。"""
    sp = SPAKE2_Symmetric(full_code.encode("utf-8"), idSymmetric=_spake2_id_symmetric(appid))
    msg_out = sp.start()
    pake_payload = json.dumps({"pake_v1": msg_out.hex()}).encode("utf-8")
    await mailbox.send_phase("pake", pake_payload)

    if status_cb:
        status_cb("等待对方输入取件码并建立端到端密钥...")

    peer_side, peer_pake_raw = await mailbox.recv_peer_phase(
        "pake", timeout=timeout, cancel_check=cancel_check
    )
    try:
        peer_pake_hex = json.loads(peer_pake_raw.decode("utf-8"))["pake_v1"]
        peer_msg = bytes.fromhex(peer_pake_hex)
        shared_key = sp.finish(peer_msg)
    except Exception as exc:
        raise ProtocolError("PAKE 密钥协商失败，请确认取件码是否正确") from exc

    transit_key = derive_transit_key(shared_key, appid)

    my_enc_key = derive_phase_key(shared_key, mailbox.side, "transit")
    my_box = SecretBox(my_enc_key)
    enc_hints = my_box.encrypt(json.dumps({"hints": my_hints}).encode("utf-8"))
    await mailbox.send_phase("transit", bytes(enc_hints))

    _, peer_transit_raw = await mailbox.recv_peer_phase(
        "transit", timeout=30.0, cancel_check=cancel_check
    )
    peer_enc_key = derive_phase_key(shared_key, peer_side, "transit")
    peer_box = SecretBox(peer_enc_key)
    try:
        peer_hints_data = json.loads(peer_box.decrypt(peer_transit_raw).decode("utf-8"))
        peer_hints = peer_hints_data.get("hints", [])
    except Exception as exc:
        raise ProtocolError("解密对方连接信息失败（取件码不匹配或数据被篡改）") from exc

    return transit_key, peer_hints, peer_side


def _relay_token(transit_key: bytes) -> str:
    return hashlib.sha256(b"transit_relay_token:" + transit_key).hexdigest()


def _sender_handshake(transit_key: bytes) -> bytes:
    h = hashlib.sha256(b"transit_sender:" + transit_key).hexdigest()
    return f"transit sender {h} ready\n\n".encode("ascii")


def _receiver_handshake(transit_key: bytes) -> bytes:
    h = hashlib.sha256(b"transit_receiver:" + transit_key).hexdigest()
    return f"transit receiver {h} ready\n\n".encode("ascii")


async def _connect_via_relay(
    host: str,
    port: int,
    transit_key: bytes,
    side: str,
    is_sender: bool,
    connect_timeout: float = 15.0,
    wait_peer_timeout: float = 30.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=connect_timeout)
    try:
        req = f"please relay {_relay_token(transit_key)} for side {side}\n".encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=connect_timeout)
        resp = await asyncio.wait_for(reader.readline(), timeout=wait_peer_timeout)
        if resp.strip().lower() != b"ok":
            raise ProtocolError(f"中继服务器 ({host}:{port}) 拒绝请求: {resp.decode('ascii', errors='replace').strip()}")
        return await _complete_peer_handshake(reader, writer, transit_key, is_sender, f"中继 ({host}:{port})")
    except asyncio.TimeoutError as exc:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise ProtocolError(
            f"连接中继服务器 ({host}:{port}) 超时，可能因跨境网络丢包或被阻断。"
            "请重试或在「传输记录 / 设置」中切换自定义私有中继。"
        ) from exc
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _connect_direct(
    host: str,
    port: int,
    transit_key: bytes,
    is_sender: bool,
    timeout: float = 3.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        return await _complete_peer_handshake(reader, writer, transit_key, is_sender, f"直连 ({host}:{port})")
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def _complete_peer_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    transit_key: bytes,
    is_sender: bool,
    label: str,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    my_hs = _sender_handshake(transit_key) if is_sender else _receiver_handshake(transit_key)
    expected_peer_hs = _receiver_handshake(transit_key) if is_sender else _sender_handshake(transit_key)
    writer.write(my_hs)
    await asyncio.wait_for(writer.drain(), timeout=15.0)
    peer_hs = await asyncio.wait_for(reader.readexactly(len(expected_peer_hs)), timeout=20.0)
    if peer_hs != expected_peer_hs:
        raise ProtocolError("Transit 对端握手认证失败")
    return reader, writer, label


async def _race_and_select_stream(
    candidates: list[asyncio.Task[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]]],
    transit_key: bytes,
    is_sender: bool,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> EncryptedStream:
    """并发竞速多个候选连接（直连优先），选定第一个成功的连接并安全关闭其余连接。"""
    winner: Optional[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]] = None
    last_error: Optional[BaseException] = None
    pending = set(candidates)

    try:
        while pending and winner is None:
            if cancel_check and cancel_check():
                raise InterruptedError("传输已取消")
            done, pending = await asyncio.wait(pending, timeout=0.4, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                try:
                    res = task.result()
                except BaseException as exc:
                    last_error = exc
                    continue
                if winner is None:
                    winner = res
                else:
                    _, w, _ = res
                    w.close()
    finally:
        for task in pending:
            task.cancel()
        if pending:
            results = await asyncio.gather(*pending, return_exceptions=True)
            for res in results:
                if isinstance(res, tuple):
                    res[1].close()

    if winner is None:
        raise ProtocolError(f"无法建立跨网传输通道（直连与中继均失败）: {last_error}")

    reader, writer, label = winner
    if is_sender:
        writer.write(b"go\n")
        await asyncio.wait_for(writer.drain(), timeout=15.0)
    else:
        reply = await asyncio.wait_for(reader.readline(), timeout=20.0)
        if reply.strip() != b"go":
            writer.close()
            raise ProtocolError("发送方未确认选用该传输通道")

    send_base, recv_base = derive_record_keys(transit_key)
    if is_sender:
        return EncryptedStream(reader, writer, send_key=send_base, recv_key=recv_base, mode=label)
    return EncryptedStream(reader, writer, send_key=recv_base, recv_key=send_base, mode=label)


async def establish_sender_stream(
    mailbox: MailboxClient,
    appid: str,
    full_code: str,
    transit_relay: str,
    *,
    enable_direct_tcp: bool = True,
    timeout: float = 300.0,
    cancel_check: Optional[Callable[[], bool]] = None,
    status_cb: Optional[Callable[[str], None]] = None,
) -> EncryptedStream:
    """发送方：可选启动直连监听 -> SPAKE2 交换提示 -> 直连/中继竞速。"""
    relay_host, relay_port = parse_transit_relay(transit_relay)
    my_hints: list[dict[str, Any]] = [{"type": "relay", "host": relay_host, "port": relay_port}]
    server: Optional[asyncio.AbstractServer] = None
    direct_queue: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]] = asyncio.Queue()

    if enable_direct_tcp:
        try:
            async def _on_direct(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                await direct_queue.put((r, w, "局域网/公网直连"))

            server = await asyncio.start_server(_on_direct, "0.0.0.0", 0)
            sock = server.sockets[0]
            listen_port = sock.getsockname()[1]
            local_ips = await asyncio.to_thread(get_local_ipv4_hints)
            for ip in local_ips:
                my_hints.append({"type": "direct", "host": ip, "port": listen_port})
        except OSError:
            server = None

    try:
        transit_key, peer_hints, _ = await perform_pake_and_exchange_hints(
            mailbox,
            appid,
            full_code,
            my_hints,
            timeout=timeout,
            cancel_check=cancel_check,
            status_cb=status_cb,
        )
        if status_cb:
            status_cb(f"密钥协商成功，正在建立通道（直连优先，中继 {relay_host}:{relay_port} 兜底）...")

        tasks: list[asyncio.Task[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]]] = []
        tasks.append(
            asyncio.create_task(
                _connect_via_relay(relay_host, relay_port, transit_key, mailbox.side, is_sender=True)
            )
        )
        for h in peer_hints:
            if h.get("type") == "relay" and (h.get("host"), h.get("port")) != (relay_host, relay_port):
                tasks.append(
                    asyncio.create_task(
                        _connect_via_relay(
                            str(h["host"]), int(h["port"]), transit_key, mailbox.side, is_sender=True
                        )
                    )
                )
        if server is not None:
            async def _wait_inbound() -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
                r, w, lbl = await asyncio.wait_for(direct_queue.get(), timeout=4.0)
                return await _complete_peer_handshake(r, w, transit_key, is_sender=True, label=lbl)

            tasks.append(asyncio.create_task(_wait_inbound()))

        return await _race_and_select_stream(tasks, transit_key, is_sender=True, cancel_check=cancel_check)
    finally:
        if server is not None:
            server.close()
            try:
                await server.wait_closed()
            except Exception:
                pass


async def establish_receiver_stream(
    mailbox: MailboxClient,
    appid: str,
    full_code: str,
    transit_relay: str,
    *,
    enable_direct_tcp: bool = True,
    timeout: float = 60.0,
    cancel_check: Optional[Callable[[], bool]] = None,
    status_cb: Optional[Callable[[str], None]] = None,
) -> EncryptedStream:
    """接收方：加入通道 -> SPAKE2 交换提示 -> 直连优先 + 中继竞速。"""
    relay_host, relay_port = parse_transit_relay(transit_relay)
    my_hints: list[dict[str, Any]] = [{"type": "relay", "host": relay_host, "port": relay_port}]

    transit_key, peer_hints, _ = await perform_pake_and_exchange_hints(
        mailbox,
        appid,
        full_code,
        my_hints,
        timeout=timeout,
        cancel_check=cancel_check,
        status_cb=status_cb,
    )
    if status_cb:
        status_cb(f"密钥协商成功，正在连接发送方（直连优先，中继 {relay_host}:{relay_port} 兜底）...")

    tasks: list[asyncio.Task[tuple[asyncio.StreamReader, asyncio.StreamWriter, str]]] = []
    if enable_direct_tcp:
        for h in peer_hints:
            if h.get("type") == "direct":
                tasks.append(
                    asyncio.create_task(
                        _connect_direct(
                            str(h["host"]), int(h["port"]), transit_key, is_sender=False
                        )
                    )
                )

    relay_targets: list[tuple[str, int]] = []
    for h in peer_hints:
        if h.get("type") == "relay":
            pair = (str(h["host"]), int(h["port"]))
            if pair not in relay_targets:
                relay_targets.append(pair)
    if (relay_host, relay_port) not in relay_targets:
        relay_targets.append((relay_host, relay_port))

    async def _delayed_relay(rhost: str, rport: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
        if enable_direct_tcp and any(h.get("type") == "direct" for h in peer_hints):
            await asyncio.sleep(0.45)
        return await _connect_via_relay(rhost, rport, transit_key, mailbox.side, is_sender=False)

    for rhost, rport in relay_targets:
        tasks.append(asyncio.create_task(_delayed_relay(rhost, rport)))

    return await _race_and_select_stream(tasks, transit_key, is_sender=False, cancel_check=cancel_check)
