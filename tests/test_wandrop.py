"""WanDrop 单元测试与端到端回环集成测试。"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from wandrop.archive import zip_directory
from wandrop.config import (
    append_history,
    get_effective_relays,
    load_config,
    save_config,
)
from wandrop.security import (
    compute_file_sha256,
    derive_phase_key,
    derive_record_keys,
    derive_transit_key,
    format_bytes,
    generate_code,
    hkdf_sha256,
    is_valid_websocket_url,
    parse_code,
    parse_transit_relay,
    safe_destination_path,
    sanitize_filename,
)


class TestSecurity(unittest.TestCase):
    def test_hkdf_and_key_separation(self) -> None:
        k1 = hkdf_sha256(b"secret", 32, info=b"a")
        k2 = hkdf_sha256(b"secret", 32, info=b"b")
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)
        self.assertEqual(k1, hkdf_sha256(b"secret", 32, info=b"a"))

        p1 = derive_phase_key(k1, "side1", "transit")
        p2 = derive_phase_key(k1, "side2", "transit")
        self.assertNotEqual(p1, p2)

        tk = derive_transit_key(k1, "app/v1")
        sk, rk = derive_record_keys(tk)
        self.assertNotEqual(sk, rk)

    def test_code_generate_and_parse(self) -> None:
        code = generate_code("42", word_count=2)
        nameplate, norm = parse_code(code)
        self.assertEqual(nameplate, "42")
        self.assertEqual(norm, code)

        n2, norm2 = parse_code("  7  RIVER   apple ")
        self.assertEqual(n2, "7")
        self.assertEqual(norm2, "7-river-apple")

        with self.assertRaises(ValueError):
            parse_code("invalidcode")
        with self.assertRaises(ValueError):
            parse_code("abc-river-apple")

    def test_sanitize_filename_prevents_traversal(self) -> None:
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename(r"C:\Windows\System32\evil.exe"), "evil.exe")
        self.assertEqual(sanitize_filename(".."), "received_file")
        self.assertEqual(sanitize_filename(""), "received_file")
        self.assertTrue(sanitize_filename("CON.txt").startswith("_"))
        cleaned = sanitize_filename('a<b>c:d"e|f?g*h.txt')
        for ch in '<>:"|?*':
            self.assertNotIn(ch, cleaned)

    def test_safe_destination_path_collision_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            p1 = safe_destination_path(base, "../secret/report.pdf")
            self.assertEqual(p1.parent, base.resolve())
            self.assertEqual(p1.name, "report.pdf")
            p1.write_bytes(b"hello")

            p2 = safe_destination_path(base, "report.pdf")
            self.assertEqual(p2.name, "report (1).pdf")
            self.assertEqual(p2.parent, base.resolve())

    def test_sha256_and_format_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "data.bin"
            fp.write_bytes(b"wandrop" * 1000)
            h1 = compute_file_sha256(fp, chunk_size=128)
            h2 = compute_file_sha256(fp, chunk_size=4096)
            self.assertEqual(h1, h2)
            self.assertEqual(len(h1), 64)

        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024 * 1024), "1.00 MB")

    def test_relay_and_ws_validation(self) -> None:
        self.assertEqual(parse_transit_relay("tcp:127.0.0.1:4001"), ("127.0.0.1", 4001))
        self.assertEqual(parse_transit_relay("127.0.0.1:5000"), ("127.0.0.1", 5000))
        self.assertEqual(parse_transit_relay("tcp://127.0.0.1:4002"), ("127.0.0.1", 4002))
        with self.assertRaises(ValueError):
            parse_transit_relay("bad-relay-without-port")
        with self.assertRaises(ValueError):
            parse_transit_relay("host:99999")

        self.assertTrue(is_valid_websocket_url("ws" + "://127.0.0.1:4000/v1"))
        self.assertTrue(is_valid_websocket_url("wss" + "://127.0.0.1/v1"))
        self.assertFalse(is_valid_websocket_url("http" + "://127.0.0.1"))


class TestConfigAndArchive(unittest.TestCase):
    def test_config_roundtrip_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg = load_config(cfg_path)
            self.assertFalse(cfg["use_custom_relay"])
            custom_ws = "wss" + "://127.0.0.1:4443/v1"
            cfg["use_custom_relay"] = True
            cfg["mailbox_url"] = custom_ws
            cfg["transit_relay"] = "tcp:127.0.0.1:4001"
            save_config(cfg, cfg_path)

            loaded = load_config(cfg_path)
            self.assertEqual(get_effective_relays(loaded), (custom_ws, "tcp:127.0.0.1:4001"))

            append_history(
                loaded,
                direction="发送",
                filename="demo.txt",
                size_bytes=123,
                status="成功",
                mode="中继",
                config_path=cfg_path,
            )
            reloaded = load_config(cfg_path)
            self.assertEqual(len(reloaded["history"]), 1)
            self.assertEqual(reloaded["history"][0]["filename"], "demo.txt")

    def test_zip_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / "myfolder"
            (folder / "sub").mkdir(parents=True)
            (folder / "a.txt").write_text("alpha", encoding="utf-8")
            (folder / "sub" / "b.txt").write_text("beta", encoding="utf-8")

            zip_path, zip_name = zip_directory(folder)
            try:
                self.assertEqual(zip_name, "myfolder.zip")
                with zipfile.ZipFile(zip_path, "r") as zf:
                    names = sorted(zf.namelist())
                    self.assertIn("myfolder/a.txt", names)
                    self.assertIn("myfolder/sub/b.txt", names)
            finally:
                zip_path.unlink(missing_ok=True)


def _has_network_deps() -> bool:
    try:
        import nacl  # noqa: F401
        import spake2  # noqa: F401
        import websockets  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(_has_network_deps(), "spake2/pynacl/websockets not installed in current env")
class TestEndToEndLoopback(unittest.IsolatedAsyncioTestCase):
    async def test_relay_end_to_end_file_transfer(self) -> None:
        import websockets
        from wandrop.transfer import receive_to_dir, send_path

        mailboxes: dict[str, list[dict]] = {}
        subscribers: dict[str, list] = {}
        counter = {"n": 1}

        async def mailbox_handler(ws):
            side = None
            mb_id = None
            async for raw in ws:
                msg = json.loads(raw)
                t = msg.get("type")
                if t == "bind":
                    side = msg.get("side")
                    await ws.send(json.dumps({"type": "welcome", "welcome": {}}))
                elif t == "allocate":
                    np = str(counter["n"])
                    counter["n"] += 1
                    await ws.send(json.dumps({"type": "allocated", "nameplate": np}))
                elif t == "claim":
                    np = str(msg["nameplate"])
                    mb_id = f"mb-{np}"
                    mailboxes.setdefault(mb_id, [])
                    await ws.send(json.dumps({"type": "claimed", "mailbox": mb_id}))
                elif t == "open":
                    mb_id = str(msg["mailbox"])
                    subscribers.setdefault(mb_id, []).append(ws)
                    for old in mailboxes.get(mb_id, []):
                        await ws.send(json.dumps(old))
                elif t == "add" and mb_id:
                    ev = {
                        "type": "message",
                        "side": side,
                        "phase": msg["phase"],
                        "body": msg["body"],
                    }
                    mailboxes.setdefault(mb_id, []).append(ev)
                    for sub in list(subscribers.get(mb_id, [])):
                        try:
                            await sub.send(json.dumps(ev))
                        except Exception:
                            pass
                elif t in ("release", "close"):
                    await ws.send(json.dumps({"type": "ack"}))

        waiting: dict[str, tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}

        async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await r.read(65536)
                    if not data:
                        break
                    w.write(data)
                    await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        async def relay_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            line = (await reader.readline()).decode("ascii", errors="ignore").strip()
            parts = line.split()
            if len(parts) < 3 or parts[0] != "please" or parts[1] != "relay":
                writer.close()
                return
            token = parts[2]
            if token not in waiting:
                waiting[token] = (reader, writer)
                return
            r1, w1 = waiting.pop(token)
            w1.write(b"ok\n")
            writer.write(b"ok\n")
            await asyncio.gather(w1.drain(), writer.drain())
            await asyncio.gather(pipe(r1, writer), pipe(reader, w1))

        ws_server = await websockets.serve(mailbox_handler, "127.0.0.1", 0)
        ws_port = ws_server.sockets[0].getsockname()[1]
        relay_server = await asyncio.start_server(relay_handler, "127.0.0.1", 0)
        relay_port = relay_server.sockets[0].getsockname()[1]

        try:
            with tempfile.TemporaryDirectory() as td:
                src = Path(td) / "测试文件.bin"
                dst_dir = Path(td) / "recv"
                payload = os.urandom(600 * 1024 + 123)
                src.write_bytes(payload)

                code_ready = asyncio.Event()
                holder: dict[str, str] = {}

                def on_code(c: str) -> None:
                    holder["code"] = c
                    code_ready.set()

                send_task = asyncio.create_task(
                    send_path(
                        src,
                        mailbox_url=f"ws://127.0.0.1:{ws_port}/v1",
                        transit_relay=f"tcp:127.0.0.1:{relay_port}",
                        enable_direct_tcp=False,
                        on_code=on_code,
                    )
                )
                await asyncio.wait_for(code_ready.wait(), timeout=10)
                recv_res = await receive_to_dir(
                    holder["code"],
                    dst_dir,
                    mailbox_url=f"ws://127.0.0.1:{ws_port}/v1",
                    transit_relay=f"tcp:127.0.0.1:{relay_port}",
                    enable_direct_tcp=False,
                )
                send_res = await send_task

                self.assertEqual(send_res.sha256, recv_res.sha256)
                self.assertEqual(Path(recv_res.saved_path).read_bytes(), payload)
        finally:
            ws_server.close()
            await ws_server.wait_closed()
            relay_server.close()
            await relay_server.wait_closed()


if __name__ == "__main__":
    unittest.main()
