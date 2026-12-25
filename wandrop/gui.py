"""WanDrop 中文桌面 GUI（tkinter / ttk）：发送文件、接收文件、传输记录与高级设置。"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import threading
import tkinter as tk
import traceback
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from . import APP_NAME, DEFAULT_MAILBOX_URL, DEFAULT_TRANSIT_RELAY, __version__
from .config import (
    append_history,
    get_config_dir,
    get_config_path,
    get_effective_relays,
    load_config,
    save_config,
)
from .security import format_bytes, is_valid_websocket_url, parse_transit_relay
from .transfer import TransferProgress, receive_to_dir, send_path


def _open_folder(folder_or_file: str | Path) -> None:
    p = Path(folder_or_file)
    target = p.parent if p.is_file() else p
    target.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        if p.is_file():
            subprocess.Popen(["explorer", "/select,", str(p)])
        else:
            os.startfile(str(target))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(target)])
    else:
        subprocess.Popen(["xdg-open", str(target)])


class WanDropApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_NAME} v{__version__} - 跨网端到端加密文件互传")
        self.root.geometry("660x520")
        self.root.minsize(600, 460)

        self.cfg = load_config()
        self._send_cancel = threading.Event()
        self._recv_cancel = threading.Event()
        self._send_busy = False
        self._recv_busy = False
        self._last_saved_path: Optional[str] = None

        self._setup_style()
        self._build_ui()
        self._refresh_history_tree()

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        for theme in ("vista", "clam", "default"):
            if theme in style.theme_names():
                try:
                    style.theme_use(theme)
                    break
                except tk.TclError:
                    continue
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 13, "bold"))
        style.configure("Sub.TLabel", foreground="#555555")
        style.configure("Code.TLabel", font=("Consolas", 16, "bold"), foreground="#0b57d0")
        style.configure("Accent.TButton", font=("Microsoft YaHei UI", 9, "bold"))

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(outer)
        header.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(header, text=f"{APP_NAME}", style="Title.TLabel").pack(side=tk.LEFT)
        ttk.Label(
            header,
            text="  跨网端到端加密互传 · 零服务器开箱即用 · SHA-256 校验",
            style="Sub.TLabel",
        ).pack(side=tk.LEFT, pady=(4, 0))

        self.notebook = ttk.Notebook(outer)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_send = ttk.Frame(self.notebook, padding=14)
        self.tab_recv = ttk.Frame(self.notebook, padding=14)
        self.tab_hist = ttk.Frame(self.notebook, padding=12)

        self.notebook.add(self.tab_send, text="  发送文件  ")
        self.notebook.add(self.tab_recv, text="  接收文件  ")
        self.notebook.add(self.tab_hist, text="  传输记录 / 设置  ")

        self._build_send_tab()
        self._build_recv_tab()
        self._build_history_settings_tab()

    # -------------------- 发送页签 --------------------
    def _build_send_tab(self) -> None:
        f = self.tab_send

        path_frame = ttk.LabelFrame(f, text="1. 选择要发送的文件或文件夹", padding=10)
        path_frame.pack(fill=tk.X, pady=(0, 10))

        self.send_path_var = tk.StringVar()
        entry = ttk.Entry(path_frame, textvariable=self.send_path_var)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        ttk.Button(path_frame, text="选择文件", command=self._choose_send_file).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(path_frame, text="选择文件夹", command=self._choose_send_folder).pack(side=tk.LEFT)

        action_frame = ttk.Frame(f)
        action_frame.pack(fill=tk.X, pady=(0, 10))
        self.btn_send_start = ttk.Button(
            action_frame, text="生成取件码并等待发送", style="Accent.TButton", command=self._start_send
        )
        self.btn_send_start.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_send_cancel = ttk.Button(
            action_frame, text="取消", state=tk.DISABLED, command=self._cancel_send
        )
        self.btn_send_cancel.pack(side=tk.LEFT)

        code_frame = ttk.LabelFrame(f, text="2. 将此短取件码发给对方（一次性有效）", padding=12)
        code_frame.pack(fill=tk.X, pady=(0, 10))

        self.send_code_var = tk.StringVar(value="— 尚未生成 —")
        ttk.Label(code_frame, textvariable=self.send_code_var, style="Code.TLabel").pack(side=tk.LEFT, padx=(4, 12))
        self.btn_copy_code = ttk.Button(code_frame, text="一键复制", state=tk.DISABLED, command=self._copy_code)
        self.btn_copy_code.pack(side=tk.RIGHT)

        prog_frame = ttk.LabelFrame(f, text="3. 传输进度", padding=10)
        prog_frame.pack(fill=tk.BOTH, expand=True)

        self.send_status_var = tk.StringVar(value="请选择文件或文件夹后点击“生成取件码并等待发送”。")
        ttk.Label(prog_frame, textvariable=self.send_status_var, wraplength=580).pack(anchor=tk.W, pady=(0, 6))

        self.send_progress = ttk.Progressbar(prog_frame, mode="determinate", maximum=100)
        self.send_progress.pack(fill=tk.X, pady=(0, 6))

        self.send_metrics_var = tk.StringVar(value="0%  |  0 B / 0 B  |  0.00 MB/s")
        ttk.Label(prog_frame, textvariable=self.send_metrics_var, style="Sub.TLabel").pack(anchor=tk.W)

    def _choose_send_file(self) -> None:
        path = filedialog.askopenfilename(title="选择要发送的文件")
        if path:
            self.send_path_var.set(path)

    def _choose_send_folder(self) -> None:
        path = filedialog.askdirectory(title="选择要发送的文件夹（将自动临时打包为 ZIP）")
        if path:
            self.send_path_var.set(path)

    def _copy_code(self) -> None:
        code = self.send_code_var.get().strip()
        if code and not code.startswith("—"):
            self.root.clipboard_clear()
            self.root.clipboard_append(code)
            self.send_status_var.set(f"已复制取件码：{code}")

    def _start_send(self) -> None:
        if self._send_busy:
            return
        target = self.send_path_var.get().strip()
        if not target or not Path(target).exists():
            messagebox.showwarning("提示", "请先选择有效的文件或文件夹。")
            return

        mailbox_url, transit_relay = get_effective_relays(self.cfg)
        enable_direct = bool(self.cfg.get("enable_direct_tcp", True))

        self._send_cancel.clear()
        self._send_busy = True
        self.btn_send_start.config(state=tk.DISABLED)
        self.btn_send_cancel.config(state=tk.NORMAL)
        self.btn_copy_code.config(state=tk.DISABLED)
        self.send_code_var.set("正在生成...")
        self.send_progress["value"] = 0
        self.send_metrics_var.set("0%  |  0 B / 0 B  |  0.00 MB/s")

        def worker() -> None:
            try:
                res = asyncio.run(
                    send_path(
                        target,
                        mailbox_url=mailbox_url,
                        transit_relay=transit_relay,
                        enable_direct_tcp=enable_direct,
                        on_code=lambda c: self.root.after(0, self._on_send_code, c),
                        on_status=lambda s: self.root.after(0, self.send_status_var.set, s),
                        on_progress=lambda p: self.root.after(0, self._on_send_progress, p),
                        cancel_check=self._send_cancel.is_set,
                    )
                )
                append_history(
                    self.cfg,
                    direction="发送",
                    filename=res.filename,
                    size_bytes=res.size_bytes,
                    status="成功",
                    mode=res.mode,
                    detail=f"SHA-256: {res.sha256[:12]}…",
                )
                self.root.after(0, self._on_send_done, res.filename, res.size_bytes, res.mode)
            except InterruptedError:
                self.root.after(0, self._on_send_error, "已取消发送。", False)
            except Exception as exc:
                self.root.after(0, self._on_send_error, str(exc), True)

        threading.Thread(target=worker, daemon=True).start()

    def _on_send_code(self, code: str) -> None:
        self.send_code_var.set(code)
        self.btn_copy_code.config(state=tk.NORMAL)

    def _on_send_progress(self, p: TransferProgress) -> None:
        self.send_progress["value"] = p.percent
        speed_mb = p.speed_bps / (1024 * 1024)
        self.send_metrics_var.set(
            f"{p.percent:.1f}%  |  {format_bytes(p.sent_bytes)} / {format_bytes(p.total_bytes)}  |  {speed_mb:.2f} MB/s"
        )

    def _on_send_done(self, filename: str, size_bytes: int, mode: str) -> None:
        self._send_busy = False
        self.btn_send_start.config(state=tk.NORMAL)
        self.btn_send_cancel.config(state=tk.DISABLED)
        self.send_progress["value"] = 100
        self.send_status_var.set(f"发送完成：{filename}（{format_bytes(size_bytes)}，SHA-256 已通过对方校验，通道：{mode}）")
        self._refresh_history_tree()

    def _on_send_error(self, msg: str, is_error: bool) -> None:
        self._send_busy = False
        self.btn_send_start.config(state=tk.NORMAL)
        self.btn_send_cancel.config(state=tk.DISABLED)
        self.send_status_var.set(f"已停止：{msg}")
        if is_error:
            messagebox.showerror("发送失败", msg)

    def _cancel_send(self) -> None:
        self._send_cancel.set()
        self.send_status_var.set("正在取消发送...")

    # -------------------- 接收页签 --------------------
    def _build_recv_tab(self) -> None:
        f = self.tab_recv

        code_frame = ttk.LabelFrame(f, text="1. 输入或粘贴发送方提供的取件码", padding=10)
        code_frame.pack(fill=tk.X, pady=(0, 10))

        self.recv_code_var = tk.StringVar()
        ttk.Entry(code_frame, textvariable=self.recv_code_var, font=("Consolas", 12)).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8)
        )
        ttk.Button(code_frame, text="粘贴", command=self._paste_code).pack(side=tk.LEFT)

        dir_frame = ttk.LabelFrame(f, text="2. 选择保存目录", padding=10)
        dir_frame.pack(fill=tk.X, pady=(0, 10))

        self.recv_dir_var = tk.StringVar(value=str(self.cfg.get("download_dir", "")))
        ttk.Entry(dir_frame, textvariable=self.recv_dir_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8)
        )
        ttk.Button(dir_frame, text="浏览...", command=self._choose_recv_dir).pack(side=tk.LEFT)

        action_frame = ttk.Frame(f)
        action_frame.pack(fill=tk.X, pady=(0, 10))
        self.btn_recv_start = ttk.Button(
            action_frame, text="开始接收", style="Accent.TButton", command=self._start_recv
        )
        self.btn_recv_start.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_recv_cancel = ttk.Button(
            action_frame, text="取消", state=tk.DISABLED, command=self._cancel_recv
        )
        self.btn_recv_cancel.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_open_folder = ttk.Button(
            action_frame, text="打开所在文件夹", state=tk.DISABLED, command=self._open_last_saved
        )
        self.btn_open_folder.pack(side=tk.RIGHT)

        prog_frame = ttk.LabelFrame(f, text="3. 接收进度与校验", padding=10)
        prog_frame.pack(fill=tk.BOTH, expand=True)

        self.recv_status_var = tk.StringVar(value="输入取件码后点击“开始接收”，完成后自动执行 SHA-256 校验。")
        ttk.Label(prog_frame, textvariable=self.recv_status_var, wraplength=580).pack(anchor=tk.W, pady=(0, 6))

        self.recv_progress = ttk.Progressbar(prog_frame, mode="determinate", maximum=100)
        self.recv_progress.pack(fill=tk.X, pady=(0, 6))

        self.recv_metrics_var = tk.StringVar(value="0%  |  0 B / 0 B  |  0.00 MB/s")
        ttk.Label(prog_frame, textvariable=self.recv_metrics_var, style="Sub.TLabel").pack(anchor=tk.W)

    def _paste_code(self) -> None:
        try:
            text = self.root.clipboard_get().strip()
            self.recv_code_var.set(text)
        except tk.TclError:
            pass

    def _choose_recv_dir(self) -> None:
        path = filedialog.askdirectory(title="选择文件保存位置")
        if path:
            self.recv_dir_var.set(path)
            self.cfg["download_dir"] = path
            save_config(self.cfg)

    def _open_last_saved(self) -> None:
        target = self._last_saved_path or self.recv_dir_var.get().strip()
        if target:
            _open_folder(target)

    def _start_recv(self) -> None:
        if self._recv_busy:
            return
        code = self.recv_code_var.get().strip()
        save_dir = self.recv_dir_var.get().strip()
        if not code:
            messagebox.showwarning("提示", "请输入取件码。")
            return
        if not save_dir:
            messagebox.showwarning("提示", "请选择保存目录。")
            return

        self.cfg["download_dir"] = save_dir
        save_config(self.cfg)

        mailbox_url, transit_relay = get_effective_relays(self.cfg)
        enable_direct = bool(self.cfg.get("enable_direct_tcp", True))

        self._recv_cancel.clear()
        self._recv_busy = True
        self.btn_recv_start.config(state=tk.DISABLED)
        self.btn_recv_cancel.config(state=tk.NORMAL)
        self.btn_open_folder.config(state=tk.DISABLED)
        self.recv_progress["value"] = 0
        self.recv_metrics_var.set("0%  |  0 B / 0 B  |  0.00 MB/s")

        def worker() -> None:
            try:
                res = asyncio.run(
                    receive_to_dir(
                        code,
                        save_dir,
                        mailbox_url=mailbox_url,
                        transit_relay=transit_relay,
                        enable_direct_tcp=enable_direct,
                        on_status=lambda s: self.root.after(0, self.recv_status_var.set, s),
                        on_progress=lambda p: self.root.after(0, self._on_recv_progress, p),
                        cancel_check=self._recv_cancel.is_set,
                    )
                )
                append_history(
                    self.cfg,
                    direction="接收",
                    filename=res.filename,
                    size_bytes=res.size_bytes,
                    status="成功",
                    mode=res.mode,
                    detail=f"SHA-256: {res.sha256[:12]}…",
                )
                self.root.after(0, self._on_recv_done, res.filename, res.size_bytes, res.mode, res.saved_path or save_dir)
            except InterruptedError:
                self.root.after(0, self._on_recv_error, "已取消接收。", False)
            except Exception as exc:
                self.root.after(0, self._on_recv_error, str(exc), True)

        threading.Thread(target=worker, daemon=True).start()

    def _on_recv_progress(self, p: TransferProgress) -> None:
        self.recv_progress["value"] = p.percent
        speed_mb = p.speed_bps / (1024 * 1024)
        self.recv_metrics_var.set(
            f"{p.percent:.1f}%  |  {format_bytes(p.sent_bytes)} / {format_bytes(p.total_bytes)}  |  {speed_mb:.2f} MB/s"
        )

    def _on_recv_done(self, filename: str, size_bytes: int, mode: str, saved_path: str) -> None:
        self._recv_busy = False
        self._last_saved_path = saved_path
        self.btn_recv_start.config(state=tk.NORMAL)
        self.btn_recv_cancel.config(state=tk.DISABLED)
        self.btn_open_folder.config(state=tk.NORMAL)
        self.recv_progress["value"] = 100
        self.recv_status_var.set(
            f"接收成功（SHA-256 校验通过）：{filename}（{format_bytes(size_bytes)}，通道：{mode}）\n已保存至：{saved_path}"
        )
        self._refresh_history_tree()

    def _on_recv_error(self, msg: str, is_error: bool) -> None:
        self._recv_busy = False
        self.btn_recv_start.config(state=tk.NORMAL)
        self.btn_recv_cancel.config(state=tk.DISABLED)
        self.recv_status_var.set(f"已停止：{msg}")
        if is_error:
            messagebox.showerror("接收失败", msg)

    def _cancel_recv(self) -> None:
        self._recv_cancel.set()
        self.recv_status_var.set("正在取消接收...")

    # -------------------- 传输记录 / 高级设置页签 --------------------
    def _build_history_settings_tab(self) -> None:
        f = self.tab_hist

        hist_frame = ttk.LabelFrame(f, text="传输记录", padding=6)
        hist_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        cols = ("time", "direction", "filename", "size", "status", "mode")
        self.hist_tree = ttk.Treeview(hist_frame, columns=cols, show="headings", height=7)
        self.hist_tree.heading("time", text="时间")
        self.hist_tree.heading("direction", text="方向")
        self.hist_tree.heading("filename", text="文件名")
        self.hist_tree.heading("size", text="大小")
        self.hist_tree.heading("status", text="状态")
        self.hist_tree.heading("mode", text="通道")

        self.hist_tree.column("time", width=130, anchor=tk.CENTER)
        self.hist_tree.column("direction", width=48, anchor=tk.CENTER)
        self.hist_tree.column("filename", width=170)
        self.hist_tree.column("size", width=76, anchor=tk.E)
        self.hist_tree.column("status", width=52, anchor=tk.CENTER)
        self.hist_tree.column("mode", width=110)

        sb = ttk.Scrollbar(hist_frame, orient=tk.VERTICAL, command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=sb.set)
        self.hist_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        btn_row = ttk.Frame(f)
        btn_row.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(btn_row, text="清空记录", command=self._clear_history).pack(side=tk.LEFT)
        ttk.Label(btn_row, text=f"配置文件：{get_config_path()}", style="Sub.TLabel").pack(side=tk.RIGHT)

        set_frame = ttk.LabelFrame(f, text="高级设置（可选私有中继）", padding=8)
        set_frame.pack(fill=tk.X)

        self.use_custom_var = tk.BooleanVar(value=bool(self.cfg.get("use_custom_relay", False)))
        self.direct_tcp_var = tk.BooleanVar(value=bool(self.cfg.get("enable_direct_tcp", True)))
        self.mailbox_var = tk.StringVar(value=str(self.cfg.get("mailbox_url", DEFAULT_MAILBOX_URL)))
        self.transit_var = tk.StringVar(value=str(self.cfg.get("transit_relay", DEFAULT_TRANSIT_RELAY)))

        top_opts = ttk.Frame(set_frame)
        top_opts.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(top_opts, text="启用自定义私有中继", variable=self.use_custom_var).pack(side=tk.LEFT, padx=(0, 18))
        ttk.Checkbutton(top_opts, text="优先尝试直连 TCP（局域网/公网可达时更快）", variable=self.direct_tcp_var).pack(side=tk.LEFT)

        grid = ttk.Frame(set_frame)
        grid.pack(fill=tk.X)
        ttk.Label(grid, text="Mailbox (WS):", width=14).grid(row=0, column=0, sticky=tk.W, pady=2)
        ttk.Entry(grid, textvariable=self.mailbox_var).grid(row=0, column=1, sticky=tk.EW, pady=2, padx=(0, 8))
        ttk.Label(grid, text="Transit Relay:", width=14).grid(row=1, column=0, sticky=tk.W, pady=2)
        ttk.Entry(grid, textvariable=self.transit_var).grid(row=1, column=1, sticky=tk.EW, pady=2, padx=(0, 8))
        grid.columnconfigure(1, weight=1)

        save_row = ttk.Frame(set_frame)
        save_row.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(save_row, text="保存设置", command=self._save_settings).pack(side=tk.RIGHT)
        ttk.Button(save_row, text="恢复默认公共中继", command=self._reset_relays).pack(side=tk.RIGHT, padx=(0, 6))

    def _refresh_history_tree(self) -> None:
        for item in self.hist_tree.get_children():
            self.hist_tree.delete(item)
        for row in self.cfg.get("history", []):
            self.hist_tree.insert(
                "",
                tk.END,
                values=(
                    row.get("time", ""),
                    row.get("direction", ""),
                    row.get("filename", ""),
                    format_bytes(row.get("size_bytes", 0)),
                    row.get("status", ""),
                    row.get("mode", ""),
                ),
            )

    def _clear_history(self) -> None:
        if messagebox.askyesno("确认", "确定要清空全部传输记录吗？"):
            self.cfg["history"] = []
            save_config(self.cfg)
            self._refresh_history_tree()

    def _save_settings(self) -> None:
        mb = self.mailbox_var.get().strip()
        tr = self.transit_var.get().strip()
        if self.use_custom_var.get():
            if not is_valid_websocket_url(mb):
                messagebox.showwarning("配置有误", "Mailbox 地址必须以 ws:// 或 wss:// 开头。")
                return
            try:
                parse_transit_relay(tr)
            except ValueError as exc:
                messagebox.showwarning("配置有误", str(exc))
                return
        self.cfg["use_custom_relay"] = bool(self.use_custom_var.get())
        self.cfg["enable_direct_tcp"] = bool(self.direct_tcp_var.get())
        self.cfg["mailbox_url"] = mb
        self.cfg["transit_relay"] = tr
        save_config(self.cfg)
        messagebox.showinfo("已保存", "设置已保存至本地配置文件。")

    def _reset_relays(self) -> None:
        self.use_custom_var.set(False)
        self.mailbox_var.set(DEFAULT_MAILBOX_URL)
        self.transit_var.set(DEFAULT_TRANSIT_RELAY)
        self.cfg["use_custom_relay"] = False
        self.cfg["mailbox_url"] = DEFAULT_MAILBOX_URL
        self.cfg["transit_relay"] = DEFAULT_TRANSIT_RELAY
        save_config(self.cfg)
        messagebox.showinfo("已恢复", "已恢复默认公共 Mailbox 与 Transit Relay。")


def _log_startup_exception(exc_type, exc_value, exc_tb) -> None:
    msg = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
    try:
        log_dir = get_config_dir()
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "startup.log"
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"\n--- {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ---\n{msg}\n")
    except OSError:
        pass
    try:
        messagebox.showerror(
            f"{APP_NAME} 启动异常",
            f"程序运行遇到未捕获错误：{exc_value}\n\n详细日志已保存至 %APPDATA%\\WanDrop\\startup.log",
        )
    except Exception:
        pass
        
def main() -> None:
    sys.excepthook = _log_startup_exception
    try:
        root = tk.Tk()
        WanDropApp(root)
        root.mainloop()
    except Exception:
        _log_startup_exception(*sys.exc_info())
        raise
