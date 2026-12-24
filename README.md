# WanDrop

轻量、开箱即用、端到端加密的 **非同一局域网双端 Windows `.exe` 文件互传工具**。

- **零自建服务器**：默认内置 **Magic Wormhole** 官方公共 Mailbox（信令）与 Transit Relay（中继）节点，两端在不同网络 / 家庭宽带 / 手机热点下均可直接使用。
- **真正端到端加密**：基于 **SPAKE2** 密码认证密钥协商（PAKE）+ **HKDF-SHA256** 密钥派生 + **NaCl SecretBox (XSalsa20-Poly1305)** 流式分块加密，中继服务器无法解密任何文件内容与文件名。
- **开箱即用**：双击单个 `WanDrop.exe` 即可运行，无安装器、无命令行门槛、内置中文 GUI。
- **安全与完整性**：支持 **SHA-256 端到端校验**、**防路径穿越文件名净化**、**原子落盘**（先写 `.wandrop.part` 临时文件，校验通过后才替换）以及 **256 KB 分块流式读写**（大文件不爆内存）。
- **可扩展私有中继**：可在「传输记录 / 设置」中随时切换至自建 VPS 上的 Mailbox / Transit Relay。

---

## 快速使用

1. 前往本仓库 **Releases** 或 **Actions → Build Windows EXE** 下载最新单文件 **`WanDrop.exe`**。
2. **发送端**：
   - 切换至 **「发送文件」** 页签，选择文件或文件夹（文件夹会自动临时打包为 `.zip`）；
   - 点击 **「生成取件码并等待发送」**，复制生成的短取件码（如 `7-river-apple`）发送给对方。
3. **接收端**：
   - 切换至 **「接收文件」** 页签，粘贴取件码，确认保存目录（默认 `Downloads\WanDrop`）；
   - 点击 **「开始接收」**，实时查看进度、速度与通道类型，完成后自动校验 SHA-256 并提供 **「打开所在文件夹」**。

> **提示**：由于 PyInstaller `--onefile` 未做商业 EV 代码签名，Windows Defender SmartScreen 首次运行可能提示“未知发布者”，点击「更多信息 → 仍要运行」即可。也可自行在本地执行 `build_exe.bat` 或查看 GitHub Actions 构建日志以核验源码与产物。

---

## 设计方案 / 架构说明

### 1. 为什么选择纯 Python Magic Wormhole 协议实现（零 Twisted）

原始 `magic-wormhole` Python 包强依赖 Twisted + Autobahn：
- 在 Windows 下用 PyInstaller `--onefile` 打包容易遇到相对导入与隐式插件缺失问题；
- Twisted reactor 同一进程只能启动一次，不适合 GUI 连续发起多次传输。

因此，**WanDrop** 采用**纯 Python 精简协议实现**，仅依赖 3 个轻量库：
- `spake2`：Brian Warner 官方 SPAKE2 PAKE 实现；
- `pynacl`：libsodium 的 `SecretBox`（XSalsa20-Poly1305）认证加密；
- `websockets`：纯异步 WebSocket 信令客户端。

所有 Mailbox 交互、SPAKE2 握手、Transit 竞速和分块加密流均基于 Python 标准库 `asyncio` 实现，**支持同一 GUI 进程内无限次发送/接收**，且打包体积小、CI 构建稳定。

### 2. 跨网打通与 NAT 穿透 / 中继策略

```text
发送端 (NAT A)                         接收端 (NAT B)
   │                                      │
   ├── 1. 连接 Mailbox (WS) 获取通道号 ◄──┤
   ├── 2. 交换 SPAKE2 公开值，派生共享密钥 ◄┤
   ├── 3. 加密信道内交换直连 IP:Port + 中继地址 ◄┤
   │                                      │
   ├── 4a. 直连 TCP 竞速（同局域网/公网可达时毫秒级直连）
   └── 4b. Transit Relay 自动兜底（跨 NAT / 对称型 NAT 100% 连通）
```

- 默认公共节点（零配置开箱即用）：
  - Mailbox：`ws://relay.magic-wormhole.io:4000/v1`
  - Transit Relay：`tcp:transit.magic-wormhole.io:4001`
- 接收端在启用直连优先时，会先尝试连接发送端公布的地址，并留出约 450 ms 的优先窗口后同步发起中继连接；第一个完成双向 Transit 握手的连接胜出并用于正式传输。

### 3. 端到端加密与防路径穿越

- **PAKE 密钥协商**：取件码本身不发往服务器，双方通过 `SPAKE2_Symmetric` 协商出 32 字节会话主密钥，抵御离线字典攻击与窃听。
- **密钥隔离**：使用 RFC 5869 `HKDF-SHA256` 分别为不同阶段、Transit 主密钥、发送方向流密钥与接收方向流密钥派生独立密钥。
- **防重放 / 防篡改**：每帧数据采用 `4 字节长度 + 24 字节单调递增计数器 Nonce + SecretBox 密文`，接收端严格校验 Nonce 与本地计数器一致并通过 Poly1305 认证。
- **端到端 SHA-256 校验**：文件传输前后均进行流式 SHA-256 计算与比对；校验不匹配则自动删除 `.wandrop.part` 临时文件并报错。
- **防路径穿越**：`sanitize_filename()` 同时剥离 `/` 与 `\` 目录前缀、替换非法字符与控制字符、回避 Windows 保留设备名，`safe_destination_path()` 再通过 `Path.resolve().relative_to(base_dir)` 做双重越界校验，同名文件自动追加 `(1)` 等后缀避免覆盖。

### 4. 配置与持久化

PyInstaller `--onefile` 每次启动会解压到临时目录 `_MEIxxxx`，因此 WanDrop 将所有用户偏好与传输历史统一持久化在：

```text
%APPDATA%\WanDrop\config.json
```

### 5. 模块职责

| 模块 | 职责 |
| --- | --- |
| `main.py` | 程序启动入口 |
| `wandrop/__init__.py` | 版本号、App ID 与默认公共中继常量 |
| `wandrop/security.py` | HKDF-SHA256、短取件码生成/解析、SHA-256 流式校验、文件名净化与防路径穿越 |
| `wandrop/config.py` | `%APPDATA%\WanDrop\config.json` 读写与传输历史记录管理 |
| `wandrop/archive.py` | 文件夹临时 ZIP 打包（支持进度回调与取消） |
| `wandrop/protocol.py` | Mailbox WebSocket v1 客户端、SPAKE2 协商、直连/中继竞速与 `EncryptedStream` |
| `wandrop/transfer.py` | 高层 `send_path` / `receive_to_dir`：256 KB 分块流式传输、进度与速度计算 |
| `wandrop/gui.py` | 中文 `tkinter / ttk` 桌面界面（发送 / 接收 / 传输记录与高级设置） |
| `tests/test_wandrop.py` | 单元测试与本地回环端到端加密传输集成测试 |

### 6. CI/CD 自动构建

`.github/workflows/build-windows-exe.yml` 在 `windows-latest` Runner 上执行：
1. 触发时机：`push` 到 `main`、推送 `v*` / `release-*` 标签、`release: published` 或手动 `workflow_dispatch`；
2. 安装依赖并运行 `python -m unittest discover -s tests -v`（含真实本地回环 Mailbox + Relay 端到端加密传输测试）；
3. 使用 PyInstaller `--onefile --windowed` 打包生成单文件 `dist/WanDrop.exe`；
4. 通过 `actions/upload-artifact@v4` 上传构建产物（保留 90 天）；
5. 在标签 / Release 触发时通过 `softprops/action-gh-release@v2` 自动将 `WanDrop.exe` 挂载为 Release 附件。

---

## 本地运行与打包

```powershell
# 安装依赖并运行测试
pip install -r requirements.txt
python -m unittest discover -s tests -v

# 启动 GUI
python main.py

# 一键打包单文件 WanDrop.exe
.\build_exe.bat
```

## 开源许可

本项目采用 [MIT License](LICENSE) 开源。
