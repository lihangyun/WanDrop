"""文件夹临时 ZIP 打包工具（流式写入、支持取消与进度回调）。"""

from __future__ import annotations

import os
import tempfile
import zipfile
from pathlib import Path
from typing import Callable, Optional


def zip_directory(
    folder_path: str | Path,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> tuple[Path, str]:
    """将文件夹打包为临时 zip 文件，返回 (temp_zip_path, display_zip_name)。"""
    root = Path(folder_path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"不是有效的文件夹: {folder_path}")

    files: list[Path] = []
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            files.append(Path(dirpath) / fname)

    total = max(1, len(files))
    fd, tmp_name = tempfile.mkstemp(prefix="wandrop_", suffix=".zip")
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for idx, fpath in enumerate(files, start=1):
                if cancel_check and cancel_check():
                    raise InterruptedError("已取消打包文件夹")
                arcname = fpath.relative_to(root.parent)
                zf.write(fpath, arcname=str(arcname))
                if progress_cb:
                    progress_cb(idx, total, fpath.name)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return tmp_path, f"{root.name}.zip"
