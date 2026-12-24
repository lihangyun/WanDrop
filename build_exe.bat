@echo off
chcp 65001 >nul
echo ========================================
echo   WanDrop Windows 单文件 EXE 打包脚本
echo ========================================
echo.

python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller

echo.
echo [1/2] 运行单元测试...
python -m unittest discover -s tests -v
if errorlevel 1 (
    echo [错误] 单元测试未通过，已中止打包。
    exit /b 1
)

echo.
echo [2/2] 使用 PyInstaller 打包 WanDrop.exe ...
pyinstaller --noconfirm --clean --onefile --windowed ^
    --name WanDrop ^
    --collect-all nacl ^
    --collect-all spake2 ^
    --collect-all websockets ^
    --hidden-import=nacl.bindings ^
    --hidden-import=websockets.legacy.client ^
    --hidden-import=websockets.asyncio.client ^
    main.py

if errorlevel 1 (
    echo [错误] 打包失败。
    exit /b 1
)

echo.
echo [完成] 已生成: dist\WanDrop.exe
