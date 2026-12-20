@echo off
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
    echo 未找到 Python 启动器 py，请先安装 Python 3。
    pause
    exit /b 1
)
py -3 "%~dp0safe_eject.py"
if errorlevel 1 pause
