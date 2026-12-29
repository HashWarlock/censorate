@echo off
setlocal
cd /d "%~dp0"
if exist "bin\censorate.exe" (
    "bin\censorate.exe" ui
) else if exist "build\x64-windows\censorate.exe" (
    "build\x64-windows\censorate.exe" ui
) else (
    echo Extract the native Windows bundle first. See README.md.
    pause
    exit /b 1
)
if errorlevel 1 pause
