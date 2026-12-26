@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
    python packet_lens.py
) else (
    py -3 packet_lens.py
)
if errorlevel 1 (
    echo Check the Python installation and read README.md for setup instructions.
    pause
)
