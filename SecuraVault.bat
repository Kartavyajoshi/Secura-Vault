@echo off
title SecuraVault 2.0 - Launching
cd /d "%~dp0"
python secura.py %*
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [!] Error launching SecuraVault. Running in web fallback mode...
    python secura.py --web
)
pause
