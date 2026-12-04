@echo off
title SecuraVault 2.0 (Rust Edition)
cd /d "%~dp0"
set "CARGO_TARGET_DIR=%USERPROFILE%\.cargo\target"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

if exist ".\SecuraVault_Rust.exe" (
    echo [+] Starting SecuraVault Rust Native Fortress...
    .\SecuraVault_Rust.exe %*
) else (
    echo [*] Compiling and launching SecuraVault via Cargo...
    cargo run -- %*
)

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [-] Rust binary encountered an execution error. Launching Python runner...
    python secura.py
)
pause
