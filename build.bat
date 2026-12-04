@echo off
title SecuraVault 2.0 - Rust Build System
cd /d "%~dp0"
echo =================================================================
echo   SecuraVault 2.0 (Rust Edition) - Compiling Binary
echo =================================================================
set "CARGO_TARGET_DIR=%USERPROFILE%\.cargo\target"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

echo [*] Invoking Cargo build...
cargo build
if %ERRORLEVEL% EQU 0 (
    echo.
    echo [+] Compilation successful!
    if exist "%USERPROFILE%\.cargo\target\release\securavault.exe" (
        copy /Y "%USERPROFILE%\.cargo\target\release\securavault.exe" ".\SecuraVault_Rust.exe"
    ) else (
        copy /Y "%USERPROFILE%\.cargo\target\debug\securavault.exe" ".\SecuraVault_Rust.exe"
    )
    echo [+] Executable ready: .\SecuraVault_Rust.exe
) else (
    echo.
    echo [-] Cargo build encountered an error.
)
pause
