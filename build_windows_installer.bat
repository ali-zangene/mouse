@echo off
setlocal
cd /d "%~dp0"
echo ==================================================
echo  SyncLink KVM — Rust Windows Installer (.msi/.exe)
echo ==================================================

where cargo >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Rust is not installed. Install from https://rustup.rs/
  pause
  exit /b 1
)

cargo tauri --version >nul 2>&1
if errorlevel 1 (
  echo Installing Tauri v2 CLI...
  cargo install tauri-cli --version "^2.0.0"
)

echo Generating Windows icons and building installer (.msi and .exe)...
cargo tauri icon src-tauri\icons\icon.png
cargo tauri build
echo.
echo Installer files created inside:
echo   src-tauri\target\release\bundle\msi\
echo   src-tauri\target\release\bundle\nsis\
pause
