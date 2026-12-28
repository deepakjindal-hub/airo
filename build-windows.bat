@echo off
setlocal enabledelayedexpansion
title Build Airo Windows Software (.exe)

echo ==================================================
echo   Airo Windows Desktop Builder (Tauri v2)
echo ==================================================
echo.

where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js 20+ is not installed.
  echo Download from: https://nodejs.org/
  pause
  exit /b 1
)

where cargo >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Rust (cargo) is not installed.
  echo Download from: https://rustup.rs/
  echo Also make sure "Desktop development with C++" Build Tools are installed.
  pause
  exit /b 1
)

echo [1/4] Installing npm dependencies...
call npm install
if errorlevel 1 goto :fail

echo [2/4] Installing Tauri v2 CLI...
call npm install --no-save @tauri-apps/cli@2
if errorlevel 1 goto :fail

echo [3/4] Generating Windows app icon from public\icon.svg...
call npx tauri icon public/icon.svg
if errorlevel 1 goto :fail

echo [4/4] Building Windows installer (.exe and .msi)...
call npx tauri build --bundles nsis,msi
if errorlevel 1 goto :fail

echo.
echo ==================================================
echo   Build complete!
echo   Setup EXE   : src-tauri\target\release\bundle\nsis\
echo   Portable EXE: src-tauri\target\release\airo-security.exe
echo   MSI         : src-tauri\target\release\bundle\msi\
echo ==================================================
if exist "src-tauri\target\release\bundle\nsis" (
  explorer "src-tauri\target\release\bundle\nsis"
)
pause
exit /b 0

:fail
echo.
echo [ERROR] Build failed. Check the messages above for details.
pause
exit /b 1
