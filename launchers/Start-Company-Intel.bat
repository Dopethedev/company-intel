@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "BIN=%SCRIPT_DIR%intel.exe"
if not exist "%BIN%" set "BIN=%SCRIPT_DIR%..\target\release\intel.exe"
if not exist "%BIN%" set "BIN=intel.exe"
"%BIN%" ui --open %*
if errorlevel 1 (
  echo.
  echo Company Intel exited with an error. Make sure intel.exe is in this folder or on PATH.
  pause
)
