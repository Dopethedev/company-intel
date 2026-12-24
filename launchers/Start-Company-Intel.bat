@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "BIN=%SCRIPT_DIR%intel.exe"
if not exist "%BIN%" set "BIN=%SCRIPT_DIR%..\target\release\intel.exe"
if not exist "%BIN%" set "BIN=intel.exe"
"%BIN%" ui --open %*
