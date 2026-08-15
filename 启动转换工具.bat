@echo off
rem ==================================================
rem  AudioToMP3 launcher (ASCII shell - safe encoding)
rem  Real logic lives in launcher.ps1 (UTF-8 BOM)
rem ==================================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0launcher.ps1"
if errorlevel 1 pause
