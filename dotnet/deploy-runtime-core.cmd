REM SPDX-License-Identifier: MIT
@echo off
setlocal
if "%~1"=="" exit /b 2
powershell.exe -NoProfile -File "%~dp0deploy-runtime-core.ps1" -InstallRoot "%~f1"
exit /b %errorlevel%
