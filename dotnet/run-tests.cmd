REM SPDX-License-Identifier: MIT
@echo off
rem Builds everything under dotnet\ and runs the automatic checks of NativeLens.NetJson.
rem The test samples are libraries and are never started; the two runnable ones (SafeSim, SafeLoader) are harmless.
rem Usage: run-tests.cmd [--fuzz <damaged copies per file>] [--keep <folder>]
setlocal
set DOTNET_CLI_TELEMETRY_OPTOUT=1
cd /d "%~dp0"
for %%P in (NativeLens.NetJson NativeLens.NetJson.Fixture NativeLens.SafeSim NativeLens.SafeLoader) do (
  dotnet build "%%P" -nologo -v q || exit /b 1
)
for /d %%D in (Samples\S*) do (
  dotnet build "%%D" -nologo -v q || exit /b 1
)
dotnet run --project NativeLens.NetJson.Tests -nologo -v q -- %*
exit /b %errorlevel%
