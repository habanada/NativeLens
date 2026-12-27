REM SPDX-License-Identifier: MIT
@echo off
rem Called by the Delphi projects before every build: makes NativeLens.NetJson up to date and copies it next to the program.
rem Usage: build-for-ide.cmd <output folder of the Delphi program>
rem Never fails the Delphi build: without the .NET SDK the old copy (if any) stays and the GUI says what is missing.
setlocal
set DOTNET_CLI_TELEMETRY_OPTOUT=1
set "OUT=%~1"
if "%OUT%"=="" exit /b 0
where dotnet >nul 2>&1 || ( echo [NetJson] dotnet SDK not found - the .NET analysis keeps the old copy & exit /b 0 )
set "SRC=%~dp0NativeLens.NetJson"
dotnet build "%SRC%" -c Release -nologo -v q || ( echo [NetJson] build failed - the old copy stays & exit /b 0 )
if not exist "%OUT%\dotnet" mkdir "%OUT%\dotnet"
xcopy /Y /Q /I "%SRC%\bin\Release\net9.0\*" "%OUT%\dotnet\" >nul
echo [NetJson] copied to %OUT%\dotnet
exit /b 0
