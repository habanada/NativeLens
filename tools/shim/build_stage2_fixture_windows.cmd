@echo off
setlocal
set "TARGET=%~1"
if /I "%TARGET%"=="win32" (
  set "CPU=X86"
  set "ENTRY=_NativeLensFixtureEntry"
) else if /I "%TARGET%"=="win64" (
  set "CPU=X64"
  set "ENTRY=NativeLensFixtureEntry"
) else (
  echo Usage: build_stage2_fixture_windows.cmd win32^|win64
  exit /b 2
)
set "ROOT=%~dp0..\.."
set "OUT=%ROOT%\out\shim_stage2\fixture\%TARGET%"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /c /GS- /Zl /Fo"%OUT%\ShimStage2Fixture.obj" "%ROOT%\tests\NativeLens.Restore\ShimStage2Fixture.c"
if errorlevel 1 exit /b %errorlevel%
link /nologo /SUBSYSTEM:WINDOWS /ENTRY:%ENTRY% /NODEFAULTLIB /MACHINE:%CPU% /OUT:"%OUT%\ShimStage2Fixture.exe" "%OUT%\ShimStage2Fixture.obj" kernel32.lib
if errorlevel 1 exit /b %errorlevel%
echo Built: %OUT%\ShimStage2Fixture.exe
echo Static fixture only. Do not execute this sample as a substitute for the Windows API runtime tests.
exit /b 0
