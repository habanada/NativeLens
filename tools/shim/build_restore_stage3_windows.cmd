@echo off
setlocal
set "TARGET=%~1"
if /I "%TARGET%"=="win32" set "COMPILER=dcc32"
if /I "%TARGET%"=="win64" set "COMPILER=dcc64"
if not defined COMPILER (
  echo Usage: build_restore_stage3_windows.cmd win32^|win64 [run]
  exit /b 2
)
set "ROOT=%~dp0..\.."
set "SRC=%ROOT%\src"
set "OUT=%ROOT%\out\shim_stage3\%TARGET%"
set "UNITS=%ROOT%\out\shim_stage3\units\%TARGET%"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%UNITS%" mkdir "%UNITS%"
call "%~dp0build_shim_win.cmd" %TARGET%
if errorlevel 1 exit /b %errorlevel%
set "SEARCH=%SRC%;%SRC%\pe;%SRC%\transform;%ROOT%\apps\NativeLens.GUI"
pushd "%ROOT%\apps\NativeLens.Restore.CoreTool"
%COMPILER% -B -Q -U"%SEARCH%" -E"%OUT%" -N"%UNITS%" NativeLens.Restore.CoreTool.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
pushd "%ROOT%\apps\NativeLens.Restore"
%COMPILER% -B -Q -U"%SEARCH%" -E"%OUT%" -N"%UNITS%" NativeLens.Restore.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
pushd "%ROOT%\tests\NativeLens.Shim"
%COMPILER% -B -Q -U"%SEARCH%" -E"%OUT%" -N"%UNITS%" ShimNetworkRuleWindowsChecks.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
where cl >nul 2>nul
if errorlevel 1 (
  echo DCC builds completed. MSVC cl.exe is missing; Windows network regression not compiled.
  if /I "%~2"=="run" exit /b 3
  exit /b 0
)
cl /nologo /W4 /MD /D_CRT_SECURE_NO_WARNINGS /Fe:"%OUT%\ShimNetworkWindowsChecks.exe" "%ROOT%\tests\NativeLens.Shim\ShimNetworkWindowsChecks.c" ws2_32.lib winhttp.lib wininet.lib
if errorlevel 1 exit /b %errorlevel%
if /I "%~2"=="run" (
  "%OUT%\ShimNetworkRuleWindowsChecks.exe"
  if errorlevel 1 exit /b %errorlevel%
  "%OUT%\ShimNetworkWindowsChecks.exe" "%ROOT%\out\shim\%TARGET%\NativeLensShim.dll"
  exit /b %errorlevel%
)
echo Compiled runtime, Restore CoreTool, Restore application, network Windows regression. Runtime not executed.
exit /b 0
