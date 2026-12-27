@echo off
setlocal
set "TARGET=%~1"
if /I "%TARGET%"=="win32" set "COMPILER=dcc32"
if /I "%TARGET%"=="win64" set "COMPILER=dcc64"
if not defined COMPILER (
  echo Usage: build_restore_stage4_windows.cmd win32^|win64 [run OWN_TEST.exe rules.json NEW_OUTPUT_FOLDER]
  exit /b 2
)
set "ROOT=%~dp0..\.."
set "SRC=%ROOT%\src"
set "OUT=%ROOT%\out\shim_stage4\%TARGET%"
set "UNITS=%ROOT%\out\shim_stage4\units\%TARGET%"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%UNITS%" mkdir "%UNITS%"
call "%~dp0build_restore_stage3_windows.cmd" %TARGET%
if errorlevel 1 exit /b %errorlevel%
set "SEARCH=%SRC%;%SRC%\pe;%SRC%\transform;%ROOT%\apps\NativeLens.GUI"
pushd "%ROOT%\tests\NativeLens.Restore"
%COMPILER% -B -Q -U"%SEARCH%" -E"%OUT%" -N"%UNITS%" ShimStage4WindowsChecks.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
where cl >nul 2>nul
if errorlevel 1 (
  echo NOT TESTED: cl.exe is unavailable for the combined network and stress test.
  if /I "%~2"=="run" exit /b 3
  exit /b 0
)
cl /nologo /W4 /MD /D_CRT_SECURE_NO_WARNINGS /Fe:"%OUT%\ShimStage4CombinedWindowsChecks.exe" "%ROOT%\tests\NativeLens.Shim\ShimStage4CombinedWindowsChecks.c" ws2_32.lib
if errorlevel 1 exit /b %errorlevel%
if /I "%~2"=="run" (
  if "%~3"=="" exit /b 2
  if "%~4"=="" exit /b 2
  if "%~5"=="" exit /b 2
  "%OUT%\ShimStage4WindowsChecks.exe" "%~3" "%ROOT%\out\shim\%TARGET%\NativeLensShim.dll" "%~4" "%~5"
  if errorlevel 1 exit /b %errorlevel%
  "%OUT%\ShimStage4CombinedWindowsChecks.exe" "%ROOT%\out\shim\%TARGET%\NativeLensShim.dll"
  if errorlevel 1 exit /b %errorlevel%
  echo PASS: Stage 4 owned Windows integration and combined stress tests completed.
  exit /b 0
)
echo COMPILED: Shim DLL, Restore app, CoreTool, Stage 3 and Stage 4 Windows tests. Runtime execution not performed.
echo GUI requires an additional native MSBuild of apps\NativeLens.GUI\NativeLens.GUI.dproj with configured external dependencies.
exit /b 0
