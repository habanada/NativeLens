@echo off
setlocal
set "TARGET=%~1"
if /I "%TARGET%"=="win32" set "COMPILER=dcc32"
if /I "%TARGET%"=="win64" set "COMPILER=dcc64"
if not defined COMPILER (
  echo Usage: build_restore_stage2_windows.cmd win32^|win64 [OWN_TEST_PE] [RULES_JSON] [NEW_OUTPUT_FOLDER]
  exit /b 2
)
set "ROOT=%~dp0..\.."
set "SRC=%ROOT%\src"
set "OUT=%ROOT%\out\shim_stage2\%TARGET%"
set "UNITS=%ROOT%\out\shim_stage2\units\%TARGET%"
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
pushd "%ROOT%\tests\NativeLens.Restore"
%COMPILER% -B -Q -U"%SEARCH%" -E"%OUT%" -N"%UNITS%" ShimStage2WindowsChecks.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
if "%~2"=="" (
  echo Compiled: runtime, Restore CoreTool, Stage 2 Windows tests. Runtime execution NOT performed.
  exit /b 0
)
if "%~3"=="" exit /b 2
if "%~4"=="" exit /b 2
"%OUT%\ShimStage2WindowsChecks.exe" "%~2" "%ROOT%\out\shim\%TARGET%\NativeLensShim.dll" "%~3" "%~4"
exit /b %errorlevel%
