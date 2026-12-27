@echo off
setlocal
set "TARGET=%~1"
if /I "%TARGET%"=="win32" set "COMPILER=dcc32"
if /I "%TARGET%"=="win64" set "COMPILER=dcc64"
if not defined COMPILER (
  echo Usage: build_shim_win.cmd win32^|win64
  exit /b 2
)
set "ROOT=%~dp0..\.."
set "SRC=%ROOT%\src"
set "PROJECTDIR=%ROOT%\apps\NativeLens.Shim"
set "OUT=%ROOT%\out\shim\%TARGET%"
set "UNITS=%ROOT%\out\shim\units\%TARGET%"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%UNITS%" mkdir "%UNITS%"
pushd "%PROJECTDIR%"
%COMPILER% -B -Q -U"%SRC%" -E"%OUT%" -N"%UNITS%" NativeLens.Shim.dpr
set "RESULT=%ERRORLEVEL%"
popd
if not "%RESULT%"=="0" exit /b %RESULT%
if not exist "%OUT%\NativeLensShim.dll" exit /b 3
echo Built: %OUT%\NativeLensShim.dll
exit /b 0
