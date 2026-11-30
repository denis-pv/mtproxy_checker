@echo off
setlocal EnableExtensions
chcp 65001 >nul
pushd "%~dp0" 2>nul || (echo Cannot enter folder & pause & exit /b 1)

set "PY="
for /f "usebackq delims=" %%P in (`py -3 -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
if not defined PY for /f "usebackq delims=" %%P in (`python -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
if not defined PY (
    echo Python not found. Install it from https://python.org
    pause
    exit /b 1
)

"%PY%" -m mtp_checker %*
set "RC=%ERRORLEVEL%"
popd
if "%~1"=="" pause
exit /b %RC%
