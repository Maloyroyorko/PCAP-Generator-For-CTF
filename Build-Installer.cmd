@echo off
setlocal
cd /d "%~dp0"
echo WSI PCAP CTF Generator - Windows installer builder
echo Maloy Roy Orko ^| Web Security Insights
echo.
echo Required: Python 3.12 x64 and Inno Setup 6.
echo.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1"
set "BUILD_EXIT=%ERRORLEVEL%"
if not "%BUILD_EXIT%"=="0" (
  echo.
  echo Build failed. Read the error above.
) else (
  echo.
  echo Build complete. Open the release folder for the Setup EXE.
)
pause
exit /b %BUILD_EXIT%
