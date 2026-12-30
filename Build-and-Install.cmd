@echo off
setlocal
cd /d "%~dp0"
echo WSI PCAP CTF Generator - Build and install
echo Maloy Roy Orko ^| Web Security Insights
echo.
echo This builds the source and launches the resulting installer.
echo.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1" -Install
set "BUILD_EXIT=%ERRORLEVEL%"
if not "%BUILD_EXIT%"=="0" echo Build failed. Read the error above.
pause
exit /b %BUILD_EXIT%
