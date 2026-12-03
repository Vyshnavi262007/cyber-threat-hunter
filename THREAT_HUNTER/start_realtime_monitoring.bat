@echo off
cd /d "%~dp0"
echo === Real-time monitoring helper ===
echo Live capture must only be used on networks you are AUTHORISED to monitor.
echo Only packet headers and payload lengths are used; payloads are never stored.
if not exist ".venv\Scripts\activate.bat" (echo [ERROR] Run setup_windows.bat first. & exit /b 1)
call .venv\Scripts\activate.bat
cd backend
python manage.py list_interfaces
cd ..
net session >nul 2>&1
if errorlevel 1 (
  echo.
  echo [NOTE] This window is NOT elevated. Live capture on Windows needs:
  echo   1. Npcap installed: https://npcap.com  ^(tick "WinPcap API-compatible Mode"^)
  echo   2. pip install scapy   ^(requirements-optional.txt^)
  echo   3. The BACKEND started from an Administrator Command Prompt ^(only the backend; not the frontend^).
  echo Test mode and PCAP replay in the dashboard work WITHOUT administrator rights.
  echo Starting the backend without elevation now...
) else (echo Running elevated: live capture can be started from the dashboard ^(admin login^).)
call "%~dp0start_backend.bat"
