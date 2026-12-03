@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (echo [ERROR] Run setup_windows.bat first. & exit /b 1)
start "Threat Hunter backend" cmd /k "%~dp0start_backend.bat"
timeout /t 4 >nul
start "Threat Hunter frontend" cmd /k "%~dp0start_frontend.bat"
echo Open http://localhost:5173  and sign in (passwords: backend\initial_credentials.txt).
