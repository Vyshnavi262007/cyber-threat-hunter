@echo off
cd /d "%~dp0"
if "%~1"=="" (echo Usage: run_dataset.bat path\to\file.csv [--max-rows N] [--no-agents] & echo Example: run_dataset.bat data\sample_flows_with_ips.csv & exit /b 1)
if not exist ".venv\Scripts\activate.bat" (echo [ERROR] Run setup_windows.bat first. & exit /b 1)
call .venv\Scripts\activate.bat
cd backend
python manage.py process_dataset "%~f1" %2 %3 %4
