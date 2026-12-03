@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (echo [ERROR] Run setup_windows.bat first. & exit /b 1)
call .venv\Scripts\activate.bat
python backup_database.py || (echo [ERROR] Database backup failed; refusing to migrate. & exit /b 1)
cd backend
python manage.py migrate || (echo [ERROR] migrate failed. & exit /b 1)
python manage.py check || exit /b 1
python manage.py cleanup_interrupted
echo Backend on http://127.0.0.1:8000  (threaded server; the live stream needs it)
python manage.py runserver 127.0.0.1:8000
