@echo off
cd /d "%~dp0frontend"
if not exist "node_modules\.bin\vite.cmd" (echo Installing frontend dependencies... & call npm ci --no-audit --no-fund || exit /b 1)
call npm run dev
