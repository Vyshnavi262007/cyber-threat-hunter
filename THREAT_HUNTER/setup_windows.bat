@echo off
setlocal
cd /d "%~dp0"
echo === Threat Hunter setup (Windows) ===
set "PYEXE="
REM Prefer Python 3.12 explicitly (3.13 may also be installed and is not supported by the pinned ML packages).
if exist "%LOCALAPPDATA%\Python\pythoncore-3.12-64\python.exe" set "PYEXE=%LOCALAPPDATA%\Python\pythoncore-3.12-64\python.exe"
if not defined PYEXE (where py >nul 2>nul && py -3.12 -c "import sys" >nul 2>nul && for /f "delims=" %%P in ('py -3.12 -c "import sys;print(sys.executable)"') do set "PYEXE=%%P")
if not defined PYEXE (where python >nul 2>nul && python -c "import sys;assert sys.version_info[:2] in ((3,11),(3,12))" >nul 2>nul && for /f "delims=" %%P in ('python -c "import sys;print(sys.executable)"') do set "PYEXE=%%P")
if not defined PYEXE (echo [ERROR] Python 3.12 or 3.11 64-bit was not found. Install it from https://www.python.org, or edit PYEXE in this script. & exit /b 1)
echo Using Python: %PYEXE%
"%PYEXE%" --version
"%PYEXE%" -c "import sys,struct; assert sys.version_info[:2] in ((3,11),(3,12)) and struct.calcsize('P')==8, 'Use 64-bit Python 3.11 or 3.12'" || (echo [ERROR] Use 64-bit Python 3.11 or 3.12. & exit /b 1)
where node >nul 2>nul || (echo [ERROR] Node.js 18+ not found in PATH. Install from https://nodejs.org & exit /b 1)
node --version
node -e "if(Number(process.versions.node.split('.')[0])<18)process.exit(1)" || (echo [ERROR] Node.js 18 or newer is required. & exit /b 1)
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -c "import sys;assert sys.version_info[:2] in ((3,11),(3,12))" >nul 2>nul || (echo [ERROR] The existing .venv was built with an unsupported Python. Rename or delete the .venv folder ^(your database is NOT in it^) and run this script again. & exit /b 1)
)
if not exist ".venv\Scripts\activate.bat" (
  echo Creating virtual environment .venv ...
  "%PYEXE%" -m venv .venv || (echo [ERROR] Could not create the virtual environment. & exit /b 1)
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip || exit /b 1
pip install -r requirements.txt || (echo [ERROR] pip install failed. & exit /b 1)
set /p OPT="Install optional packages (Scapy for live capture, Gemini SDK, AWS/Azure/GCP SDKs)? [y/N]: "
pip install "google-genai>=1.0" || echo [WARN] google-genai failed to install: the Gemini AI Assistant will show a configuration message until it is installed.
if /i "%OPT%"=="y" pip install -r requirements-optional.txt || echo [WARN] Some optional packages failed to install; the core app still works.
if not exist ".env" (
  copy /y ".env.example" ".env" >nul
  python -c "import secrets,re;p='.env';s=open(p).read();s=s.replace('DJANGO_SECRET_KEY=','DJANGO_SECRET_KEY='+secrets.token_urlsafe(50),1);open(p,'w').write(s)"
  echo Created .env with a generated secret key. Edit .env and set GEMINI_API_KEY (and optionally GEMINI_MODEL) to enable the Gemini AI Assistant.
)
python backup_database.py || (echo [ERROR] Database backup failed; refusing to migrate. & exit /b 1)
cd backend
python manage.py migrate || (echo [ERROR] Database migration failed. & exit /b 1)
python manage.py check || exit /b 1
python manage.py bootstrap --credentials-file initial_credentials.txt || exit /b 1
cd ..
if not exist "ml\artifacts\supervised_model.joblib" echo [NOTE] No supervised model found. Run train_model.bat (needs the CICIDS2017 CSVs in data\MachineLearningCVE). The Isolation Forest + rule-based detection still work.
cd frontend
call npm ci --no-audit --no-fund || (echo [ERROR] npm ci failed. Check internet access and package-lock.json. & exit /b 1)
cd ..
echo.
echo Setup complete. Login passwords are in backend\initial_credentials.txt (shown once; keep private).
echo Next: start_all.bat      (live packet capture needs extra steps: see start_realtime_monitoring.bat)
endlocal
