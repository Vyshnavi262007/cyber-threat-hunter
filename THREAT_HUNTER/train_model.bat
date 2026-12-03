@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\activate.bat" (echo [ERROR] Run setup_windows.bat first. & exit /b 1)
call .venv\Scripts\activate.bat
set PYTHONPATH=%CD%
if not exist "data\processed\features.joblib" (
  if not exist "data\MachineLearningCVE" (echo [ERROR] Put the CICIDS2017 MachineLearningCVE CSV files in data\MachineLearningCVE first. & exit /b 1)
  echo Building features from data\MachineLearningCVE ...
  python ml\build_features.py data\MachineLearningCVE || exit /b 1
)
echo Training and comparing models (this takes several minutes). Checkpoints are kept in data\processed\ckpt so an interrupted run resumes.
python ml\train_supervised.py %* || exit /b 1
python ml\make_reference.py || exit /b 1
echo Done. Results: ml\artifacts\evaluation_report.json and model_metrics.json
