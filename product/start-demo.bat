@echo off
rem PaySec Review laptop demo. Usage: start-demo.bat [--reset]
cd /d "%~dp0"
set "PAYSEC_DATA=%USERPROFILE%\.paysec-demo"
if "%1"=="--reset" (rmdir /s /q "%PAYSEC_DATA%" 2>nul & echo Demo data cleared.)
if not exist "%PAYSEC_DATA%" mkdir "%PAYSEC_DATA%"
if not exist .venv (
  echo First run: installing PaySec Review, about a minute...
  py -3 -m venv .venv || python -m venv .venv
  .venv\Scripts\python -m pip install -q --upgrade pip
  .venv\Scripts\python -m pip install -q --only-binary cryptography .\backend
  echo Adding the Semgrep data-flow engine, optional...
  .venv\Scripts\python -m pip install -q "semgrep>=1.190" || echo Semgrep could not be installed here; built-in rules will be used.
)
if exist demo-licence.json if not exist "%PAYSEC_DATA%\licence.json" copy demo-licence.json "%PAYSEC_DATA%\licence.json" >nul
set PAYSEC_DEMO=1
set PAYSEC_TRIVY_DB_UPDATE=0
start "" http://127.0.0.1:8080
.venv\Scripts\paysec serve --demo --host 127.0.0.1 --port 8080
