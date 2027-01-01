@echo off
rem PaySec Review laptop demo. Usage: start-demo.bat [--reset]
rem Another port: set PAYSEC_PORT=9000 first. Don't open the browser: set PAYSEC_NO_BROWSER=1
setlocal
cd /d "%~dp0"
rem Read and write every file as UTF-8, as on Mac and Linux
set PYTHONUTF8=1
if not defined PAYSEC_DATA set "PAYSEC_DATA=%USERPROFILE%\.paysec-demo"
if not defined PAYSEC_PORT set PAYSEC_PORT=8090
if "%~1"=="--reset" (
  rmdir /s /q "%PAYSEC_DATA%" 2>nul
  echo Demo data cleared.
)
if not exist "%PAYSEC_DATA%" mkdir "%PAYSEC_DATA%"
set "PY=.venv\Scripts\python.exe"

if exist "%PY%" goto update
echo First run: installing PaySec Review, about two minutes...
py -3 -m venv .venv 2>nul || python -m venv .venv
if not exist "%PY%" (
  echo Python 3.10 or newer is needed. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH". Then run this again.
  pause
  exit /b 1
)
"%PY%" -m pip install -q --upgrade pip
echo Adding the Semgrep data-flow engine, optional...
"%PY%" -m pip install -q "semgrep>=1.190" || echo Semgrep could not be installed here. PaySec's built-in rules will be used.

:update
rem Install this version, the first time and after every git pull
"%PY%" -c "import pathlib,sys; m=pathlib.Path('.venv/.installed'); t=m.stat().st_mtime if m.exists() else 0; sys.exit(0 if any(p.stat().st_mtime>t for p in [*pathlib.Path('backend/paysec').rglob('*'), pathlib.Path('backend/pyproject.toml')] if p.is_file() and '__pycache__' not in p.parts) else 1)"
if errorlevel 1 goto run
echo Installing this version of PaySec Review...
if exist backend\build rmdir /s /q backend\build
"%PY%" -m pip install -q --only-binary cryptography .\backend || goto failed
"%PY%" -m pip install -q --force-reinstall --no-deps .\backend || goto failed
type nul > .venv\.installed

:run
if exist demo-licence.json if not exist "%PAYSEC_DATA%\licence.json" copy demo-licence.json "%PAYSEC_DATA%\licence.json" >nul
set PAYSEC_DEMO=1
set PAYSEC_TRIVY_DB_UPDATE=0
set "PATH=%~dp0.venv\Scripts;%PATH%"
rem Optional: single sign-on settings, kept in your user folder so they never reach Git. See docs\SINGLE-SIGN-ON.md
set HOST_NAME=127.0.0.1
if exist "%USERPROFILE%\.paysec-signin.env" (
  set HOST_NAME=localhost
  for /f "usebackq eol=# tokens=1,* delims==" %%a in ("%USERPROFILE%\.paysec-signin.env") do set "%%a=%%b"
)
rem Open the browser once the server has had time to start
if not defined PAYSEC_NO_BROWSER start "" /min cmd /c "timeout /t 4 /nobreak >nul & start http://%HOST_NAME%:%PAYSEC_PORT%"
".venv\Scripts\paysec.exe" serve --demo --host 127.0.0.1 --port %PAYSEC_PORT%
exit /b %errorlevel%

:failed
echo PaySec could not be installed. Copy the message above and send it to us.
pause
exit /b 1
