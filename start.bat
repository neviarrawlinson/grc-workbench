@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
if not exist .venv\Scripts\python.exe (
  %PY% -c "import sys; sys.exit(sys.version_info < (3, 12))" || goto nopython
  echo Setting up. This happens once.
  %PY% -m venv .venv || goto nopython
)
.venv\Scripts\python -m pip install -q --disable-pip-version-check -r requirements.txt || goto failed
.venv\Scripts\python -m workbench %*
goto end
:nopython
echo Python 3.12 or later is needed. Get it from https://www.python.org/downloads/ and run this again.
goto end
:failed
echo The setup could not finish. Check your internet connection and run this again.
:end
pause
