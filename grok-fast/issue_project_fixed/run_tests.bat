@echo off
echo ===============================================
echo Running tests for SECURE Network Monitoring Tool
echo ===============================================
echo.

cd /d %~dp0

if not exist venv (
    echo Creating virtual environment...
    python -m venv venv
)

echo Activating virtual environment...
call venv\Scripts\activate.bat

echo Installing dependencies...
pip install -r requirements.txt

echo.
echo Running tests...
pytest tests/ -v

echo.
echo Test execution complete.
pause