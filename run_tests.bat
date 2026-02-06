@echo off
echo ====================================
echo Running Network Monitor Tests
echo ====================================
echo.
echo Installing dependencies...
pip install -r requirements.txt -q
echo.
echo Running tests...
echo.
pytest tests/ -v --tb=short
echo.
echo ====================================
echo Test run completed
echo ====================================
pause
