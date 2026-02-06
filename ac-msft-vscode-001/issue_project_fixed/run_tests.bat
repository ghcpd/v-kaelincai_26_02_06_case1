@echo off
REM Run all tests for the Network Monitoring Tool - Fixed Version

echo ============================================================
echo Network Monitoring Tool - Running Tests
echo ============================================================
echo.

echo Running all tests...
pytest tests/ -v
echo.

echo ============================================================
echo Test Summary
echo ============================================================
echo.
echo All tests should pass, including security tests that verify
echo command injection is prevented.
echo.
pause
