@echo off
REM Network Monitoring Tool - Test Runner
REM This script runs all tests and displays results

echo ========================================
echo Network Monitoring Tool - Secure Version
echo ========================================
echo.
echo Running comprehensive test suite...
echo.

REM Run pytest with verbose output
python -m pytest tests/ -v --tb=short

echo.
echo ========================================
echo Test execution complete.
echo ========================================
pause
