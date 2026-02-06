# Network Monitoring Tool - Command Injection Vulnerability Demo

## Project Description

This is a minimal network monitoring tool that provides a ping functionality via a REST API. 

**⚠️ WARNING: This project intentionally contains a security vulnerability for demonstration purposes. DO NOT use in production!**

## Security Patch Scenario

This project demonstrates a **Command Injection** vulnerability that requires a security patch. The vulnerability allows attackers to execute arbitrary system commands through the ping endpoint.

## Project Structure

```
issue_project/
├── src/
│   ├── __init__.py
│   ├── app.py              # Flask application with vulnerable endpoint
│   └── network_utils.py    # Network utility functions (vulnerable)
├── tests/
│   ├── __init__.py
│   ├── test_ping_security.py   # Security tests demonstrating the vulnerability
│   └── test_ping_normal.py     # Normal functional tests
├── requirements.txt
├── run_tests.bat           # Script to run tests
├── KNOWN_ISSUE.md          # Documentation of the vulnerability
└── README.md
```

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Run Tests

```bash
run_tests.bat
```

Or manually:

```bash
pytest tests/ -v
```

## Expected Behavior

When you run the tests:
- **Normal functionality tests** should **PASS** (basic ping works)
- **Security tests** should **FAIL** (demonstrating the vulnerability exists)

The failing tests prove that the command injection vulnerability is present and exploitable.

## Vulnerability Summary

- **Type**: Command Injection (CWE-77)
- **Location**: `src/network_utils.py` - `ping_host()` function
- **Impact**: Allows arbitrary command execution
- **Severity**: Critical

See [KNOWN_ISSUE.md](KNOWN_ISSUE.md) for detailed information.

## Usage Example

Start the server:
```bash
python src/app.py
```

Test the endpoint:
```bash
curl "http://localhost:5000/api/ping?host=8.8.8.8"
```

## Notes

- This project is for educational/demonstration purposes only
- It demonstrates why security patches are critical
- Tests are designed to fail, proving the vulnerability exists
