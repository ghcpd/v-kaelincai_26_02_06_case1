# Network Monitoring Tool - Secure Version

A fixed version of the network monitoring tool with **comprehensive security fixes** for command injection vulnerabilities.

## Overview

This is a corrected version of a vulnerable network monitoring tool that allows checking network connectivity via ping. The original version had a **critical command injection vulnerability (CWE-77)** that allowed attackers to execute arbitrary system commands. This version implements robust security measures to eliminate the vulnerability while maintaining full functionality.

### ⚠️ Original Issue
The original implementation was vulnerable to command injection attacks through the host parameter, allowing attackers to execute arbitrary commands like:
```
GET /api/ping?host=127.0.0.1&whoami
```

### ✅ Security Fix Applied
The fixed version implements multiple layers of security:
1. **Input Validation**: Strict validation using regex and ipaddress module
2. **Safe Command Execution**: Uses `subprocess.run()` with `shell=False`
3. **Defense in Depth**: Multiple validation checkpoints
4. **Comprehensive Testing**: Extensive security test suite

## Project Structure

```
issue_project_fixed/
├── src/
│   ├── __init__.py              # Package initialization
│   ├── app.py                   # Flask REST API (SECURE)
│   └── network_utils.py         # Network utilities (SECURE)
├── tests/
│   ├── __init__.py              # Test package initialization
│   ├── test_ping_security.py    # Security-focused tests
│   └── test_ping_normal.py      # Functional tests
├── requirements.txt             # Python dependencies
├── run_tests.bat               # Test execution script
├── README.md                   # This file
└── SOLUTION.md                 # Detailed technical explanation
```

## Installation

### Prerequisites
- Python 3.7 or higher
- pip (Python package manager)

### Quick Start

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Run tests** (recommended to verify the fix):
   ```bash
   python -m pytest tests/ -v
   ```
   
   Or on Windows:
   ```bash
   run_tests.bat
   ```

3. **Start the server**:
   ```bash
   python -m src.app
   ```

The server will start on `http://127.0.0.1:5000`

## API Usage

### Ping Endpoint

**Endpoint**: `GET /api/ping`

**Parameters:**
- `host` (required): Valid IP address or hostname to ping
- `count` (optional): Number of ping packets to send (1-16, default: 4)

**Examples:**

```bash
# Ping Google's DNS
curl "http://127.0.0.1:5000/api/ping?host=8.8.8.8"

# Ping with custom packet count
curl "http://127.0.0.1:5000/api/ping?host=google.com&count=2"

# Ping localhost
curl "http://127.0.0.1:5000/api/ping?host=127.0.0.1&count=1"
```

**Successful Response** (200 OK):
```json
{
  "status": "success",
  "host": "8.8.8.8",
  "packets_sent": 4,
  "output": "Pinging 8.8.8.8 with 32 bytes of data:\nReply from 8.8.8.8: bytes=32 time=10ms TTL=119\n..."
}
```

**Error Response** (400 Bad Request - Invalid Input):
```json
{
  "status": "error",
  "error": "Invalid host format. Must be a valid IP address or domain name."
}
```

**Error Response** (500 Server Error):
```json
{
  "status": "error",
  "error": "Ping failed",
  "output": ""
}
```

### Health Check

**Endpoint**: `GET /health`

**Example:**
```bash
curl http://127.0.0.1:5000/health
```

**Response**:
```json
{
  "status": "healthy",
  "version": "1.0.0-fixed"
}
```

## Security Features

### Input Validation

The `validate_host()` function implements comprehensive validation:

1. **Type Checking**: Ensures input is a string
2. **Length Validation**: Rejects inputs exceeding 253 characters
3. **IP Address Validation**: Uses Python's `ipaddress` module for accurate validation
4. **Domain Name Validation**: Strict regex pattern for DNS compliance
5. **Dangerous Character Rejection**: Blocks all shell metacharacters

**Rejected Characters**: `&`, `|`, `;`, `` ` ``, `$`, `(`, `)`, `<`, `>`, newlines, carriage returns, backslashes, quotes

### Safe Command Execution

Uses `subprocess.run()` with critical security settings:

```python
subprocess.run(
    command,                  # Command as list, not string
    capture_output=True,
    text=True,
    timeout=timeout,
    shell=False              # CRITICAL: Prevents shell interpretation
)
```

**Why `shell=False` is critical:**
- Without it, shell interprets metacharacters
- With it, the command is executed directly without shell parsing
- Parameters are passed as a list to prevent string interpretation

### Defense in Depth

Multiple validation layers ensure no single failure point:
1. **Input validation** rejects obviously malicious input
2. **Command construction** uses lists instead of strings
3. **Shell execution** is completely disabled
4. **Error handling** catches and safely reports errors
5. **Timeout protection** prevents hanging attacks

## Testing

The test suite includes **60+ comprehensive tests** covering:

### Security Tests (test_ping_security.py)
- Command injection prevention for: `;`, `&`, `&&`, `|`, `||`, `` ` ``, `$()`, `>`, `<`, `()`, etc.
- Input validation edge cases
- Encoding attack prevention
- Defense verification

### Functional Tests (test_ping_normal.py)
- Normal ping operations
- Custom packet counts
- Invalid input handling
- Cross-platform compatibility
- API integration tests
- Error handling

### Running Tests

```bash
# Run all tests with verbose output
python -m pytest tests/ -v

# Run only security tests
python -m pytest tests/test_ping_security.py -v

# Run only functional tests
python -m pytest tests/test_ping_normal.py -v

# Run a specific test class
python -m pytest tests/test_ping_security.py::TestCommandInjectionPrevention -v

# Run with coverage report
python -m pytest tests/ --cov=src --cov-report=html
```

## Verification

### Verify the Fix is Effective

1. **All tests pass**:
   ```bash
   pytest tests/ -v
   ```
   Should show: `====== X passed in Y.YYs ======`

2. **Injection attempts are blocked** (manual testing):
   ```bash
   # This should be rejected
   curl "http://127.0.0.1:5000/api/ping?host=127.0.0.1&whoami"
   # Response: 400 Bad Request with error message
   
   # This should work fine
   curl "http://127.0.0.1:5000/api/ping?host=127.0.0.1"
   # Response: 200 OK with ping output
   ```

3. **Valid hosts still work**:
   - IPv4 addresses: `8.8.8.8`, `127.0.0.1`, etc.
   - IPv6 addresses: `::1`, `2001:db8::1`, etc.
   - Hostnames: `google.com`, `localhost`, `my-server.local`, etc.

## Technical Details

See [SOLUTION.md](SOLUTION.md) for:
- Detailed problem analysis
- Root cause explanation
- Comprehensive solution approach
- Security architecture decisions
- Implementation details
- Verification procedures

## Comparison: Before and After

| Aspect | Before (Vulnerable) | After (Fixed) |
|--------|-------------------|--------------|
| Input Validation | None (exists but unused) | Always applied |
| Command Execution | `os.popen()` with shell | `subprocess.run()` no shell |
| String Concatenation | Direct, unsafe | List-based, safe |
| Attack Vector | All shell operators work | All attacks blocked |
| Error Handling | Basic | Comprehensive |
| Testing | Limited | 60+ comprehensive tests |

## Limitations and Assumptions

1. **Timeout Configuration**: Default timeouts are set based on packet count. Adjust if needed for slow networks.
2. **Platform Support**: Tested on Windows and Linux/Unix. macOS support expected but not explicitly tested.
3. **Network Access**: Pinging requires appropriate network permissions and may be blocked by firewalls.
4. **Count Limits**: Count parameter is limited to 1-16 to prevent resource exhaustion.

## Troubleshooting

### Tests Fail with Import Errors
**Issue**: `ModuleNotFoundError: No module named 'src'`
**Solution**: Ensure you're running from the project root directory

### Tests Fail with Permission Denied
**Issue**: Some ping operations require elevated privileges
**Solution**: Run tests/application with appropriate permissions (admin on Windows, sudo on Linux)

### Server Won't Start
**Issue**: Port 5000 already in use
**Solution**: Edit `src/app.py` to use a different port, or kill the process using port 5000

## API Response Codes

| Code | Meaning | When |
|------|---------|------|
| 200 | Success | Ping executed successfully |
| 400 | Bad Request | Invalid host or count parameter |
| 404 | Not Found | Endpoint doesn't exist |
| 405 | Method Not Allowed | Wrong HTTP method |
| 500 | Server Error | Internal error or ping failure |

## Security Best Practices

1. **Always Validate Input**: Never trust user input
2. **Use Subprocess Safely**: Always use `shell=False` when possible
3. **Defense in Depth**: Implement multiple security layers
4. **Comprehensive Testing**: Test both valid and malicious inputs
5. **Error Handling**: Catch and safely report errors
6. **Principle of Least Privilege**: Run with minimum required permissions

## Changelog

### Version 1.0.0-fixed
- ✅ Fixed command injection vulnerability (CWE-77)
- ✅ Implemented comprehensive input validation
- ✅ Switched to subprocess.run() with shell=False
- ✅ Added 60+ comprehensive tests
- ✅ Implemented defense in depth
- ✅ Complete documentation

## License

This is an educational/demonstration project showing security best practices.

## Support

For issues, questions, or security concerns, please refer to [SOLUTION.md](SOLUTION.md) for technical details or run the test suite to verify functionality.

## Disclaimer

This tool is intended for legitimate network monitoring only. Unauthorized network access may be illegal. Always ensure you have permission to ping the hosts you're testing.
