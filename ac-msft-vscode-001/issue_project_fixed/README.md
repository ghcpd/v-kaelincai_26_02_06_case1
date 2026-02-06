# Network Monitoring Tool - Fixed Version

A network monitoring tool that provides secure ping functionality through a REST API.

## 🔒 Security Fix Overview

**Status**: Command injection vulnerability fixed ✅

This is the **secure version** of the network monitoring tool. The original version contained a critical command injection vulnerability (CWE-77) where user input was directly concatenated into shell commands, allowing attackers to execute arbitrary system commands.

### What Was Fixed

1. **Input Validation**: All host parameters are now validated before processing
2. **Safe Command Execution**: Commands are executed without shell interpretation
3. **Shell Operator Detection**: Special characters like `&`, `&&`, `|`, `;` are rejected
4. **Defense in Depth**: Multiple layers of security prevent command injection

## 📋 Features

- ✅ **Secure Ping Functionality**: Ping hosts without risk of command injection
- ✅ **Input Validation**: Rejects malicious input patterns
- ✅ **Cross-Platform**: Works on Windows and Linux/Unix systems
- ✅ **REST API**: Simple HTTP endpoint for pinging hosts
- ✅ **Comprehensive Testing**: All tests pass (including security tests)

## 🚀 Installation

### Prerequisites

- Python 3.7+
- pip (Python package manager)

### Setup

1. Clone this repository:
```bash
git clone <repository-url>
cd issue_project_fixed
```

2. Create and activate a virtual environment (recommended):
```bash
python -m venv venv
source venv/bin/activate  # Linux/Mac
# OR
venv\Scripts\activate   # Windows
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## 🍽️ Usage

### Running the API Server

```bash
python src/app.py
```

The server will start on `http://127.0.0.1:5000`

### API Endpoints

#### Ping a Host

```bash
GET /api/ping?host=8.8.8.8
GET /api/ping?host=google.com&count=2
```

**Parameters:**
- `host` (required): Hostname or IP address to ping
- `count` (optional): Number of ping packets (default: 4, max: 20)

**Example Response (Success):**
```json
{
  "status": "success",
  "host": "8.8.8.8",
  "output": "PING 8.8.8.8..."
}
```

**Example Response (Error - Invalid Input):**
```json
{
  "status": "error",
  "error": "Invalid host: Host contains invalid characters that may enable command injection"
}
```

#### Health Check

```bash
GET /health
```

**Response:**
```json
{
  "status": "healthy"
}
```

## 🧪 Running Tests

### Run All Tests

```bash
pytest tests/ -v
```

### Run Specific Test suites

**Functional Tests:**
```bash
pytest tests/test_ping_normal.py -v
```

**Security Tests:**
```bash
pytest tests/test_ping_security.py -v
```

**Expected Output:**
```
====== X passed in Y.YYs ======
```

All tests should pass, including the security tests that verify command injection is prevented.

## 🔐 Security Measures

### Input Validation

The application validates all host parameters to ensure they:
- Contain only valid characters for IP addresses or domain names
- Do not contain shell operators (`&`, `&&`, `|`, `;`, etc.)
- Are within reasonable length limits
- Are properly formatted

### Safe Command Execution

Commands are executed using `subprocess.Popen` **without** `shell=True`:

```python
# Secure (Fixed):
process = Popen(['ping', '-c', count, host], stdout=PIPE, stderr=PIPE)

# Insecure (Original):
# result = os.popen(f"ping -c {count} {host}").read()
```

When `shell=False` (default), the arguments are passed directly to the executable without shell interpretation, preventing command injection.

### Defense in Depth

1. **Validation Layer**: Input is validated before any processing
2. **Execution Layer**: Commands are executed safely without shell
3. **API Layer**: The API validates parameters and returns appropriate error codes

## 📖 API Documentation

### Request Format

```
GET /api/ping?host=<hostname>&count=<count>
```

### Response Codes

- **200 OK**: Request successful
- **400 Bad Request**: Invalid input (missing parameters, malicious input, validation errors)
- **500 Internal Server Error**: Server error during execution

### Error Handling

The API returns detailed error messages:

```json
{
  "status": "error",
  "error": "Invalid host: Host contains invalid characters that may enable command injection"
}
```

## 🛠️ Development

### Project Structure

```
issue_project_fixed/
├── src/
│   ├── __init__.py
│   ├── app.py          # Flask API
│   └── network_utils.py # Network utilities (FIXED)
├── tests/
│   ├── __init__.py
│   ├── test_ping_normal.py      # Functional tests
│   └── test_ping_security.py   # Security tests
├── requirements.txt  # Dependencies
├── README.md         # This file
└── SOLUTION.md       # Security fix details
```

### Code Quality

- **Validation**: `validate_host()` function checks input safety
- **Error Handling**: Graceful handling of invalid inputs
- **Documentation**: Docstrings for all functions
- **Testing**: Comprehensive test coverage

## 📚 Additional Information

### What Makes This Secure?

1. **No String Concatenation**: User input is not concatenated into commands
2. **No Shell Interpretation**: Commands are executed directly, not through shell
3. **Early Rejection**: Invalid input is rejected before any processing
4. **Multiple Validation Layers**: Input is validated at multiple points

### Common Mistakes (Avoided)

❌ **Vulnerable**: `os.popen(f"ping {host}")` - Shell interprets the command
❌ **Vulnerable**: `subprocess.call(f"ping {host}", shell=True)` - Shell enables injection
✅ **Secure**: `Popen(['ping', host], shell=False)` - No shell interpretation

## 📝 License

This project is for demonstration purposes only.

---

For questions or issues, refer to the [SOLUTION.md](SOLUTION.md) file for detailed technical information about the security fix.
