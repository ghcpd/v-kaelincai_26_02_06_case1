# Network Monitoring Tool (Secure Version)

A secure Flask-based REST API for network connectivity testing with comprehensive protection against command injection vulnerabilities.

## 🚀 Quick Start

### Installation

1. Clone or download this project
2. Navigate to the project directory
3. Run the test script to verify everything works:

```bash
run_tests.bat
```

Or manually:

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
pytest tests/ -v
```

### Running the Server

```bash
python src/app.py
```

The server will start on `http://127.0.0.1:5000`

## 📡 API Usage

### Ping Endpoint

**GET** `/api/ping`

Test network connectivity to a host.

#### Parameters

- `host` (required): Hostname or IP address to ping
- `count` (optional): Number of ping packets (1-20, default: 4)

#### Examples

```bash
# Ping Google DNS
curl "http://127.0.0.1:5000/api/ping?host=8.8.8.8"

# Ping with custom count
curl "http://127.0.0.1:5000/api/ping?host=google.com&count=2"
```

#### Response

**Success (200):**
```json
{
  "status": "success",
  "host": "8.8.8.8",
  "output": "Pinging 8.8.8.8 with 32 bytes of data:\n..."
}
```

**Error (400/500):**
```json
{
  "error": "Invalid host parameter: malicious-input"
}
```

### Health Check

**GET** `/health`

Simple health check endpoint.

```bash
curl "http://127.0.0.1:5000/health"
```

Response:
```json
{
  "status": "healthy"
}
```

## 🔒 Security Features

This version includes comprehensive security measures:

- **Input Validation**: Strict validation of host parameters
- **Safe Command Execution**: Uses `subprocess` with argument lists instead of shell strings
- **Metacharacter Protection**: Rejects inputs containing shell operators (`&`, `|`, `;`, etc.)
- **Timeout Protection**: Commands timeout after 30 seconds to prevent hanging
- **Error Handling**: Proper error responses without information leakage

## 🧪 Testing

Run the complete test suite:

```bash
pytest tests/ -v
```

### Test Coverage

- **Normal Functionality**: Verifies legitimate ping operations work correctly
- **Security Tests**: Confirms that command injection attempts are blocked
- **Input Validation**: Tests that malicious inputs are properly rejected
- **API Integration**: End-to-end testing of the REST API

All tests should pass in this secure version.

## 📁 Project Structure

```
issue_project_fixed/
├── src/
│   ├── __init__.py
│   ├── app.py              # Flask REST API
│   └── network_utils.py    # Secure network utilities
├── tests/
│   ├── __init__.py
│   ├── test_ping_normal.py # Functional tests
│   └── test_ping_security.py # Security tests
├── requirements.txt        # Python dependencies
├── run_tests.bat          # Test runner script
├── README.md              # This file
└── SOLUTION.md            # Security fix documentation
```

## 🔧 Development

### Prerequisites

- Python 3.8+
- Windows/Linux/macOS

### Adding New Features

1. Add functionality to `src/network_utils.py`
2. Add corresponding tests in `tests/`
3. Update API endpoints in `src/app.py` if needed
4. Run tests to ensure security is maintained

## 📚 Documentation

- [SOLUTION.md](SOLUTION.md) - Detailed explanation of the security fix
- [SECURITY.md](SECURITY.md) - Security best practices

## ⚠️ Important Notes

- This is a **fixed version** of a previously vulnerable application
- All inputs are validated before processing
- Command injection attacks are prevented through multiple layers of defense
- The application runs with minimal privileges and includes timeout protection

## 🤝 Contributing

When contributing to this project:

1. Ensure all tests pass
2. Add security tests for new features
3. Follow input validation patterns
4. Use safe command execution methods
5. Document security considerations