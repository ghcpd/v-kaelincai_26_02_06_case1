# Solution Summary

Problem Analysis

The original implementation executed system `ping` commands via the shell, allowing untrusted user input to inject additional shell operators (e.g. `&`, `;`, `|`) and execute arbitrary commands.

Solution Approach

- Input validation: a conservative whitelist is used for `host` values, allowing only letters, digits, dots and hyphens.
- Safe execution: `subprocess.run` is invoked with a list of arguments and `shell=False` to prevent shell parsing.
- API-level handling: the Flask endpoint returns HTTP 400 for invalid inputs.

Security Measures

- Prevents command injection by rejecting any host containing spaces or shell metacharacters.
- Limits packet count to a safe integer range.

Testing Strategy

- Unit tests mock `subprocess.run` to ensure no real commands are executed but verify the code path and arguments used.
- Security tests assert that malicious inputs raise `ValueError` and that the API returns 400 for encoded exploit attempts.

Verification

Run `pytest tests/ -v` to verify all tests pass. Using the Flask client, requests with percent-encoded shell operators are rejected.
