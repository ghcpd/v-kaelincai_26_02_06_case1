"""
Security tests to verify that command injection vulnerabilities are fixed.

These tests attempt to exploit command injection but should now FAIL to inject,
demonstrating that the security fix works.

Expected Result: These tests should PASS (vulnerability is fixed)
"""

import pytest
import platform
from src.network_utils import ping_host, validate_host


class TestCommandInjectionPrevention:
    """
    Tests that verify command injection is prevented.

    These tests should PASS because the vulnerability has been fixed.
    """

    def test_should_reject_command_with_semicolon(self):
        """
        SECURITY TEST: Should prevent command injection via semicolon.

        This test attempts to inject a command using semicolon separator.
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1; echo INJECTED_COMMAND_EXECUTED"

        result = ping_host(malicious_input, count=1)

        # Should fail validation and not execute
        assert result['success'] is False
        assert "Invalid host" in result['error']
        assert "INJECTED_COMMAND_EXECUTED" not in result['output']

    def test_should_reject_command_with_pipe(self):
        """
        SECURITY TEST: Should prevent command injection via pipe.

        This test attempts to pipe output to another command.
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1 | echo PIPE_INJECTION_WORKS"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']
        assert "PIPE_INJECTION_WORKS" not in result['output']

    def test_should_reject_command_with_and_operator(self):
        """
        SECURITY TEST: Should prevent command injection via && operator.

        This test attempts to chain commands using &&.
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1 && echo AND_OPERATOR_WORKS"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']
        assert "AND_OPERATOR_WORKS" not in result['output']

    def test_should_reject_command_with_ampersand(self):
        """
        SECURITY TEST: Should prevent command injection via & operator.

        This test attempts to execute commands in background using &.
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1 & echo AMPERSAND_INJECTION"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']
        assert "AMPERSAND_INJECTION" not in result['output']

    def test_should_reject_backtick_injection(self):
        """
        SECURITY TEST: Should prevent command injection via backticks.

        This test attempts command substitution.
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1`whoami`"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']

    def test_should_reject_dollar_injection(self):
        """
        SECURITY TEST: Should prevent command injection via $().

        This test attempts command substitution with $().
        Expected: Should be rejected
        """
        malicious_input = "127.0.0.1$(whoami)"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']

    def test_should_only_ping_no_extra_commands(self):
        """
        SECURITY TEST: Output should only contain ping results.

        This test verifies that no additional commands can be injected
        and executed alongside the ping command.
        """
        malicious_input = "127.0.0.1; hostname"

        result = ping_host(malicious_input, count=1)

        # Should fail validation
        assert result['success'] is False
        assert "Invalid host" in result['error']

        # Even if somehow it passed validation, output should not contain hostname
        assert "hostname" not in result['output'].lower()


class TestValidationSecurity:
    """Test that validation properly rejects malicious inputs."""

    def test_validation_rejects_shell_metacharacters(self):
        """Test that validation rejects all shell metacharacters."""
        malicious_hosts = [
            "127.0.0.1 & whoami",
            "127.0.0.1 | cat /etc/passwd",
            "127.0.0.1; rm -rf /",
            "127.0.0.1 && echo hacked",
            "127.0.0.1 || true",
            "127.0.0.1`whoami`",
            "127.0.0.1$(whoami)",
            '127.0.0.1"echo injected"',
            "127.0.0.1'echo injected'",
            "127.0.0.1\\bad",
            "127.0.0.1\nwhoami",
            "127.0.0.1\rwhoami",
            "127.0.0.1\twhoami"
        ]

        for host in malicious_hosts:
            assert validate_host(host) is False, f"Should reject: {host}"

    def test_validation_accepts_legitimate_hosts(self):
        """Test that validation accepts legitimate hostnames and IPs."""
        valid_hosts = [
            "127.0.0.1",
            "8.8.8.8",
            "192.168.1.1",
            "google.com",
            "example.org",
            "sub.domain.co.uk",
            "localhost"
        ]

        for host in valid_hosts:
            assert validate_host(host) is True, f"Should accept: {host}"


class TestAPISecurityIntegration:
    """
    Integration tests for the API endpoint security.

    These tests check if the API properly validates input.
    """

    def test_api_should_validate_input(self):
        """
        SECURITY TEST: API should validate host parameter.

        The API should reject malicious inputs.
        """
        from src.app import app

        client = app.test_client()

        # Try injection through API
        response = client.get('/api/ping?host=127.0.0.1%26echo+INJECTED')

        # Should return 400 (bad request) due to validation
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data
        assert 'Invalid host' in data['error']

    def test_api_should_reject_malicious_hosts(self):
        """Test that API rejects various malicious host inputs."""
        from src.app import app
        from urllib.parse import quote

        client = app.test_client()

        malicious_hosts = [
            '127.0.0.1;whoami',
            '127.0.0.1|cat+/etc/passwd',
            '127.0.0.1&&echo+hacked',
            '127.0.0.1`whoami`'
        ]

        for host in malicious_hosts:
            encoded_host = quote(host)
            response = client.get(f'/api/ping?host={encoded_host}')
            assert response.status_code == 400, f"Should reject host: {host}"

    def test_api_accepts_valid_hosts(self):
        """Test that API accepts valid host inputs."""
        from src.app import app

        client = app.test_client()

        valid_hosts = ['127.0.0.1', '8.8.8.8', 'google.com']

        for host in valid_hosts:
            response = client.get(f'/api/ping?host={host}&count=1')
            # Should return 200 (may fail ping but not validation)
            assert response.status_code in [200, 500], f"Should accept host: {host}"
            if response.status_code == 200:
                data = response.get_json()
                assert 'status' in data

    def test_api_missing_host_parameter(self):
        """Test that API properly handles missing host parameter."""
        from src.app import app

        client = app.test_client()
        response = client.get('/api/ping')

        # This should properly return 400
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data

    def test_api_invalid_count_parameter(self):
        """Test that API validates count parameter."""
        from src.app import app

        client = app.test_client()

        # Test invalid counts
        invalid_counts = [-1, 0, 21, 100]
        for count in invalid_counts:
            response = client.get(f'/api/ping?host=127.0.0.1&count={count}')
            assert response.status_code == 400, f"Should reject count: {count}"

        # Test valid counts
        valid_counts = [1, 5, 10, 20]
        for count in valid_counts:
            response = client.get(f'/api/ping?host=127.0.0.1&count={count}')
            # May return 200 or 500 depending on ping success
            assert response.status_code in [200, 500], f"Should accept count: {count}"