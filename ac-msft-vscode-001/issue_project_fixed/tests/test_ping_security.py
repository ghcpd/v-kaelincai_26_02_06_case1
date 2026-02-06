"""
Security tests to verify the command injection vulnerability is fixed.

These tests attempt to exploit potential command injection vulnerabilities
and should ALL PASS, proving that the vulnerability has been fixed.
"""

import pytest
import platform
from src.network_utils import ping_host


class TestCommandInjectionProtection:
    """
    Tests that verify command injection attempts are blocked.
    
    These tests should ALL PASS because the vulnerability has been fixed.
    """
    
    def test_should_reject_command_with_semicolon(self):
        """
        SECURITY TEST: Command injection via semicolon should be prevented.
        
        This test attempts to inject a command using semicolon separator.
        Expected: Should be rejected - validation fails
        Result: Test passes because injection is prevented
        """
        # Attempt to list directory contents after ping
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 & echo INJECTED_COMMAND_EXECUTED"
        else:
            malicious_input = "127.0.0.1; echo INJECTED_COMMAND_EXECUTED"
        
        result = ping_host(malicious_input, count=1)
        
        # The injection should be prevented - result should indicate failure
        assert result['success'] is False, "Command injection was not prevented!"
        assert "Invalid host" in result['error'], "Validation did not catch the malicious input"
        assert "INJECTED_COMMAND_EXECUTED" not in result['output'], "Injected command was executed!"
    
    def test_should_reject_command_with_pipe(self):
        """
        SECURITY TEST: Command injection via pipe should be prevented.
        
        This test attempts to pipe output to another command.
        Expected: Should be rejected - validation fails
        Result: Test passes because injection is prevented
        """
        # Attempt to pipe to findstr/grep
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 | echo PIPE_INJECTION_WORKS"
        else:
            malicious_input = "127.0.0.1 | echo PIPE_INJECTION_WORKS"
        
        result = ping_host(malicious_input, count=1)
        
        # The injection should be prevented
        assert result['success'] is False, "Pipe injection was not prevented!"
        assert "Invalid host" in result['error'], "Validation did not catch the malicious input"
    
    def test_should_reject_command_with_and_operator(self):
        """
        SECURITY TEST: Command injection via && operator should be prevented.
        
        This test attempts to chain commands using &&.
        Expected: Should be rejected - validation fails
        Result: Test passes because injection is prevented
        """
        malicious_input = "127.0.0.1 && echo AND_OPERATOR_WORKS"
        
        result = ping_host(malicious_input, count=1)
        
        # The injection should be prevented
        assert result['success'] is False, "AND operator injection was not prevented!"
        assert "Invalid host" in result['error'], "Validation did not catch the malicious input"
    
    def test_should_only_ping_no_extra_commands(self):
        """
        SECURITY TEST: Output should only contain ping results, no injected commands.
        
        This test verifies that no additional commands can be injected
        and executed alongside the ping command.
        """
        # Try to execute hostname command alongside ping
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 & hostname"
        else:
            malicious_input = "127.0.0.1; hostname"
        
        result = ping_host(malicious_input, count=1)
        
        # The malicious input should be rejected
        assert result['success'] is False, "Injected commands were executed!"
        assert "Invalid host" in result['error'], "Validation did not catch the malicious input"
    
    def test_should_reject_url_encoded_injection(self):
        """
        SECURITY TEST: URL-encoded command injection should be prevented.
        
        This test attempts to inject commands using URL-encoded operators.
        Expected: Should be rejected - validation fails
        """
        malicious_input = "127.0.0.1%26echo%20INJECTED"
        
        result = ping_host(malicious_input, count=1)
        
        # URL-encoded operators should also be caught
        assert result['success'] is False, "URL-encoded injection was not prevented!"
        assert "Invalid host" in result['error'], "Validation did not catch the URL-encoded malicious input"
    
    def test_should_reject_other_shell_characters(self):
        """
        SECURITY TEST: Other shell special characters should be prevented.
        
        This test attempts to use various shell special characters.
        """
        test_cases = [
            "127.0.0.1; echo test",
            "127.0.0.1 | grep test",
            "127.0.0.1 || echo test",
            "127.0.0.1 $(echo test)",
            "127.0.0.1 `echo test`",
            "127.0.0.1 > output.txt",
            "127.0.0.1 < input.txt",
        ]
        
        for malicious_input in test_cases:
            result = ping_host(malicious_input, count=1)
            assert result['success'] is False, f"Input '{malicious_input}' was not rejected!"
            assert "Invalid host" in result['error'], f"Validation did not catch: '{malicious_input}'"


class TestAPISecurityIntegration:
    """
    Integration tests for the API endpoint security.
    
    These tests check if the API properly validates input before
    passing it to the ping function.
    """
    
    def test_api_should_validate_input(self):
        """
        SECURITY TEST: API should validate host parameter.
        
        The API should reject obviously malicious inputs before
        passing them to the ping function.
        """
        from src.app import app
        
        client = app.test_client()
        
        # Try injection through API
        response = client.get('/api/ping?host=127.0.0.1%26echo+INJECTED')
        
        # Should return 400 (bad request) because input is invalid
        assert response.status_code == 400, "API did not reject malicious input"
        
        data = response.get_json()
        assert 'error' in data
        assert "Invalid host" in data['error'], "API did not return proper validation error"
        
        # Verify no injection occurred
        assert "INJECTED" not in data.get('output', ''), "Command injection occurred through API!"
    
    def test_api_missing_host_parameter(self):
        """Test that API properly handles missing host parameter."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping')
        
        # This should properly return 400
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data
        assert 'Missing required parameter' in data['error']
    
    def test_api_invalid_count_parameter(self):
        """Test that API properly validates count parameter."""
        from src.app import app
        
        client = app.test_client()
        
        # Test with invalid count (non-integer)
        response = client.get('/api/ping?host=127.0.0.1&count=invalid')
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data
        
        # Test with out-of-range count
        response = client.get('/api/ping?host=127.0.0.1&count=100')
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data
    
    def test_api_with_shell_operators(self):
        """Test API rejection of various shell operators."""
        from src.app import app
        
        client = app.test_client()
        
        # Test various shell operators (URL-encoded)
        # When sent through HTTP, these operators need to be URL-encoded
        operators = [
            ('%26', '&'),
            ('%26%26', '&&'),
            ('%7c', '|'),
            ('%3b', ';'),
            ('%7c%7c', '||')
        ]
        
        for encoded_op, display_op in operators:
            response = client.get(f'/api/ping?host=127.0.0.1{encoded_op}echo+test')
            assert response.status_code == 400, f"API did not reject input with operator '{display_op}'"
            data = response.get_json()
            assert 'error' in data
            assert 'Invalid host' in data['error']
