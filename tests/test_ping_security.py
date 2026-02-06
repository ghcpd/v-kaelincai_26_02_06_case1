"""
Security tests to demonstrate the command injection vulnerability.

These tests attempt to exploit the command injection vulnerability
by injecting malicious commands through the host parameter.

Expected Result: These tests should FAIL (demonstrating the vulnerability exists)
"""

import pytest
import platform
from src.network_utils import ping_host


class TestCommandInjectionVulnerability:
    """
    Tests that demonstrate the command injection vulnerability.
    
    These tests SHOULD FAIL because the vulnerability allows
    arbitrary command execution.
    """
    
    def test_should_reject_command_with_semicolon(self):
        """
        SECURITY TEST: Should prevent command injection via semicolon.
        
        This test attempts to inject a command using semicolon separator.
        Expected: Should be rejected or sanitized
        Actual: Commands get executed (VULNERABILITY!)
        """
        # Attempt to list directory contents after ping
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 & echo INJECTED_COMMAND_EXECUTED"
        else:
            malicious_input = "127.0.0.1; echo INJECTED_COMMAND_EXECUTED"
        
        result = ping_host(malicious_input, count=1)
        
        # The test expects that injection should NOT work
        # But it WILL work due to the vulnerability, causing test to fail
        assert "INJECTED_COMMAND_EXECUTED" not in result['output'], \
            "VULNERABILITY: Command injection succeeded! Injected command was executed."
    
    def test_should_reject_command_with_pipe(self):
        """
        SECURITY TEST: Should prevent command injection via pipe.
        
        This test attempts to pipe output to another command.
        Expected: Should be rejected or sanitized
        Actual: Commands get executed (VULNERABILITY!)
        """
        # Attempt to pipe to findstr/grep
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 | echo PIPE_INJECTION_WORKS"
        else:
            malicious_input = "127.0.0.1 | echo PIPE_INJECTION_WORKS"
        
        result = ping_host(malicious_input, count=1)
        
        # The test expects that injection should NOT work
        assert "PIPE_INJECTION_WORKS" not in result['output'], \
            "VULNERABILITY: Pipe injection succeeded!"
    
    def test_should_reject_command_with_and_operator(self):
        """
        SECURITY TEST: Should prevent command injection via && operator.
        
        This test attempts to chain commands using &&.
        Expected: Should be rejected or sanitized  
        Actual: Commands get executed (VULNERABILITY!)
        """
        malicious_input = "127.0.0.1 && echo AND_OPERATOR_WORKS"
        
        result = ping_host(malicious_input, count=1)
        
        # The test expects that injection should NOT work
        assert "AND_OPERATOR_WORKS" not in result['output'], \
            "VULNERABILITY: AND operator injection succeeded!"
    
    def test_should_only_ping_no_extra_commands(self):
        """
        SECURITY TEST: Output should only contain ping results.
        
        This test verifies that no additional commands can be injected
        and executed alongside the ping command.
        """
        # Try to execute hostname command alongside ping
        if platform.system().lower() == "windows":
            malicious_input = "127.0.0.1 & hostname"
        else:
            malicious_input = "127.0.0.1; hostname"
        
        result = ping_host(malicious_input, count=1)
        
        # Parse the output to check for unexpected content
        output_lines = result['output'].split('\n')
        
        # Should only contain ping-related output, not hostname
        # This will fail because hostname command will be executed
        ping_related_keywords = ['ping', 'pinging', 'reply', 'ttl', 'time', 'packets', 'sent', 'received']
        
        # At least some lines should be ping-related
        has_ping_output = any(
            any(keyword.lower() in line.lower() for keyword in ping_related_keywords)
            for line in output_lines if line.strip()
        )
        
        # Count lines that are clearly NOT ping output
        # Hostname output would be an example
        suspicious_lines = [
            line for line in output_lines 
            if line.strip() and not any(
                keyword.lower() in line.lower() 
                for keyword in ping_related_keywords + ['C:', '127.0.0.1', '128', 'bytes']
            )
        ]
        
        # If we have suspicious lines, injection likely occurred
        assert len(suspicious_lines) == 0, \
            f"VULNERABILITY: Detected {len(suspicious_lines)} suspicious output lines: {suspicious_lines[:3]}"


class TestAPISecurityIntegration:
    """
    Integration tests for the API endpoint security.
    
    These tests check if the API properly validates input before
    passing it to the vulnerable function.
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
        
        # Should either return 400 (bad request) or sanitized output
        # Currently returns 200 with injected command output (VULNERABILITY!)
        if response.status_code == 200:
            data = response.get_json()
            assert "INJECTED" not in data.get('output', ''), \
                "VULNERABILITY: API allows command injection!"
        else:
            # If it returns error, that's good (proper validation)
            assert response.status_code == 400
    
    def test_api_missing_host_parameter(self):
        """Test that API properly handles missing host parameter."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping')
        
        # This should properly return 400
        assert response.status_code == 400
        data = response.get_json()
        assert 'error' in data
