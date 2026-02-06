"""
Security tests for preventing command injection attacks.

These tests verify that the fixed version properly rejects malicious inputs
and prevents command injection attempts.

Expected Result: ALL TESTS SHOULD PASS (demonstrating the vulnerability is fixed)
"""

import pytest
import platform
from src.network_utils import ping_host, validate_host


class TestCommandInjectionPrevention:
    """
    Tests that verify command injection attempts are properly blocked.
    
    These tests demonstrate that the security fix successfully prevents
    arbitrary command execution through the ping function.
    """
    
    def test_reject_semicolon_injection(self):
        """
        SECURITY TEST: Should prevent command injection via semicolon.
        
        Attempts to inject commands using semicolon separator.
        Expected: Should be rejected or sanitized
        Fixed: Commands are properly rejected
        """
        # Attempt to execute two commands separated by semicolon
        malicious_input = "127.0.0.1; echo INJECTED_COMMAND_EXECUTED"
        
        result = ping_host(malicious_input, count=1)
        
        # Should fail validation
        assert result['success'] is False, \
            "Security Fix Failed: Semicolon injection was not blocked!"
        assert "Invalid host format" in result['error'], \
            "Security Fix Failed: Error message doesn't indicate validation failure"
    
    def test_reject_ampersand_injection(self):
        """
        SECURITY TEST: Should prevent command injection via & operator.
        
        Attempts to inject commands using & separator.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 & whoami"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Ampersand (&) injection was not blocked!"
    
    def test_reject_double_ampersand_injection(self):
        """
        SECURITY TEST: Should prevent command injection via && operator.
        
        Attempts to chain commands using &&.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 && echo AND_OPERATOR_WORKS"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Double ampersand (&&) injection was not blocked!"
    
    def test_reject_pipe_injection(self):
        """
        SECURITY TEST: Should prevent command injection via pipe.
        
        Attempts to pipe output to another command.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 | whoami"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Pipe (|) injection was not blocked!"
    
    def test_reject_double_pipe_injection(self):
        """
        SECURITY TEST: Should prevent command injection via || operator.
        
        Attempts to use OR operator for command chaining.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 || dir"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Double pipe (||) injection was not blocked!"
    
    def test_reject_backtick_injection(self):
        """
        SECURITY TEST: Should prevent command injection via backticks.
        
        Backticks execute commands in subshells (Unix/Linux).
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 `whoami`"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Backtick injection was not blocked!"
    
    def test_reject_dollar_paren_injection(self):
        """
        SECURITY TEST: Should prevent command injection via $(...).
        
        This is modern command substitution (Unix/Linux).
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 $(whoami)"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: $(...) command substitution was not blocked!"
    
    def test_reject_redirect_injection(self):
        """
        SECURITY TEST: Should prevent command injection via output redirection.
        
        Attempts to redirect output to files or other streams.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 > /tmp/output.txt"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Output redirection (>) injection was not blocked!"
    
    def test_reject_input_redirection(self):
        """
        SECURITY TEST: Should prevent command injection via input redirection.
        
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 < /etc/passwd"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Input redirection (<) injection was not blocked!"
    
    def test_reject_parentheses_subshell(self):
        """
        SECURITY TEST: Should prevent command injection via subshell.
        
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 (whoami)"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Parentheses subshell injection was not blocked!"
    
    def test_reject_newline_injection(self):
        """
        SECURITY TEST: Should prevent command injection via newline characters.
        
        Newlines can be used to inject commands on new lines.
        Expected: Should be rejected
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1\nwhoami"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Newline injection was not blocked!"
    
    def test_reject_space_in_hostname(self):
        """
        SECURITY TEST: Should prevent command injection via spaces.
        
        Spaces enable command separation.
        Expected: Should be rejected (valid hostnames don't have spaces)
        Fixed: Commands are properly rejected
        """
        malicious_input = "127.0.0.1 hostname"
        
        result = ping_host(malicious_input, count=1)
        
        assert result['success'] is False, \
            "Security Fix Failed: Space-based command injection was not blocked!"
    
    def test_only_legitimate_output_returned(self):
        """
        SECURITY TEST: Verify that ONLY ping output is returned.
        
        This ensures no injected commands were executed.
        Expected: Output should contain only ping-related information
        """
        result = ping_host("127.0.0.1", count=1)
        
        # Should succeed normally
        assert result['success'] is True
        
        # Output should contain ping-related keywords
        output_lower = result['output'].lower()
        
        # Should show some indication of ping attempt
        # Look for common ping output patterns
        assert any(keyword in output_lower for keyword in [
            'pinging', 'ping', 'reply', 'ttl', 'time', 'packets', 'sent', 'received'
        ]), "Output doesn't appear to contain ping results"
    
    def test_attack_via_encoding(self):
        """
        SECURITY TEST: Verify protection against encoded attacks.
        
        Even if an attacker tries to:be clever with encoding,validation
        should reject obviously malicious attempts.
        """
        # Various encoding attempts should still be rejected if they
        # contain dangerous characters after decoding
        malicious_patterns = [
            "127.0.0.1%00whoami",  # Null byte injection
            "127.0.0.1&&whoami",   # Double ampersand still dangerous
        ]
        
        for pattern in malicious_patterns:
            result = ping_host(pattern, count=1)
            assert result['success'] is False, \
                f"Security Fix Failed: Encoded payload {pattern} was not blocked!"


class TestInputValidation:
    """Tests for the input validation function."""
    
    def test_validate_valid_ipv4_addresses(self):
        """Test that valid IPv4 addresses pass validation."""
        valid_ips = [
            "127.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "0.0.0.0",
            "255.255.255.255"
        ]
        
        for ip in valid_ips:
            assert validate_host(ip) is True, f"Valid IP {ip} was rejected!"
    
    def test_validate_valid_ipv6_addresses(self):
        """Test that valid IPv6 addresses pass validation."""
        valid_ips = [
            "::1",
            "2001:db8::1",
            "fe80::1"
        ]
        
        for ip in valid_ips:
            assert validate_host(ip) is True, f"Valid IPv6 {ip} was rejected!"
    
    def test_validate_valid_domains(self):
        """Test that valid domain names pass validation."""
        valid_domains = [
            "google.com",
            "example.org",
            "sub.domain.co.uk",
            "localhost",
            "my-server",
            "server123",
            "test.local"
        ]
        
        for domain in valid_domains:
            assert validate_host(domain) is True, f"Valid domain {domain} was rejected!"
    
    def test_reject_none_input(self):
        """Test that None input is rejected."""
        assert validate_host(None) is False
    
    def test_reject_empty_string(self):
        """Test that empty string is rejected."""
        assert validate_host("") is False
    
    def test_reject_whitespace_only(self):
        """Test that whitespace-only input is rejected."""
        assert validate_host("   ") is False
    
    def test_reject_too_long_input(self):
        """Test that overly long input is rejected."""
        long_input = "a" * 300
        assert validate_host(long_input) is False
    
    def test_reject_input_with_shell_chars(self):
        """Test that input with shell metacharacters is rejected."""
        dangerous_inputs = [
            "127.0.0.1; echo",
            "127.0.0.1 & whoami",
            "127.0.0.1 && echo",
            "127.0.0.1 | grep",
            "127.0.0.1 || ls",
            "127.0.0.1 `whoami`",
            "127.0.0.1 $(whoami)",
            "127.0.0.1 > /tmp/file",
            "127.0.0.1 < /etc/passwd",
            "127.0.0.1 | wc -l",
            "domain.com;cat /etc/passwd",
            "example.com&dir",
        ]
        
        for input_str in dangerous_inputs:
            assert validate_host(input_str) is False, \
                f"Dangerous input '{input_str}' was not rejected!"
    
    def test_reject_input_with_newlines(self):
        """Test that input with newlines is rejected."""
        assert validate_host("127.0.0.1\nwhoami") is False
        assert validate_host("127.0.0.1\r\ndir") is False
    
    def test_reject_invalid_domains(self):
        """Test that invalid domain names are rejected."""
        invalid_domains = [
            "-invalid.com",  # Starts with hyphen
            "invalid-.com",  # Ends with hyphen
            "inva lid.com",  # Contains space
            ".invalid.com",  # Starts with dot
            "invalid..com",  # Double dots
            "invalid_domain.com",  # Underscore (for simplicity)
        ]
        
        for domain in invalid_domains:
            assert validate_host(domain) is False, \
                f"Invalid domain {domain} was not rejected!"
