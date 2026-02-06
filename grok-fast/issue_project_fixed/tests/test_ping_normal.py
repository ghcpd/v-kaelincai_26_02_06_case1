"""
Normal functional tests for the ping functionality.

These tests verify that the basic ping functionality works as expected
when provided with legitimate inputs.

Expected Result: These tests should PASS
"""

import pytest
from src.network_utils import ping_host, validate_host


class TestNormalPingFunctionality:
    """Test normal/legitimate use cases of the ping function."""

    def test_ping_localhost(self):
        """Test pinging localhost - should work normally."""
        result = ping_host("127.0.0.1", count=1)

        assert result['success'] is True
        assert result['error'] is None
        assert 'output' in result
        assert len(result['output']) > 0

    def test_ping_valid_ip(self):
        """Test pinging a valid IP address."""
        result = ping_host("8.8.8.8", count=1)

        assert result['success'] is True
        assert result['error'] is None
        assert '8.8.8.8' in result['output']

    def test_ping_with_custom_count(self):
        """Test ping with custom packet count."""
        result = ping_host("127.0.0.1", count=2)

        assert result['success'] is True
        assert result['error'] is None


class TestValidationFunction:
    """Test the validation function."""

    def test_validate_valid_ip(self):
        """Test that valid IPs pass validation."""
        assert validate_host("192.168.1.1") is True
        assert validate_host("8.8.8.8") is True
        assert validate_host("127.0.0.1") is True

    def test_validate_valid_domain(self):
        """Test that valid domains pass validation."""
        assert validate_host("google.com") is True
        assert validate_host("example.org") is True
        assert validate_host("sub.domain.com") is True

    def test_validate_invalid_input(self):
        """Test that invalid inputs fail validation."""
        assert validate_host("") is False
        assert validate_host(None) is False
        assert validate_host("a" * 300) is False  # Too long

    def test_validate_malicious_input(self):
        """Test that malicious inputs are rejected."""
        assert validate_host("127.0.0.1 & whoami") is False
        assert validate_host("127.0.0.1; rm -rf /") is False
        assert validate_host("127.0.0.1 | cat /etc/passwd") is False
        assert validate_host("127.0.0.1 && echo hacked") is False
        assert validate_host("127.0.0.1`whoami`") is False
        assert validate_host("127.0.0.1$(whoami)") is False