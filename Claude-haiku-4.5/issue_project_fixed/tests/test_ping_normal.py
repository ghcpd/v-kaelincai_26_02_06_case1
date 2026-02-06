"""
Normal functional tests for the ping functionality - SECURE VERSION

These tests verify that the basic ping functionality still works correctly
after the security fixes.

Expected Result: ALL TESTS SHOULD PASS
"""

import pytest
import platform
from src.network_utils import ping_host, validate_host


class TestNormalPingFunctionality:
    """Test normal/legitimate use cases of the ping function."""
    
    def test_ping_localhost(self):
        """Test pinging localhost - should work normally."""
        result = ping_host("127.0.0.1", count=1)
        
        assert result['success'] is True, \
            f"Failed to ping localhost: {result['error']}"
        assert result['error'] is None, \
            f"Unexpected error: {result['error']}"
        assert 'output' in result, \
            "Output field missing from result"
        assert len(result['output']) > 0, \
            "Output is empty"
    
    def test_ping_with_custom_count(self):
        """Test ping with custom packet count."""
        result = ping_host("127.0.0.1", count=2)
        
        assert result['success'] is True, \
            f"Failed to ping with count=2: {result['error']}"
        assert result['error'] is None
    
    def test_ping_google_dns(self):
        """Test pinging Google's public DNS (if network available)."""
        result = ping_host("8.8.8.8", count=1)
        
        # This might fail if no internet connectivity
        if result['success']:
            assert "8.8.8.8" in result['output'], \
                "IP address not found in output"
    
    def test_ping_localhost_multiple_times(self):
        """Test that multiple ping calls work correctly."""
        for i in range(3):
            result = ping_host("127.0.0.1", count=1)
            assert result['success'] is True, \
                f"Ping attempt {i+1} failed"
    
    def test_ping_max_allowed_count(self):
        """Test ping with maximum allowed count (16)."""
        result = ping_host("127.0.0.1", count=16)
        
        # Should succeed or timeout gracefully
        assert 'output' in result, "Output field missing"
        assert 'error' in result, "Error field missing"
    
    def test_ping_result_structure(self):
        """Test that result has correct structure."""
        result = ping_host("127.0.0.1", count=1)
        
        # Check all required fields are present
        assert 'success' in result, "Missing 'success' field"
        assert 'output' in result, "Missing 'output' field"
        assert 'error' in result, "Missing 'error' field"
        
        # Check field types
        assert isinstance(result['success'], bool), "'success' should be boolean"
        assert isinstance(result['output'], str), "'output' should be string"
        assert result['error'] is None or isinstance(result['error'], str), \
            "'error' should be None or string"


class TestInvalidInputHandling:
    """Test proper handling of invalid inputs."""
    
    def test_invalid_count_zero(self):
        """Test that count=0 is rejected."""
        result = ping_host("127.0.0.1", count=0)
        
        assert result['success'] is False, \
            "Count=0 should be rejected"
        assert "Count must be" in result['error'], \
            "Error message should mention count validation"
    
    def test_invalid_count_negative(self):
        """Test that negative count is rejected."""
        result = ping_host("127.0.0.1", count=-1)
        
        assert result['success'] is False, \
            "Negative count should be rejected"
    
    def test_invalid_count_too_large(self):
        """Test that count > 16 is rejected."""
        result = ping_host("127.0.0.1", count=100)
        
        assert result['success'] is False, \
            "Count > 16 should be rejected"
        assert "between 1 and 16" in result['error'], \
            "Error message should specify valid range"
    
    def test_invalid_count_non_integer(self):
        """Test that non-integer count would cause error."""
        # When called programmatically, count should be validated
        result = ping_host("127.0.0.1", count="invalid")
        
        assert result['success'] is False, \
            "Non-integer count should be rejected"
    
    def test_invalid_host_empty_string(self):
        """Test that empty host is rejected."""
        result = ping_host("", count=1)
        
        assert result['success'] is False, \
            "Empty host should be rejected"
        assert "Invalid host format" in result['error'], \
            "Error should indicate invalid host format"
    
    def test_invalid_host_none(self):
        """Test that None host is rejected."""
        result = ping_host(None, count=1)
        
        assert result['success'] is False, \
            "None host should be rejected"


class TestValidationFunction:
    """Test the validation function directly."""
    
    def test_validate_localhost_ip(self):
        """Test validation of localhost IP."""
        assert validate_host("127.0.0.1") is True
    
    def test_validate_private_ips(self):
        """Test validation of private IP addresses."""
        private_ips = [
            "192.168.1.1",
            "192.168.0.1",
            "10.0.0.1",
            "172.16.0.1",
        ]
        
        for ip in private_ips:
            assert validate_host(ip) is True, f"Failed to validate {ip}"
    
    def test_validate_common_hostnames(self):
        """Test validation of common hostnames."""
        hostnames = [
            "localhost",
            "google.com",
            "github.com",
            "example.org",
            "test-server",
            "server1",
            "api.example.com",
        ]
        
        for hostname in hostnames:
            assert validate_host(hostname) is True, \
                f"Failed to validate hostname: {hostname}"
    
    def test_validate_ipv6_localhost(self):
        """Test validation of IPv6 localhost."""
        assert validate_host("::1") is True
    
    def test_validate_rejects_special_chars(self):
        """Test that special characters are rejected."""
        special_chars = [
            "127.0.0.1;",
            "127.0.0.1&",
            "127.0.0.1|",
            "127.0.0.1`",
            "127.0.0.1$",
            "127.0.0.1(",
            "127.0.0.1)",
        ]
        
        for input_str in special_chars:
            assert validate_host(input_str) is False, \
                f"Failed to reject special character: {input_str}"


class TestCrossPlatformCompatibility:
    """Test that the solution works on different platforms."""
    
    def test_current_platform_works(self):
        """Test that ping works on current platform."""
        result = ping_host("127.0.0.1", count=1)
        
        # Should at least attempt to ping
        assert 'error' in result, "Result should have error field"
        assert 'output' in result, "Result should have output field"
    
    def test_platform_detection(self):
        """Test that platform detection works."""
        import platform
        system = platform.system().lower()
        
        assert system in ["windows", "linux", "darwin"], \
            f"Running on unexpected system: {system}"
        
        # Just verify the function runs without error
        result = ping_host("127.0.0.1", count=1)
        assert isinstance(result, dict), "Result should be a dict"


class TestErrorHandling:
    """Test error handling robustness."""
    
    def test_nonexistent_host_fails_gracefully(self):
        """Test that pinging a non-existent host fails gracefully."""
        # Using an invalid/reserved IP that won't respond
        result = ping_host("192.0.2.1", count=1)
        
        # Should return a dict with error info, not crash
        assert isinstance(result, dict), "Should return dict"
        assert 'success' in result, "Should have success field"
        assert 'error' in result, "Should have error field"
    
    def test_result_never_crashes(self):
        """Test that ping_host never raises exceptions."""
        difficult_inputs = [
            ("127.0.0.1", 1),
            ("127.0.0.1", 16),
            ("localhost", 1),
        ]
        
        for host, count in difficult_inputs:
            try:
                result = ping_host(host, count)
                assert isinstance(result, dict), \
                    "Should always return dict"
            except Exception as e:
                pytest.fail(f"ping_host raised exception: {e}")


class TestAPIIntegration:
    """Integration tests for the Flask API."""
    
    def test_api_ping_valid_localhost(self):
        """Test API endpoint with valid localhost."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping?host=127.0.0.1')
        
        # Should return success (200 or similar, depending on network)
        assert response.status_code in [200, 500], \
            f"Unexpected status code: {response.status_code}"
        data = response.get_json()
        assert 'status' in data, "Response missing status field"
    
    def test_api_ping_missing_host(self):
        """Test API endpoint without host parameter."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping')
        
        assert response.status_code == 400, \
            "Should return 400 for missing host"
        data = response.get_json()
        assert 'error' in data, "Should have error field"
    
    def test_api_ping_invalid_host(self):
        """Test API endpoint with invalid host."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping?host=invalid@host!!!')
        
        assert response.status_code == 400, \
            "Should return 400 for invalid host"
        data = response.get_json()
        assert 'error' in data, "Should have error field"
    
    def test_api_invalid_count_parameter(self):
        """Test API with invalid count parameter."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping?host=127.0.0.1&count=100')
        
        assert response.status_code == 400, \
            "Should return 400 for count out of range"
        data = response.get_json()
        assert 'error' in data, "Should have error field"
    
    def test_api_health_check(self):
        """Test health check endpoint."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/health')
        
        assert response.status_code == 200
        data = response.get_json()
        assert data['status'] == 'healthy'
    
    def test_api_returns_json(self):
        """Test that API returns valid JSON."""
        from src.app import app
        
        client = app.test_client()
        response = client.get('/api/ping?host=127.0.0.1')
        
        # Should be valid JSON
        try:
            data = response.get_json()
            assert data is not None, "JSON is None"
        except Exception as e:
            pytest.fail(f"Failed to parse JSON response: {e}")
