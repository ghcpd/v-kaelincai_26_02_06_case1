"""
Network utility functions for the monitoring tool - SECURE VERSION

This module provides safe network utility functions that prevent command injection.
Security measures implemented:
1. Input validation using regex patterns and ipaddress module
2. subprocess.run() with shell=False to prevent shell interpretation
3. Defense in depth approach with multiple validation layers
"""

import re
import ipaddress
import platform
import subprocess
from typing import Dict, Optional


def validate_host(host: str) -> bool:
    """
    Validate if the provided host is safe to ping.
    
    This function checks if the input is a valid IP address or hostname.
    It rejects any input containing shell metacharacters or suspicious patterns.
    
    Args:
        host (str): The hostname or IP address to validate
    
    Returns:
        bool: True if valid, False otherwise
    
    Security Measures:
        - Rejects inputs that are None or empty
        - Rejects inputs that exceed maximum length (253 chars)
        - Validates IPv4 and IPv6 addresses using ipaddress module
        - Validates domain names with strict regex pattern
        - Rejects any input containing shell metacharacters
    """
    # Reject None or empty input
    if not host or not isinstance(host, str):
        return False
    
    # Maximum length for valid hostname/IP
    if len(host) > 253:
        return False
    
    # SECURITY: Reject any input containing shell metacharacters/operators
    # This is a defense-in-depth measure to catch injection attempts
    dangerous_chars = ['&', '|', ';', '`', '$', '(', ')', '<', '>', '\n', '\r', '\\', '"', "'"]
    if any(char in host for char in dangerous_chars):
        return False
    
    # Whitespace check - valid hostnames shouldn't contain tabs, spaces, etc.
    if any(char.isspace() for char in host):
        return False
    
    # Check if it's a valid IP address (IPv4 or IPv6)
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    
    # Check if it's a valid domain name
    # Pattern allows: alphanumeric, hyphens, and dots
    # Each label must start and end with alphanumeric
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.?$'
    return bool(re.match(domain_pattern, host))


def ping_host(host: str, count: int = 4) -> Dict[str, any]:
    """
    Safely ping a host and return the output.
    
    This function uses subprocess.run() with shell=False to prevent command injection.
    All input is validated before execution.
    
    Args:
        host (str): The hostname or IP address to ping (MUST be validated)
        count (int): Number of ping packets to send (default: 4, must be 1-16)
    
    Returns:
        dict: A dictionary containing:
            - success (bool): Whether the ping was successful
            - output (str): The ping command output
            - error (str): Error message if any, or None
    
    Raises:
        ValueError: If validation fails
    
    Security Measures:
        - Validates host before execution
        - Validates count parameter (1-16 range)
        - Uses subprocess.run() with shell=False (prevents shell interpretation)
        - Uses list-based command construction (no string concatenation)
        - Catches all exceptions and returns error dict
    
    Example:
        >>> result = ping_host("8.8.8.8", count=4)
        >>> if result['success']:
        ...     print(result['output'])
        ... else:
        ...     print(f"Error: {result['error']}")
    """
    
    # SECURITY: Validate host input
    if not validate_host(host):
        return {
            'success': False,
            'output': '',
            'error': f'Invalid host format: {host}'
        }
    
    # SECURITY: Validate count parameter
    if not isinstance(count, int) or count < 1 or count > 16:
        return {
            'success': False,
            'output': '',
            'error': f'Count must be an integer between 1 and 16, got: {count}'
        }
    
    try:
        # Determine ping command based on OS
        system = platform.system().lower()
        
        if system == "windows":
            # Windows ping parameters
            command = ["ping", "-n", str(count), host]
            timeout = count * 8  # Allow sufficient timeout
        else:
            # Unix/Linux ping parameters
            command = ["ping", "-c", str(count), host]
            timeout = count * 5
        
        # SECURITY: Use subprocess.run() with shell=False
        # This ensures the command is NOT interpreted by the shell
        # Parameters are passed as a list, preventing shell metacharacter interpretation
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False  # CRITICAL: Prevents shell interpretation
        )
        
        # Combine stdout and stderr for comprehensive output
        output = result.stdout
        if result.stderr:
            output += result.stderr
        
        return {
            'success': result.returncode == 0,
            'output': output,
            'error': None if result.returncode == 0 else 'Ping failed'
        }
    
    except subprocess.TimeoutExpired:
        return {
            'success': False,
            'output': '',
            'error': f'Ping timeout after {timeout} seconds'
        }
    except Exception as e:
        # Catch any unexpected errors
        return {
            'success': False,
            'output': '',
            'error': f'Error executing ping: {str(e)}'
        }
