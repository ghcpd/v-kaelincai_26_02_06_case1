"""
Network utility functions for the monitoring tool.

This is the FIXED version that prevents command injection vulnerabilities.
"""

import subprocess
import platform
import re
import ipaddress


def ping_host(host, count=4):
    """
    Ping a host and return the output.

    This function is SECURE: It validates input and uses safe command execution.

    Args:
        host (str): The hostname or IP address to ping
        count (int): Number of ping packets to send (default: 4)

    Returns:
        dict: A dictionary containing:
            - success (bool): Whether the command executed successfully
            - output (str): The command output
            - error (str): Error message if any

    Example:
        >>> ping_host("8.8.8.8")
        {'success': True, 'output': '...', 'error': None}
    """
    # SECURITY: Validate input before using it
    if not validate_host(host):
        return {
            'success': False,
            'output': '',
            'error': f'Invalid host: {host}'
        }

    try:
        # Determine ping command based on OS
        system = platform.system().lower()
        if system == "windows":
            # Use subprocess with list to prevent shell injection
            cmd = ["ping", "-n", str(count), host]
        else:
            cmd = ["ping", "-c", str(count), host]

        # SECURITY: Use subprocess.run with shell=False to prevent command injection
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30  # Prevent hanging
        )

        return {
            'success': result.returncode == 0,
            'output': result.stdout,
            'error': result.stderr if result.stderr else None
        }
    except subprocess.TimeoutExpired:
        return {
            'success': False,
            'output': '',
            'error': 'Ping command timed out'
        }
    except Exception as e:
        return {
            'success': False,
            'output': '',
            'error': str(e)
        }


def validate_host(host):
    """
    Validate if the provided host is safe for ping operations.

    This function ensures that only legitimate hostnames and IP addresses
    are accepted, preventing command injection attacks.

    Args:
        host (str): The hostname or IP address to validate

    Returns:
        bool: True if valid and safe, False otherwise
    """
    if not host or not isinstance(host, str) or len(host) > 253:
        return False

    # Remove any whitespace
    host = host.strip()

    # Check if it's a valid IP address
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    # Check if it's a valid domain name (no special characters that could be used for injection)
    # Allow only alphanumeric, dots, and hyphens
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$', host):
        return False

    # Additional security: reject hosts with shell metacharacters
    dangerous_chars = ['&', '|', ';', '`', '$', '(', ')', '<', '>', '"', "'", '\\', '\n', '\r', '\t']
    if any(char in host for char in dangerous_chars):
        return False

    return True