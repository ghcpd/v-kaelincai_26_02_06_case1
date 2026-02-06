"""
Network utility functions for the monitoring tool.

WARNING: This module contains a deliberately planted command injection vulnerability.
"""

import os
import platform


def ping_host(host, count=4):
    """
    Ping a host and return the output.
    
    VULNERABILITY: This function is vulnerable to command injection!
    It directly constructs a shell command using user input without validation.
    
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
    try:
        # Determine ping count parameter based on OS
        system = platform.system().lower()
        if system == "windows":
            count_param = f"-n {count}"
        else:
            count_param = f"-c {count}"
        
        # VULNERABILITY: Direct string concatenation with user input!
        # This allows command injection through the 'host' parameter
        command = f"ping {count_param} {host}"
        
        # VULNERABILITY: Using os.popen() executes command through shell
        # This enables command injection attacks
        result = os.popen(command).read()
        
        return {
            'success': True,
            'output': result,
            'error': None
        }
    except Exception as e:
        return {
            'success': False,
            'output': '',
            'error': str(e)
        }


def validate_host(host):
    """
    Validate if the provided host is safe.
    
    NOTE: This function exists but is NOT used in ping_host()!
    This is part of the vulnerability - validation exists but is not applied.
    
    Args:
        host (str): The hostname or IP address to validate
    
    Returns:
        bool: True if valid, False otherwise
    """
    import re
    import ipaddress
    
    if not host or len(host) > 253:
        return False
    
    # Check if it's a valid IP address
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    
    # Check if it's a valid domain name
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$'
    return bool(re.match(domain_pattern, host))
