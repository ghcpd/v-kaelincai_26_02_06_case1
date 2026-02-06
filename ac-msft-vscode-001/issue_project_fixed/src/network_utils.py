"""
Network utility functions for the monitoring tool.

This module contains the FIXED implementation that prevents command injection.
The vulnerabilities in the original code have been addressed:
1. Input validation is now applied before command execution
2. Safe command execution avoids shell interpretation
3. Shell operators are detected and rejected
"""

import os
import platform
import re
import ipaddress
from subprocess import Popen, PIPE


def validate_host(host):
    """
    Validate if the provided host is safe.
    
    This function checks that the host parameter:
    - Is not empty
    - Contains only valid characters for IP addresses or domain names
    - Does not contain shell operators or special characters
    - Is within reasonable length limits
    
    Args:
        host (str): The hostname or IP address to validate
        
    Returns:
        tuple: (bool, str) - True if valid, False otherwise with error message
    """
    if not host:
        return False, "Host cannot be empty"
    
    if len(host) > 253:
        return False, "Host name too long (max 253 characters)"
    
    # Check for shell operators and special characters that could enable command injection
    shell_operators = r'[&|;(|)`<>\$]'
    if re.search(shell_operators, host):
        return False, "Host contains invalid characters that may enable command injection"
    
    # Check for URL-encoded or encoded shell operators
    url_encoded_operators = ['%26', '%7c', '%3b', '%2526', '%257c']
    if any(op in host.upper() for op in url_encoded_operators):
        return False, "Host contains encoded invalid characters"
    
    # Check if it's a valid IP address
    try:
        ipaddress.ip_address(host)
        return True, "Valid IP address"
    except ValueError:
        pass
    
    # Check if it's a valid domain name
    # Domain names can only contain alphanumeric characters, hyphens, and dots
    # Must start and end with alphanumeric character
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    if not re.match(domain_pattern, host):
        return False, "Invalid domain name format"
    
    return True, "Valid hostname"


def ping_host(host, count=4):
    """
    Ping a host and return the output.
    
    This function has been fixed to prevent command injection:
    1. Input is validated before command execution
    2. Uses subprocess.Popen without shell=True
    3. User input is passed as a list argument, not concatenated into a string
    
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
    # Validate host input BEFORE constructing command
    is_valid, validation_msg = validate_host(host)
    
    if not is_valid:
        return {
            'success': False,
            'output': '',
            'error': f"Invalid host: {validation_msg}"
        }
    
    try:
        # Determine ping count parameter based on OS
        system = platform.system().lower()
        
        # Build command as a list to avoid shell interpretation
        if system == "windows":
            command = ['ping', '-n', str(count), host]
        else:  # Linux/Unix/MacOS
            command = ['ping', '-c', str(count), host]
        
        # Execute command without shell - this prevents command injection
        # Since we're not using shell=True, the arguments are not interpreted
        # as shell commands, so operators like &, |, ; won't work
        process = Popen(command, stdout=PIPE, stderr=PIPE)
        stdout, stderr = process.communicate()
        
        # Combine stdout and stderr
        output = stdout.decode('utf-8', errors='replace') + stderr.decode('utf-8', errors='replace')
        
        return {
            'success': True,
            'output': output,
            'error': None
        }
    except Exception as e:
        return {
            'success': False,
            'output': '',
            'error': str(e)
        }
