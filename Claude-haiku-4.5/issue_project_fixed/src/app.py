"""
Flask REST API for Network Monitoring Tool - SECURE VERSION

Provides secure HTTP endpoints to ping network hosts with proper input validation.
Security improvements:
1. Input validation before passing to ping_host()
2. returns appropriate HTTP status codes for invalid input
3. Error handling with sanitized error messages
"""

from flask import Flask, request, jsonify
from src.network_utils import ping_host, validate_host

app = Flask(__name__)


@app.route('/api/ping', methods=['GET'])
def api_ping():
    """
    Secure ping endpoint that accepts a host parameter.
    
    Security Features:
    - Validates host parameter before execution
    - Rejects malicious input with 400 Bad Request
    - Validates count parameter range
    
    Query Parameters:
        host (str): The hostname or IP address to ping (required)
                   Must be a valid IP address or domain name
        count (int): Number of ping packets (optional, default: 4, range: 1-16)
    
    Returns:
        JSON response with ping results
        - Success (200): {'status': 'success', 'host': host, 'output': output}
        - Invalid input (400): {'status': 'error', 'error': message}
        - Server error (500): {'status': 'error', 'error': message}
    
    Example:
        GET /api/ping?host=8.8.8.8
        GET /api/ping?host=google.com&count=2
    """
    
    try:
        # Extract and validate host parameter
        host = request.args.get('host', '').strip()
        
        if not host:
            return jsonify({
                'status': 'error',
                'error': 'Missing required parameter: host'
            }), 400
        
        # SECURITY: Validate host before processing
        if not validate_host(host):
            return jsonify({
                'status': 'error',
                'error': 'Invalid host format. Must be a valid IP address or domain name.'
            }), 400
        
        # Extract and validate count parameter
        count_param = request.args.get('count', '4')
        try:
            count = int(count_param)
            if count < 1 or count > 16:
                return jsonify({
                    'status': 'error',
                    'error': 'Count parameter must be between 1 and 16'
                }), 400
        except (ValueError, TypeError):
            return jsonify({
                'status': 'error',
                'error': 'Count parameter must be a valid integer'
            }), 400
        
        # Execute ping with validated parameters
        result = ping_host(host, count)
        
        if result['success']:
            return jsonify({
                'status': 'success',
                'host': host,
                'packets_sent': count,
                'output': result['output']
            }), 200
        else:
            # Ping failed but parameters were valid
            return jsonify({
                'status': 'error',
                'error': result['error'],
                'output': result['output']
            }), 500
    
    except Exception as e:
        # Unexpected server error
        return jsonify({
            'status': 'error',
            'error': f'Server error: {str(e)}'
        }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Simple health check endpoint for monitoring."""
    return jsonify({'status': 'healthy', 'version': '1.0.0-fixed'}), 200


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors gracefully."""
    return jsonify({
        'status': 'error',
        'error': 'Endpoint not found'
    }), 404


@app.errorhandler(405)
def method_not_allowed(error):
    """Handle 405 errors gracefully."""
    return jsonify({
        'status': 'error',
        'error': 'Method not allowed'
    }), 405


if __name__ == '__main__':
    print("=" * 60)
    print("Network Monitoring Tool - Secure Version")
    print("=" * 60)
    print("\nThis version includes security fixes for command injection.")
    print("Only use for legitimate network monitoring.\n")
    print("Endpoints:")
    print("  - GET /api/ping?host=<hostname|ip>&count=<1-16>")
    print("  - GET /health")
    print("\n" + "=" * 60)
    
    app.run(debug=True, host='127.0.0.1', port=5000)
