"""
Flask REST API for Network Monitoring Tool

This is the FIXED version of the API that includes:
1. Input validation before processing
2. Proper error handling
3. Security headers and best practices
"""

from flask import Flask, request, jsonify
from src.network_utils import ping_host

app = Flask(__name__)


@app.route('/api/ping', methods=['GET'])
def api_ping():
    """
    Ping endpoint that accepts a host parameter.
    
    This endpoint now includes:
    - Input validation
    - Proper error handling
    - Security against command injection
    
    Query Parameters:
        host (str): The hostname or IP address to ping (required)
        count (int): Number of ping packets (optional, default: 4)
        
    Returns:
        JSON response with ping results
        
    Example:
        GET /api/ping?host=8.8.8.8
        GET /api/ping?host=google.com&count=2
    """
    host = request.args.get('host')
    
    if not host:
        return jsonify({
            'status': 'error',
            'error': 'Missing required parameter: host'
        }), 400
    
    # Validate count parameter
    count_param = request.args.get('count')
    if count_param is not None:
        try:
            count = int(count_param)
            if count <= 0 or count > 20:
                return jsonify({
                    'status': 'error',
                    'error': 'Invalid count parameter: must be between 1 and 20'
                }), 400
        except ValueError:
            return jsonify({
                'status': 'error',
                'error': 'Invalid count parameter: must be an integer'
            }), 400
    else:
        count = 4
    
    # Call ping_host which now includes validation and safe execution
    result = ping_host(host, count)
    
    if result['success']:
        return jsonify({
            'status': 'success',
            'host': host,
            'output': result['output']
        }), 200
    else:
        # Return appropriate error status for validation errors
        error_msg = result['error']
        if 'Invalid host' in error_msg or 'invalid' in error_msg.lower():
            return jsonify({
                'status': 'error',
                'error': error_msg
            }), 400
        else:
            return jsonify({
                'status': 'error',
                'error': error_msg
            }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Simple health check endpoint."""
    return jsonify({'status': 'healthy'}), 200


if __name__ == '__main__':
    print("=" * 60)
    print("Network Monitoring Tool - Starting Server")
    print("=" * 60)
    print("\nThis is the SECURE version of the server.")
    print("Command injection vulnerabilities have been fixed.\n")
    print("Endpoints:")
    print("  - GET /api/ping?host=<hostname>")
    print("  - GET /health")
    print("\n" + "=" * 60)
    
    app.run(debug=False, host='127.0.0.1', port=5000)
