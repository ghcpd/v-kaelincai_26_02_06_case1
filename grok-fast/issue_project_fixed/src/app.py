"""
Flask REST API for Network Monitoring Tool

This is the FIXED version with proper input validation.
"""

from flask import Flask, request, jsonify
from src.network_utils import ping_host, validate_host

app = Flask(__name__)


@app.route('/api/ping', methods=['GET'])
def api_ping():
    """
    Ping endpoint that accepts a host parameter.

    This endpoint now validates input to prevent command injection.

    Query Parameters:
        host (str): The hostname or IP address to ping (required)
        count (int): Number of ping packets (optional, default: 4)

    Returns:
        JSON response with ping results or error

    Example:
        GET /api/ping?host=8.8.8.8
        GET /api/ping?host=google.com&count=2
    """
    host = request.args.get('host')

    if not host:
        return jsonify({
            'error': 'Missing required parameter: host'
        }), 400

    # SECURITY: Validate host parameter before processing
    if not validate_host(host):
        return jsonify({
            'error': f'Invalid host parameter: {host}'
        }), 400

    count = request.args.get('count', 4, type=int)

    # Validate count parameter
    if count < 1 or count > 20:
        return jsonify({
            'error': 'Count must be between 1 and 20'
        }), 400

    result = ping_host(host, count)

    if result['success']:
        return jsonify({
            'status': 'success',
            'host': host,
            'output': result['output']
        }), 200
    else:
        return jsonify({
            'status': 'error',
            'host': host,
            'error': result['error']
        }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Simple health check endpoint."""
    return jsonify({'status': 'healthy'}), 200


if __name__ == '__main__':
    print("=" * 60)
    print("Network Monitoring Tool - Starting Server (SECURE VERSION)")
    print("=" * 60)
    print("\nThis version is patched against command injection vulnerabilities.")
    print("All inputs are validated and commands are executed safely.\n")
    print("Endpoints:")
    print("  - GET /api/ping?host=<hostname>")
    print("  - GET /health")
    print("\n" + "=" * 60)

    app.run(debug=True, host='127.0.0.1', port=5000)