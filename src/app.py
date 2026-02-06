"""
Flask REST API for Network Monitoring Tool

Provides a simple HTTP endpoint to ping network hosts.
"""

from flask import Flask, request, jsonify
from src.network_utils import ping_host

app = Flask(__name__)


@app.route('/api/ping', methods=['GET'])
def api_ping():
    """
    Ping endpoint that accepts a host parameter.
    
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
            'error': 'Missing required parameter: host'
        }), 400
    
    count = request.args.get('count', 4, type=int)
    
    # VULNERABILITY: No validation before calling ping_host()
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
            'error': result['error']
        }), 500


@app.route('/health', methods=['GET'])
def health_check():
    """Simple health check endpoint."""
    return jsonify({'status': 'healthy'}), 200


if __name__ == '__main__':
    print("=" * 60)
    print("Network Monitoring Tool - Starting Server")
    print("=" * 60)
    print("\nWARNING: This server contains security vulnerabilities!")
    print("Only use for testing/demonstration purposes.\n")
    print("Endpoints:")
    print("  - GET /api/ping?host=<hostname>")
    print("  - GET /health")
    print("\n" + "=" * 60)
    
    app.run(debug=True, host='127.0.0.1', port=5000)
