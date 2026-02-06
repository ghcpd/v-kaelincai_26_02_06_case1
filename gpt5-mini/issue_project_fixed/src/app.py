"""Flask API exposing a secure ping endpoint."""
from __future__ import annotations

from flask import Flask, jsonify, request

from .network_utils import ping_host

app = Flask(__name__)


@app.route("/api/ping")
def api_ping():
    host = request.args.get("host", "")
    count = request.args.get("count", 4)

    try:
        result = ping_host(host, count)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
