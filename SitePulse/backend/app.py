"""
SitePulse - Flask API Server
Provides safe passive website analysis endpoints and serves the frontend.
"""

import os
from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

from analyzer import AnalysisError, analyze_website

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
CORS(app)


@app.route("/api/health", methods=["GET"])
def health_check():
    """Health check endpoint for frontend connection status."""
    return jsonify({"status": "ok", "service": "SitePulse Passive Auditor"}), 200


@app.route("/api/analyze", methods=["POST"])
def analyze_endpoint():
    """Analyze a publicly accessible website URL using passive checks."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get("url"):
        return jsonify({"error": "Please provide a valid 'url' in the request body."}), 400

    raw_url = str(data["url"]).strip()
    try:
        report = analyze_website(raw_url)
        return jsonify({"ok": True, "report": report}), 200
    except AnalysisError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception:
        return jsonify(
            {
                "ok": False,
                "error": "An unexpected error occurred while analyzing the website. Please try again.",
            }
        ), 500


@app.route("/")
def serve_index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:path>")
def serve_frontend(path: str):
    target = FRONTEND_DIR / path
    if target.is_file():
        return send_from_directory(FRONTEND_DIR, path)
    return send_from_directory(FRONTEND_DIR, "index.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    app.run(host=host, port=port, debug=False)
