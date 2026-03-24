"""
PhishGuard RAG - Flask Web Application
Real-time phishing URL detection with RAG-powered threat intelligence.
"""

import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import config as cfg
from src.rag_detector import RAGDetector

app = Flask(__name__)
CORS(app)

# Global detector instance
detector = None


def get_detector():
    global detector
    if detector is None:
        detector = RAGDetector()
    return detector


# ─── PAGES ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ─── API ENDPOINTS ────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Scan a URL for phishing indicators."""
    try:
        data = request.get_json(force=True)
        url = data.get("url", "").strip()

        if not url:
            return jsonify({"error": "URL is required"}), 400

        # Add protocol if missing
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        result = get_detector().detect(url)
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/batch-scan", methods=["POST"])
def api_batch_scan():
    """Scan multiple URLs at once."""
    try:
        data = request.get_json(force=True)
        urls = data.get("urls", [])

        if not urls:
            return jsonify({"error": "URLs list is required"}), 400

        det = get_detector()
        results = []
        for url in urls[:50]:  # Limit to 50
            url = url.strip()
            if not url.startswith(("http://", "https://")):
                url = "http://" + url
            results.append(det.detect(url))

        return jsonify({"results": results, "count": len(results)})

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check."""
    det = get_detector()
    return jsonify({
        "status": "healthy",
        "model_type": "RAG (Retrieval-Augmented Generation)",
        "knowledge_base_entries": det.kb.count(),
        "detection_mode": cfg.ACTIVE_MODE,
        "threshold": cfg.CURRENT_THRESHOLD,
        "score_weights": cfg.SCORE_WEIGHTS,
    })


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Get system statistics."""
    det = get_detector()
    return jsonify({
        "model_name": "PhishGuard RAG Detector",
        "model_type": "Retrieval-Augmented Generation",
        "knowledge_base_entries": det.kb.count(),
        "embedding_model": cfg.EMBEDDING_MODEL,
        "detection_mode": cfg.ACTIVE_MODE,
        "threshold": f"{cfg.CURRENT_THRESHOLD * 100:.0f}%",
        "components": [
            {"name": "Knowledge Retrieval", "weight": f"{cfg.SCORE_WEIGHTS['retrieval_score'] * 100:.0f}%"},
            {"name": "Feature Analysis", "weight": f"{cfg.SCORE_WEIGHTS['feature_score'] * 100:.0f}%"},
            {"name": "Brand Detection", "weight": f"{cfg.SCORE_WEIGHTS['brand_score'] * 100:.0f}%"},
            {"name": "Pattern Matching", "weight": f"{cfg.SCORE_WEIGHTS['pattern_score'] * 100:.0f}%"},
        ],
    })


# ─── MAIN ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Pre-load detector
    get_detector()

    print("\n" + "=" * 70)
    print("🛡️  PhishGuard RAG — Web Application")
    print("=" * 70)
    print(f"🧠 Model: RAG (Retrieval-Augmented Generation)")
    print(f"📊 KB Entries: {detector.kb.count()}")
    print(f"🎯 Mode: {cfg.ACTIVE_MODE} (threshold: {cfg.CURRENT_THRESHOLD:.0%})")
    print(f"🚀 Server: http://localhost:{cfg.PORT}")
    print("=" * 70 + "\n")

    app.run(
        debug=cfg.DEBUG,
        host=cfg.HOST,
        port=cfg.PORT,
        use_reloader=False,
    )
