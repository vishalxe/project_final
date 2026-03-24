"""
PhishGuard RAG - Configuration
"""
import os

# ─── Paths ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KNOWLEDGE_DIR = os.path.join(BASE_DIR, "knowledge_store")
DATA_DIR = os.path.join(BASE_DIR, "data")

# ─── Embedding Model ─────────────────────────────────────────────────────
EMBEDDING_MODEL = "all-MiniLM-L6-v2"   # Fast, 384-dim, excellent for short text
EMBEDDING_DIM = 384

# ─── ChromaDB ─────────────────────────────────────────────────────────────
COLLECTION_NAME = "phishing_threat_intel"
CHROMA_PERSIST_DIR = KNOWLEDGE_DIR

# ─── Detection Thresholds ────────────────────────────────────────────────
DETECTION_MODES = {
    "aggressive": {
        "threshold": 0.40,
        "description": "Maximum protection - flags more URLs",
    },
    "balanced": {
        "threshold": 0.55,
        "description": "Best balance of precision and recall",
    },
    "conservative": {
        "threshold": 0.70,
        "description": "Minimum false positives - may miss subtle phishing",
    },
}

ACTIVE_MODE = "balanced"
CURRENT_THRESHOLD = DETECTION_MODES[ACTIVE_MODE]["threshold"]

# ─── Scoring Weights ─────────────────────────────────────────────────────
# These weights control how much each signal contributes to the final score
SCORE_WEIGHTS = {
    "retrieval_score": 0.35,      # How similar to known phishing patterns
    "feature_score": 0.30,        # Structural URL analysis
    "brand_score": 0.20,          # Brand impersonation detection
    "pattern_score": 0.15,        # Regex-based pattern matching
}

# ─── Retrieval Settings ──────────────────────────────────────────────────
TOP_K_RESULTS = 8                 # Number of similar patterns to retrieve
MIN_SIMILARITY_THRESHOLD = 0.35   # Minimum similarity to consider relevant

# ─── Web App ──────────────────────────────────────────────────────────────
HOST = "0.0.0.0"
PORT = 5001
DEBUG = True

# ─── Whitelist ────────────────────────────────────────────────────────────
ENABLE_WHITELIST = True
