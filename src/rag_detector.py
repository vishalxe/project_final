"""
PhishGuard RAG - Main Detection Engine
Combines knowledge retrieval, feature analysis, brand detection,
and pattern matching into a single unified detection pipeline.
"""

import re
import time
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import config as cfg

from src.knowledge_base import KnowledgeBase
from src.feature_extractor import URLFeatureExtractor
from src.explainer import Explainer


class RAGDetector:
    """
    RAG-based Phishing URL Detector.

    Pipeline:
        URL → Whitelist Check
            → Feature Extraction  → Feature Score
            → Knowledge Retrieval → Retrieval Score
            → Brand Detection     → Brand Score
            → Pattern Matching    → Pattern Score
            → Weighted Ensemble   → Final Score + Explanation
    """

    def __init__(self):
        print("🔧 Initialising PhishGuard RAG Detector...")
        self.kb = KnowledgeBase()
        self.fe = URLFeatureExtractor()
        self.explainer = Explainer()

        # Ensure knowledge base is built
        if not self.kb.is_ready():
            print("📚 Building knowledge base (first run)...")
            self.kb.build()

        print(f"✅ RAG Detector ready  |  KB entries: {self.kb.count()}")

    # ─── MAIN DETECTION ──────────────────────────────────────────────────

    def detect(self, url: str) -> dict:
        """
        Analyse a URL and return a comprehensive detection result.

        Returns dict with keys:
            url, is_phishing, final_score, confidence, risk_level,
            component_scores, features, retrieved_patterns, explanation,
            latency_ms
        """
        start = time.perf_counter()

        url = url.strip()
        if not url:
            return self._error("Empty URL")

        # ── 1. Feature extraction ────────────────────────────────────
        features = self.fe.extract_all(url)

        # Short-circuit: whitelisted
        if features.get("is_whitelisted"):
            result = self._build_result(
                url=url,
                is_phishing=False,
                final_score=0.0,
                component_scores={"retrieval": 0, "feature": 0, "brand": 0, "pattern": 0},
                features=features,
                retrieved=[],
                start_time=start,
            )
            return result

        # ── 2. Feature score ─────────────────────────────────────────
        feature_score = self.fe.compute_feature_score(features)

        # ── 3. Knowledge retrieval ───────────────────────────────────
        # Query with the full URL + a descriptive expansion
        query_text = self._expand_query(url, features)
        retrieved = self.kb.query(query_text)
        retrieval_score = self.kb.compute_retrieval_score(retrieved)

        # ── 4. Brand impersonation score ─────────────────────────────
        brand_score = self._compute_brand_score(features)

        # ── 5. Pattern matching score ────────────────────────────────
        pattern_score = self._compute_pattern_score(url)

        # ── 6. Weighted ensemble ─────────────────────────────────────
        w = cfg.SCORE_WEIGHTS
        final_score = (
            w["retrieval_score"]  * retrieval_score +
            w["feature_score"]    * feature_score +
            w["brand_score"]      * brand_score +
            w["pattern_score"]    * pattern_score
        )

        # Clamp
        final_score = min(max(final_score, 0.0), 1.0)

        # Decision
        is_phishing = final_score >= cfg.CURRENT_THRESHOLD

        component_scores = {
            "retrieval":  round(retrieval_score, 4),
            "feature":    round(feature_score, 4),
            "brand":      round(brand_score, 4),
            "pattern":    round(pattern_score, 4),
        }

        return self._build_result(
            url=url,
            is_phishing=is_phishing,
            final_score=round(final_score, 4),
            component_scores=component_scores,
            features=features,
            retrieved=retrieved,
            start_time=start,
        )

    # ─── HELPERS ──────────────────────────────────────────────────────────

    def _expand_query(self, url: str, features: dict) -> str:
        """
        Create an enriched query string for better KB retrieval.
        Combines the URL with descriptive context.
        """
        parts = [url]

        if features.get("has_suspicious_tld"):
            parts.append("suspicious free TLD domain")
        if features.get("brand_mismatch"):
            parts.append("brand name impersonation mismatch")
        if features.get("has_ip_address"):
            parts.append("IP address based URL no domain")
        if features.get("has_login_keyword"):
            parts.append("login credential harvesting page")
        if features.get("num_subdomains", 0) > 2:
            parts.append("excessive subdomains")
        if features.get("is_http"):
            parts.append("insecure HTTP connection")

        return " ".join(parts)

    def _compute_brand_score(self, features: dict) -> float:
        """Compute brand impersonation score from features."""
        score = 0.0

        if features.get("brand_mismatch"):
            score += 0.6
        if features.get("brand_in_subdomain"):
            score += 0.25
        if features.get("brand_mentioned") and not features.get("brand_mismatch"):
            # Brand mentioned, domain matches — likely legitimate
            score -= 0.1

        sim = features.get("brand_similarity_score", 0)
        if sim > 0.6:
            score += sim * 0.3  # Typosquatting signal

        return min(max(score, 0.0), 1.0)

    def _compute_pattern_score(self, url: str) -> float:
        """Score using regex pattern matching for known phishing patterns."""
        score = 0.0
        url_lower = url.lower()

        patterns = [
            (r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", 0.4),           # IP address
            (r"(paypa[l1]|amaz[o0]n|g[o0]{2}gle|micros[o0]ft|app[l1]e|netfl[i1]x)", 0.5),  # typosquatting
            (r"(login|verify|secure|account|update|confirm|billing|payment|unlock).*\.(tk|ml|ga|cf|gq)", 0.6),  # action + free TLD
            (r"(login|verify|secure|account|update|confirm|billing|payment|unlock).*\.(xyz|top|club|online|site)", 0.5),  # action + cheap TLD
            (r"https?://[^/]*@", 0.5),                                 # @ sign redirect
            (r"(suspend|locked|urgent|alert|expired|unauthorized)", 0.3),  # urgency words
            (r"\.(exe|zip|scr|bat|cmd|msi)$", 0.5),                   # malware extensions
            (r"[a-z0-9]{20,}\.(tk|ml|ga|cf|gq|xyz|top)", 0.4),       # long random + bad TLD
            (r"(bit\.ly|tinyurl|goo\.gl|ow\.ly|t\.co)/", 0.2),       # URL shorteners
            (r"-{3,}", 0.3),                                           # excessive hyphens
            (r"\.com\.[a-z]{2,4}\.", 0.3),                            # multi-TLD trick
            # Brand name combined with action keywords via hyphens in domain
            (r"(paypal|amazon|apple|netflix|microsoft|google|facebook|chase|wells).*-(login|verify|update|billing|secure|account|alert|confirm|payment|unlock)", 0.5),
            (r"(login|verify|update|billing|secure|account|alert|confirm|payment|unlock).*-(paypal|amazon|apple|netflix|microsoft|google|facebook|chase|wells)", 0.5),
        ]

        for pattern, weight in patterns:
            if re.search(pattern, url_lower):
                score += weight

        return min(score, 1.0)

    def _build_result(self, url, is_phishing, final_score,
                      component_scores, features, retrieved, start_time):
        """Assemble the full detection result dict."""
        latency = (time.perf_counter() - start_time) * 1000

        confidence = final_score if is_phishing else (1.0 - final_score)

        result = {
            "url": url,
            "is_phishing": is_phishing,
            "final_score": final_score,
            "confidence": round(confidence, 4),
            "phishing_probability": round(final_score, 4),
            "legitimate_probability": round(1.0 - final_score, 4),
            "component_scores": component_scores,
            "features": {
                k: round(v, 4) if isinstance(v, float) else v
                for k, v in features.items()
            },
            "retrieved_patterns": retrieved[:5],
            "detection_mode": cfg.ACTIVE_MODE,
            "threshold": cfg.CURRENT_THRESHOLD,
            "latency_ms": round(latency, 2),
        }

        # Generate explanation
        explanation = self.explainer.generate(url, result)
        result["explanation"] = explanation
        result["risk_level"] = explanation["risk_level"]

        return result

    @staticmethod
    def _error(msg: str) -> dict:
        return {
            "url": "",
            "is_phishing": False,
            "final_score": 0.0,
            "error": msg,
        }


# ─── CLI DEMO ─────────────────────────────────────────────────────────────

def main():
    """Quick CLI demo of the RAG detector."""
    detector = RAGDetector()

    test_urls = [
        "https://www.google.com",
        "https://www.github.com/user/repo",
        "https://www.amazon.com/products",
        "http://paypal-verify-account.tk/login/secure",
        "http://www.micros0ft-security-update.com/verify",
        "http://192.168.1.100/paypal/login.php",
        "http://secure-amazon-billing-update.ml/payment",
        "https://www.linkedin.com/in/username",
        "http://apple-id-locked.ga/unlock",
        "http://netflix-billing-update.xyz/payment",
    ]

    print("\n" + "=" * 80)
    print("🛡️  PhishGuard RAG — Detection Demo")
    print("=" * 80)

    for url in test_urls:
        result = detector.detect(url)
        status = "🔴 PHISHING" if result["is_phishing"] else "🟢 SAFE"
        score = result["final_score"]
        latency = result["latency_ms"]

        print(f"\n{status}  {url}")
        print(f"   Score: {score:.2%}  |  Latency: {latency:.1f}ms")

        cs = result["component_scores"]
        print(f"   Retrieval: {cs['retrieval']:.2f}  Feature: {cs['feature']:.2f}  "
              f"Brand: {cs['brand']:.2f}  Pattern: {cs['pattern']:.2f}")

        exp = result["explanation"]
        if exp["reasons"]:
            top = exp["reasons"][0]
            print(f"   Top reason: {top['signal']} — {top['detail'][:80]}")

    print("\n" + "=" * 80 + "\n")


if __name__ == "__main__":
    main()
