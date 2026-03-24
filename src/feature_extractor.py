"""
PhishGuard RAG - Enhanced URL Feature Extractor
Extracts 30+ features from URLs for structural analysis scoring.
"""

import re
import math
from urllib.parse import urlparse, parse_qs
from typing import Dict
try:
    import Levenshtein
    HAS_LEVENSHTEIN = True
except ImportError:
    HAS_LEVENSHTEIN = False

from src.threat_intelligence import BRAND_REGISTRY, WHITELISTED_DOMAINS


class URLFeatureExtractor:
    """Extract comprehensive features from URLs for phishing detection."""

    # Suspicious TLDs commonly used in phishing
    SUSPICIOUS_TLDS = {
        "tk", "ml", "ga", "cf", "gq",       # Freenom
        "xyz", "top", "club", "online",       # Cheap gTLDs
        "site", "info", "buzz", "icu",        # More cheap
        "cc", "ws", "su",                     # Abused ccTLDs
    }

    # Action keywords found in phishing URL paths
    PHISHING_KEYWORDS = {
        "login", "signin", "sign-in", "verify", "secure", "account",
        "update", "confirm", "billing", "payment", "unlock", "suspend",
        "alert", "warning", "expired", "unauthorized", "validate",
        "restore", "recover", "reactivate", "authenticate", "credential",
    }

    # URL shortener domains
    SHORTENERS = {
        "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co",
        "is.gd", "buff.ly", "adf.ly", "shortened.link",
    }

    def extract_all(self, url: str) -> Dict[str, float]:
        """Extract all features from a URL and return as a dict."""
        try:
            parsed = urlparse(url.lower() if url else "")
        except Exception:
            return self._default_features()

        domain = parsed.netloc or ""
        path = parsed.path or ""
        query = parsed.query or ""
        scheme = parsed.scheme or ""

        # Strip www.
        clean_domain = domain[4:] if domain.startswith("www.") else domain

        # Remove port for domain analysis
        domain_no_port = clean_domain.split(":")[0]

        features = {}

        # ─── LENGTH FEATURES ─────────────────────────────────────────
        features["url_length"] = len(url)
        features["domain_length"] = len(domain_no_port)
        features["path_length"] = len(path)
        features["query_length"] = len(query)

        # ─── CHARACTER COUNT FEATURES ────────────────────────────────
        features["num_dots"] = url.count(".")
        features["num_hyphens"] = url.count("-")
        features["num_underscores"] = url.count("_")
        features["num_slashes"] = url.count("/")
        features["num_at_signs"] = url.count("@")
        features["num_ampersands"] = url.count("&")
        features["num_equals"] = url.count("=")
        features["num_digits"] = sum(c.isdigit() for c in url)
        features["num_letters"] = sum(c.isalpha() for c in url)
        features["num_special_chars"] = len(re.findall(r"[^a-zA-Z0-9]", url))

        # ─── RATIO FEATURES ──────────────────────────────────────────
        total = max(len(url), 1)
        features["digit_ratio"] = features["num_digits"] / total
        features["special_ratio"] = features["num_special_chars"] / total
        letters = max(features["num_letters"], 1)
        features["digit_letter_ratio"] = features["num_digits"] / letters

        # ─── DOMAIN FEATURES ─────────────────────────────────────────
        parts = domain_no_port.split(".")
        features["num_subdomains"] = max(len(parts) - 2, 0)
        features["domain_hyphens"] = domain_no_port.count("-")

        tld = parts[-1] if parts else ""
        features["has_suspicious_tld"] = 1.0 if tld in self.SUSPICIOUS_TLDS else 0.0
        features["has_ip_address"] = 1.0 if re.search(
            r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain
        ) else 0.0
        features["has_port"] = 1.0 if ":" in domain else 0.0

        # ─── PROTOCOL FEATURES ───────────────────────────────────────
        features["is_https"] = 1.0 if scheme == "https" else 0.0
        features["is_http"] = 1.0 if scheme == "http" else 0.0

        # ─── PATH FEATURES ───────────────────────────────────────────
        path_lower = path.lower()
        features["path_depth"] = path.count("/") - 1 if path else 0
        features["has_login_keyword"] = 1.0 if any(
            kw in path_lower for kw in self.PHISHING_KEYWORDS
        ) else 0.0

        login_keyword_count = sum(1 for kw in self.PHISHING_KEYWORDS if kw in path_lower)
        features["num_phishing_keywords"] = float(login_keyword_count)

        # ─── QUERY FEATURES ──────────────────────────────────────────
        params = parse_qs(query)
        features["num_query_params"] = float(len(params))
        features["has_query"] = 1.0 if query else 0.0

        # ─── STRUCTURAL ANOMALIES ────────────────────────────────────
        features["has_at_symbol"] = 1.0 if "@" in url else 0.0
        features["has_double_slash_redirect"] = (
            1.0 if re.search(r"(?<!:)//", path) else 0.0
        )
        features["has_hex_encoding"] = (
            1.0 if re.search(r"%[0-9a-fA-F]{2}", url) else 0.0
        )
        features["is_shortened"] = 1.0 if any(
            s in url.lower() for s in self.SHORTENERS
        ) else 0.0

        # ─── ENTROPY ─────────────────────────────────────────────────
        features["url_entropy"] = self._entropy(url)
        features["domain_entropy"] = self._entropy(domain_no_port)
        features["path_entropy"] = self._entropy(path)

        # ─── BRAND DETECTION ─────────────────────────────────────────
        brand_info = self._detect_brand(url, domain_no_port)
        features["brand_mentioned"] = brand_info["brand_mentioned"]
        features["brand_in_subdomain"] = brand_info["brand_in_subdomain"]
        features["brand_mismatch"] = brand_info["brand_mismatch"]
        features["brand_similarity_score"] = brand_info["similarity"]

        # ─── WHITELIST ───────────────────────────────────────────────
        features["is_whitelisted"] = 1.0 if self._is_whitelisted(domain_no_port) else 0.0

        return features

    def compute_feature_score(self, features: Dict[str, float]) -> float:
        """
        Compute a phishing suspicion score (0–1) from extracted features.
        Higher = more suspicious.
        """
        if features.get("is_whitelisted", 0) == 1.0:
            return 0.0

        score = 0.0
        max_score = 0.0

        # Length indicators
        if features["url_length"] > 75:
            score += 0.5
        if features["url_length"] > 120:
            score += 0.5
        max_score += 1.0

        # Domain analysis
        if features["domain_length"] > 30:
            score += 0.8
        if features["num_subdomains"] > 2:
            score += 0.8
        if features["domain_hyphens"] > 1:
            score += 0.6
        if features["domain_hyphens"] > 2:
            score += 0.5
        max_score += 2.7

        # Suspicious TLD
        if features["has_suspicious_tld"]:
            score += 1.2
        max_score += 1.2

        # IP address
        if features["has_ip_address"]:
            score += 1.0
        max_score += 1.0

        # Protocol
        if features["is_http"] and not features["is_https"]:
            score += 0.5
        max_score += 0.5

        # Phishing keywords
        keyword_score = min(features["num_phishing_keywords"] * 0.5, 1.5)
        score += keyword_score
        max_score += 1.5

        # Structural anomalies
        if features["has_at_symbol"]:
            score += 0.9
        if features["has_double_slash_redirect"]:
            score += 0.7
        if features["has_hex_encoding"]:
            score += 0.3
        if features["is_shortened"]:
            score += 0.3
        max_score += 2.2

        # Entropy (high entropy in domain suggests DGA / random)
        if features["domain_entropy"] > 3.5:
            score += 0.5
        if features["domain_entropy"] > 4.0:
            score += 0.5
        max_score += 1.0

        # Ratios
        if features["digit_ratio"] > 0.3:
            score += 0.4
        if features["special_ratio"] > 0.35:
            score += 0.4
        max_score += 0.8

        # Brand mismatch (very strong signal)
        if features["brand_mismatch"]:
            score += 1.5
        if features["brand_in_subdomain"]:
            score += 0.8
        # Brand similarity (typosquatting)
        if features.get("brand_similarity_score", 0) > 0.5:
            score += 1.0
        max_score += 3.3

        # Suspicious TLD + brand mention combo
        if features["has_suspicious_tld"] and features["brand_mentioned"]:
            score += 1.0
        max_score += 1.0

        # Port number
        if features["has_port"]:
            score += 0.4
        max_score += 0.4

        return min(score / max(max_score, 1), 1.0)

    # ─── UTILITIES ────────────────────────────────────────────────────────

    @staticmethod
    def _entropy(text: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        length = len(text)
        return -sum(
            (cnt / length) * math.log2(cnt / length) for cnt in freq.values()
        )

    @staticmethod
    def _is_whitelisted(domain: str) -> bool:
        """Check if domain is in the static whitelist."""
        if domain in WHITELISTED_DOMAINS:
            return True
        for wd in WHITELISTED_DOMAINS:
            if domain.endswith("." + wd):
                return True
        return False

    # Common leet-speak / typosquatting substitutions
    LEET_MAP = {
        '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
        '7': 't', '8': 'b', '9': 'g', '@': 'a',
    }

    def _deleet(self, text: str) -> str:
        """Reverse leet-speak substitutions to recover original brand name."""
        return ''.join(self.LEET_MAP.get(c, c) for c in text.lower())

    def _detect_brand(self, url: str, domain: str) -> Dict:
        """Detect brand impersonation in the URL (including typosquatting)."""
        url_lower = url.lower()
        url_deleeted = self._deleet(url_lower)
        domain_deleeted = self._deleet(domain)

        result = {
            "brand_mentioned": 0.0,
            "brand_in_subdomain": 0.0,
            "brand_mismatch": 0.0,
            "similarity": 0.0,
            "detected_brand": None,
        }

        for brand, info in BRAND_REGISTRY.items():
            official_domain = info["domain"]

            # Check exact brand match OR de-leeted match
            brand_found = (brand in url_lower) or (brand in url_deleeted)

            if brand_found:
                result["brand_mentioned"] = 1.0
                result["detected_brand"] = brand

                # If the brand is mentioned but the domain is NOT the official one
                if official_domain not in domain and not domain.endswith("." + official_domain):
                    result["brand_mismatch"] = 1.0

                    # Check if brand is in subdomain
                    parts = domain.split(".")
                    if any(brand in p or brand in self._deleet(p) for p in parts[:-2]):
                        result["brand_in_subdomain"] = 1.0

            # Levenshtein similarity on domain and de-leeted domain
            if HAS_LEVENSHTEIN:
                sim1 = Levenshtein.ratio(domain, official_domain)
                sim2 = Levenshtein.ratio(domain_deleeted, official_domain)
                sim = max(sim1, sim2)
                if sim > result["similarity"] and sim < 1.0 and sim > 0.5:
                    result["similarity"] = sim

        return result

    @staticmethod
    def _default_features() -> Dict[str, float]:
        """Return default features for unparseable URLs."""
        return {k: 0.0 for k in [
            "url_length", "domain_length", "path_length", "query_length",
            "num_dots", "num_hyphens", "num_underscores", "num_slashes",
            "num_at_signs", "num_ampersands", "num_equals",
            "num_digits", "num_letters", "num_special_chars",
            "digit_ratio", "special_ratio", "digit_letter_ratio",
            "num_subdomains", "domain_hyphens", "has_suspicious_tld",
            "has_ip_address", "has_port", "is_https", "is_http",
            "path_depth", "has_login_keyword", "num_phishing_keywords",
            "num_query_params", "has_query",
            "has_at_symbol", "has_double_slash_redirect",
            "has_hex_encoding", "is_shortened",
            "url_entropy", "domain_entropy", "path_entropy",
            "brand_mentioned", "brand_in_subdomain", "brand_mismatch",
            "brand_similarity_score", "is_whitelisted",
        ]}
